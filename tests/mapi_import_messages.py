"""Client-origin versions, private full replacements and offline new IDs."""
import struct
import uuid

from mapi_hierarchy import contains

SEEN, READ = 0x67960102, 0x67d20102


def predecessors(data, key=None):
    versions, position = {}, 0
    while position < len(data):
        size = data[position]
        value = data[position + 1:position + 1 + size]
        assert 17 <= size <= 24 and len(value) == size
        versions[value[:16]] = max(versions.get(value[:16], b""), value[16:])
        position += size + 1
    assert position == len(data)
    if key is not None:
        assert len(versions.get(key[:16], key[16:])) == len(key[16:])
        versions[key[:16]] = max(versions.get(key[:16], b""), key[16:])
    return b"".join(bytes([16 + len(local)]) + guid + local for guid, local in sorted(versions.items()))


def run(fixture, store, folder, folder_id, upload, operation, checkpoint, contents, jmap, live, release, headers):
    replica = uuid.UUID(fixture["owner"]).bytes_le
    client_guid = uuid.uuid4().bytes_le

    def key(number):
        return client_guid + number.to_bytes(8, "big")

    def binary(tag, data):
        return struct.pack("<IH", tag, len(data)) + data

    def stage(source, change, history, modified, flags=0x40, code=0):
        values = binary(0x65e00102, source) + struct.pack("<IQ", 0x30080040, modified)
        values += binary(0x65e20102, change) + binary(0x65e30102, history)
        returned, handles = operation(b"\x72\0\0\1" + bytes([flags]) + struct.pack("<H", 4) + values,
                                      [upload, 0xffffffff], code)
        if code:
            assert handles[1] == 0xffffffff
            return None
        assert returned[6:] == b"\0" * 8, "import response exposed an MID instead of the required zero"
        live.add(handles[1])
        return handles[1]

    def edit(handle, subject, body):
        encoded = struct.pack("<H", 3)
        for tag, text in [(0x0037001f, subject), (0x1000001f, body)]:
            encoded += struct.pack("<I", tag) + (text + "\0").encode("utf-16le")
        encoded += struct.pack("<II", 0x0e070003, 0)
        returned, _ = operation(b"\x0a\0\0" + struct.pack("<H", len(encoded)) + encoded, [handle])
        assert returned[6:] == b"\0\0", "full import rejected ordinary body properties"

    def save(handle, code=0):
        returned, _ = operation(b"\x0c\0\0\1\2", [folder,handle], code)
        if not code:
            assert returned[6] == 1 and len(returned) == 15
            return struct.unpack_from("<Q", returned, 7)[0]

    def mail():
        ids = jmap("Email/query", {})["ids"]
        return jmap("Email/get", {"ids": ids, "properties": ["id", "subject", "mailboxIds", "hasAttachment", "to", "textBody", "bodyValues"],
                                  "fetchTextBodyValues": True})["list"]

    def changes(flags=0x29):
        tokens, state = contents(flags=flags)
        result, current, header = {}, None, False
        for tag, value in tokens:
            if tag == 0x40120003:
                current, header = {}, True
            elif tag == 0x40150003:
                header = False
            elif header:
                current[tag] = value
            elif tag == 0x0037001f:
                result[value] = current
        return result, state

    original = headers["One"]
    source, history = original[0x65e00102], original[0x65e30102]
    modified = original[0x30080040] + 10000003
    before_mail = next(item for item in mail() if item["subject"] == "One")
    assert before_mail["hasAttachment"] and before_mail["to"]
    before = checkpoint(upload)
    draft = stage(source, key(1), history, modified)
    edit(draft, "Imported One", "Complete replacement body.")
    assert next(item for item in mail() if item["id"] == before_mail["id"])["subject"] == "One"
    assert checkpoint(upload) == before, "opening an import advanced Seen before Save"
    mid = save(draft)
    assert mid.to_bytes(8, "little")[2:] == source[16:]
    imported = next(item for item in mail() if item["subject"] == "Imported One")
    assert imported["id"] != before_mail["id"] and imported["mailboxIds"] == before_mail["mailboxIds"]
    assert not imported["hasAttachment"] and not imported["to"], "full import retained old subobjects"
    assert "Complete replacement body." in "".join(item["value"] for item in imported["bodyValues"].values())
    projected, _ = changes()
    current = projected["Imported One"]
    assert current[0x65e00102] == source and current[0x65e20102] == key(1)
    assert current[0x65e30102] == predecessors(history, key(1)), "imported predecessor history changed"
    assert current[0x30080040] == modified, ("imported FILETIME precision changed", current[0x30080040], modified)
    exact_scope = b"\4\4" + struct.pack("<IIQ", 0x30080040, 0x30080040, modified)
    scoped, exact_state = contents(flags=0x29, restriction=exact_scope)
    assert sum(tag == 0x40120003 for tag, _ in scoped) == 1, "metadata filtering lost the imported submicrosecond timestamp"
    changed = jmap("Email/set", {"update": {imported["id"]: {"keywords/$seen": True}}})
    assert imported["id"] in changed["updated"]
    still, _ = changes()
    assert still["Imported One"][0x30080040] == modified and still["Imported One"][0x65e20102] == key(1)
    own = checkpoint(upload)
    number = int.from_bytes(current[0x67a40014].to_bytes(8, "little")[2:], "big")
    assert contains(own[SEEN], replica, number), "successful import did not acknowledge its internal change number"
    native, _ = changes(0x129)
    assert native["Imported One"][0x65e00102] == source
    assert native["Imported One"][0x65e20102] == key(1)
    assert native["Imported One"][0x65e30102] == current[0x65e30102], "NoForeignIdentifiers changed a persisted change key or predecessor history"
    stage(source, key(1), history, modified, code=0x80040801)

    # The optimistic decision is checked again at Save after another writer.
    pending = stage(source, key(2), current[0x65e30102], modified + 10000000)
    edit(pending, "Private competing edit", "Client retains its unsaved text.")
    changed = jmap("Email/set", {"update": {imported["id"]: {"keywords/$draft": True}}})
    assert imported["id"] in changed["updated"]
    direct, _ = changes()
    assert direct["Imported One"][0x30080040] % 10 == 0, "direct server version retained an earlier imported exact timestamp"
    outside, _ = contents(exact_state, flags=0x29, restriction=exact_scope)
    removed = dict((tag, value) for tag, value in outside if tag == 0x40210102)
    assert contains(removed[0x40210102], b"\1\0", int.from_bytes(source[16:], "big"), guid=False)
    _, handles = operation(b"\3\0\0\1" + struct.pack("<HQBQ", 0x0fff, folder_id, 1, mid), [store, 0xffffffff])
    server_edit = handles[1]
    live.add(server_edit)
    edit(server_edit, "Server edit after import", "Concurrent server body.")
    save(server_edit)
    save(pending, 0x80040802)
    assert checkpoint(upload) == own
    assert any(item["subject"] == "Server edit after import" for item in mail())
    server, _ = changes()
    assert server["Server edit after import"][0x65e20102][:16] == replica
    server_pcl = server["Server edit after import"][0x65e30102]
    assert key(1) in server_pcl, "direct native edit discarded imported predecessor history"
    release(server_edit)
    release(pending)

    returned, _ = operation(b"\x7f\0\0" + struct.pack("<I", 8), [store])
    first = int.from_bytes(returned[22:], "big")
    fresh = replica + first.to_bytes(6, "big")
    abandoned = stage(fresh, key(3), b"", modified)
    edit(abandoned, "Abandoned import", "Private only.")
    assert not any(item["subject"] == "Abandoned import" for item in mail())
    release(abandoned)
    created = stage(fresh, key(4), b"", modified)
    edit(created, "Offline new message", "Created with a reserved client ID.")
    new_mid = save(created)
    assert new_mid.to_bytes(8, "little")[2:] == fresh[16:]
    versions, _ = changes()
    assert versions["Offline new message"][0x65e00102] == fresh
    assert versions["Offline new message"][0x65e20102] == key(4)
    item = next(item for item in mail() if item["subject"] == "Offline new message")
    jmap("Email/set", {"destroy": [item["id"]]})
    stage(fresh, key(5), b"", modified, code=0x80040800)
    stage(replica + (first + 100).to_bytes(6, "big"), key(6), b"", modified, code=0x80040800)
    release(created)
    release(draft)
    print("Independent native message imports preserve private changes, foreign history, save conflicts, full replacement and one-use offline IDs.")

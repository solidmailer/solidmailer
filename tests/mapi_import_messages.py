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

    def props(handle, tags):
        response,_ = operation(b"\7\0\0" + struct.pack("<HHH",0,1,len(tags)) + struct.pack("<"+"I"*len(tags),*tags),[handle])
        assert response[6] == 0, ("a required conflict property was missing",[hex(tag) for tag in tags],response[6:30].hex())
        data, offset, result = response, 7, []
        for tag in tags:
            kind = tag & 0xffff
            if kind in (3,0x14,0x40,0xb):
                size = {3:4,0x14:8,0x40:8,0xb:1}[kind]
                result.append(int.from_bytes(data[offset:offset+size],"little"))
                offset += size
            elif kind == 0x102:
                size = int.from_bytes(data[offset:offset+2],"little")
                result.append(data[offset+2:offset+2+size])
                offset += 2+size
            else:
                assert kind == 0x1f
                start = offset
                while data[offset:offset+2] != b"\0\0":
                    assert offset+2 <= len(data)
                    offset += 2
                result.append(data[start:offset].decode("utf-16le"))
                offset += 2
        assert offset == len(data)
        return result

    def open_native():
        _, handles = operation(b"\3\0\0\1" + struct.pack("<HQBQ",0x0fff,folder_id,1,mid),[store,0xffffffff])
        live.add(handles[1])
        return handles[1]

    def attachment(parent, number):
        _, handles = operation(b"\x22\0\0\1\0"+struct.pack("<I",number),[parent,0xffffffff])
        live.add(handles[1])
        return handles[1]

    def embedded(parent):
        _, handles = operation(b"\x46\0\0\1"+struct.pack("<HB",0x0fff,0),[parent,0xffffffff])
        live.add(handles[1])
        return handles[1]

    def mail():
        ids = jmap("Email/query", {})["ids"]
        return jmap("Email/get", {"ids": ids, "properties": ["id", "subject", "mailboxIds", "hasAttachment", "to", "textBody", "bodyValues"],
                                  "fetchTextBodyValues": True})["list"]

    def changes(flags=0x29):
        tokens, state = contents(flags=flags)
        result, current, header, depth = {}, None, False, 0
        for tag, value in tokens:
            if tag == 0x40120003:
                current, header = {}, True
            elif tag == 0x40150003:
                header = False
            elif header:
                current[tag] = value
            elif tag == 0x40010003:
                depth += 1
            elif tag == 0x40020003:
                depth -= 1
            elif tag == 0x0037001f and depth == 0:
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

    # Clear FailOnConflict must preserve both versions and export each original
    # separately. The merged wrapper itself is never an ICS message change.
    competing_time = max(server["Server edit after import"][0x30080040], modified) + 10000003
    competing = stage(source, key(7), current[0x65e30102], competing_time, flags=0)
    edit(competing, "Winning offline branch", "The winning offline body is recoverable.")
    payload = b"\0\xfforiginal attachment\r\n"
    _, handles = operation(b"\x23\0\0\1",[competing,0xffffffff])
    child = handles[1]
    live.add(child)
    values = struct.pack("<H",4)
    values += struct.pack("<I",0x3707001f)+"winner café.bin\0".encode("utf-16le")
    values += struct.pack("<I",0x370e001f)+"application/octet-stream\0".encode("utf-16le")
    values += binary(0x37010102,payload)+struct.pack("<II",0x370b0003,7)
    response,_ = operation(b"\x0a\0\0"+struct.pack("<H",len(values))+values,[child])
    assert response[6:] == b"\0\0"
    operation(b"\x25\0\0\1\2",[competing,child])
    recipient = struct.pack("<H",0x025b)+"winner@example.test\0Winner Recipient\0".encode("utf-16le")+b"\0\0\0"
    operation(b"\x0e\0\0"+struct.pack("<HHIBH",0,1,42,1,len(recipient))+recipient,[competing])
    prior = checkpoint(upload)
    save(competing)
    operation(b"\7\0\0"+struct.pack("<HHHI",0,1,1,0x3707001f),[child],0x80040109)
    release(child)
    assert checkpoint(upload)[SEEN] == prior[SEEN], "a conflict hid alternate versions by acknowledging the wrapper"
    winner = next(item for item in mail() if item["subject"] == "Winning offline branch")
    assert winner["hasAttachment"], "the conflict note lost its embedded originals"
    assert [row["email"] for row in winner["to"]] == ["winner@example.test"]
    assert "The winning offline body is recoverable." in "".join(item["value"] for item in winner["bodyValues"].values())
    exported, synced = changes()
    assert "Server edit after import" in exported and "Winning offline branch" in exported
    assert exported["Server edit after import"][0x65e20102] == server["Server edit after import"][0x65e20102]
    assert exported["Winning offline branch"][0x65e20102] == key(7)
    assert exported["Winning offline branch"][0x30080040] == competing_time
    assert exported["Winning offline branch"][0x65e30102] == predecessors(current[0x65e30102], key(7)), "an original version acquired the wrapper's merged history"
    progress, _ = contents(flags=0x8029)
    totals = next(value for tag,value in progress if tag == 0x102)
    assert struct.unpack_from("<I",totals,16)[0] == 3, ("conflict progress counted wrappers instead of original changes",struct.unpack_from("<I",totals,16)[0])
    assert (0x37010102,payload) in progress, "the original binary attachment bytes changed during conflict synchronization"
    unchanged, _ = contents(synced, flags=0x29)
    assert not any(tag == 0x40120003 for tag,_ in unchanged), "a fully delivered conflict synchronized forever"
    _, handles = operation(b"\3\0\0\1" + struct.pack("<HQBQ",0x0fff,folder_id,1,mid),[store,0xffffffff])
    resolved = handles[1]
    live.add(resolved)
    status,_ = operation(b"\7\0\0" + struct.pack("<HHHI",0,1,1,0x0e170003),[resolved])
    assert status[6:] == b"\0" + struct.pack("<I",0x800), "conflict status is missing from the native message"
    regular = attachment(resolved,0)
    assert props(regular,[0x666c000b,0x3707001f,0x370b0003]) == [0,"winner café.bin",7]
    release(regular)
    for ordinal,subject in [(1,"Server edit after import"),(2,"Winning offline branch")]:
        attached = attachment(resolved,ordinal)
        assert props(attached,[0x666c000b,0x37050003]) == [1,5]
        if subject == "Server edit after import":
            server_attachment_record = props(attached,[0x0ff90102])[0]
        original_handle = embedded(attached)
        subject_value,change_value,time_value = props(original_handle,[0x0037001f,0x65e20102,0x30080040])
        assert subject_value == subject and change_value == exported[subject][0x65e20102] and time_value == exported[subject][0x30080040]
        if subject == "Winning offline branch":
            original_file = attachment(original_handle,0)
            assert props(original_file,[0x3707001f,0x370b0003]) == ["winner café.bin",7], "embedded version lost its native attachment properties"
            release(original_file)
        release(original_handle)
        release(attached)
    release(resolved)
    release(competing)

    # A later import on the same client branch dominates only that branch;
    # the unrelated server version remains independently recoverable.
    branch = stage(source,key(8),exported["Winning offline branch"][0x65e30102],competing_time,flags=0)
    edit(branch,"Replacement offline branch","Equal time and namespace: the imported successor wins.")
    save(branch)
    release(branch)
    repeated,_ = changes()
    assert "Winning offline branch" not in repeated and "Replacement offline branch" in repeated and "Server edit after import" in repeated
    assert len(repeated) == 3, "repeated conflicts nested resolver wrappers or retained dominated versions"
    assert next(item for item in mail() if item["subject"] == "Replacement offline branch")
    root = open_native()
    unchanged_original = attachment(root,0)
    assert props(unchanged_original,[0x0ff90102])[0] == server_attachment_record, "a surviving original attachment changed identity when the winner changed"
    release(unchanged_original)
    release(root)

    # Older independent branches must be retained without changing the winner.
    lower_key = b"\0"*15+b"\1"+(1).to_bytes(8,"big")
    losing = stage(source,lower_key,history,1,flags=0)
    edit(losing,"Older offline branch","The older body must also survive.")
    save(losing)
    release(losing)
    multi,_ = changes()
    assert {"Server edit after import","Replacement offline branch","Older offline branch"} <= set(multi)
    root = open_native()
    root_key,root_history,root_time = props(root,[0x65e20102,0x65e30102,0x30080040])
    assert root_key == key(8) and root_time == competing_time
    assert key(8) in root_history and lower_key in root_history and server["Server edit after import"][0x65e20102] in root_history
    release(root)

    # The explicit per-note bound rejects atomically, retaining both live mail
    # and the caller's private pending message for another resolution attempt.
    for index in range(5):
        extra_key = uuid.uuid4().bytes_le+(1).to_bytes(8,"big")
        extra = stage(source,extra_key,history,2+index,flags=0)
        edit(extra,"Extra branch "+str(index),"Recoverable extra "+str(index))
        save(extra)
        release(extra)
    full,_ = changes()
    assert len(full) == 9, "the eight original versions were not all synchronized"
    before_mail_ids = {item["id"] for item in mail()}
    before_limit = checkpoint(upload)
    limited = stage(source,uuid.uuid4().bytes_le+(1).to_bytes(8,"big"),history,3,flags=0)
    edit(limited,"Private ninth branch","Keep this unsaved text.")
    save(limited,0x8004060c)
    assert props(limited,[0x0037001f,0x1000001f]) == ["Private ninth branch","Keep this unsaved text."]
    assert before_mail_ids == {item["id"] for item in mail()} and checkpoint(upload) == before_limit
    release(limited)

    # A normal explicit edit resolves the note and keeps the merged lineage.
    root = open_native()
    edit(root,"Explicit conflict resolution","The user deliberately chose this result.")
    save(root)
    assert props(root,[0x0e170003]) == [0]
    assert key(8) in props(root,[0x65e30102])[0] and lower_key in props(root,[0x65e30102])[0]
    release(root)
    final,_ = changes()
    assert set(final) == {"Two","Explicit conflict resolution"}, "resolved messages still exported obsolete alternate changes"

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

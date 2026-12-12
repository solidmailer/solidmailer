"""Hierarchy hard-delete batches, subtree scope and shared MIME over real TLS."""
import base64
import http.client
import json
import struct
import uuid

from mapi_fx_clients import decode
from mapi_hierarchy import contains


def run(port, fixture, tls, Client, path, connect, logon):
    replica = uuid.UUID(fixture["owner"]).bytes_le
    origin = uuid.uuid4().bytes_le
    auth = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()

    def request(url, data, content_type="application/json", expected=200):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request("POST", url, data, {"Authorization": auth, "Content-Type": content_type})
        response = connection.getresponse(); status, data = response.status, response.read()
        connection.close()
        assert status == expected, (status, data[:200])
        return json.loads(data)

    def jmap(name, arguments):
        body = json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [[name, {"accountId": fixture["owner"], **arguments}, "r"]]}).encode()
        result = request("/jmap", body)["methodResponses"][0]
        assert result[0] == name, result
        return result[1]

    def create(name, parent=None):
        return jmap("Mailbox/set", {"create": {"m": {"name": name, "parentId": parent}}})["created"]["m"]["id"]

    parent = create("Deletion root")
    child = create("Deletion child", parent)
    grand = create("Deletion grandchild", child)
    survivor = create("Survivor")

    def append(subject, folders):
        raw = ("From: admin@example.test\r\nSubject: " + subject + "\r\n\r\nImmutable subtree message.\r\n").encode()
        blob = request("/jmap/upload/" + fixture["owner"], raw, "message/rfc822", 201)["blobId"]
        return jmap("Email/import", {"emails": {"m": {"blobId": blob, "mailboxIds": dict.fromkeys(folders, True)}}})["created"]["m"]["id"]

    kept = append("Keep outside subtree", [grand, survivor])
    removed = append("Only in grandchild", [grand])
    root_mail = append("Only in deletion root", [parent])

    def mail(ids):
        return jmap("Email/get", {"ids": ids, "properties": ["id", "blobId", "mailboxIds"]})

    original = mail([kept, removed, root_mail])
    kept_blob = next(item["blobId"] for item in original["list"] if item["id"] == kept)
    client = Client(path)
    assert client.call("Connect", connect)[0] == 0
    error, returned, handles = client.rops(logon, [0xffffffff])
    assert error == 0 and returned[:6] == b"\xfe\0" + b"\0" * 4
    store = handles[0]
    defaults = struct.unpack_from("<13Q", returned, 7)

    def operation(body, handles, code=0):
        error, returned, output = client.rops(body, handles)
        assert error == 0 and struct.unpack_from("<I", returned, 2)[0] == code, (body[:8].hex(), error, returned[:32].hex(), hex(code))
        return returned, output

    def folder(fid, code=0):
        _, handles = operation(b"\2\0\0\1" + struct.pack("<Q", fid) + b"\0", [store, 0xffffffff], code)
        return handles[1]

    def fid(key):
        return int.from_bytes(b"\1\0" + key[16:], "little")

    root = folder(defaults[3])

    def download(handle):
        wire, cuts = b"", []
        for _ in range(1000):
            returned, _ = operation(b"\x4e\0\0" + struct.pack("<H", 65000), [handle])
            status, _, _, _, size = struct.unpack_from("<HHHBH", returned, 6)
            assert size == len(returned) - 15
            wire += returned[15:]
            if size:
                cuts.append(len(wire))
            if status == 3:
                return decode(wire, cuts, synchronization=True)
        raise AssertionError("hierarchy deletion transfer did not finish")

    def release(handle):
        assert client.rops(b"\1\0\0", [handle])[:2] == (0, b"")

    def state_input(handle, tag, data):
        operation(b"\x75\0\0" + struct.pack("<II", tag, len(data)), [handle])
        if data:
            operation(b"\x76\0\0" + struct.pack("<I", len(data)) + data, [handle])
        operation(b"\x77\0\0", [handle])

    def hierarchy(state=None, parent=root, kind=2):
        flags = 1 if kind == 2 else 0xa139
        extra = 0 if kind == 2 else 15
        options = 9 if kind == 2 else 0x19
        body = b"\x70\0\0\1" + struct.pack("<BBHHIH", kind, options, flags, 0, extra, 0)
        _, handles = operation(body, [parent, 0xffffffff]); handle = handles[1]
        if state:
            for tag, data in state.items():
                state_input(handle, tag, data)
        rows, deleted, final, current = [], {}, {}, None
        for tag, value in download(handle):
            if tag == 0x40120003:
                current = {}; rows.append(current)
            elif tag == 0x40130003:
                current = deleted
            elif tag == 0x403a0003:
                current = final
            elif tag == 0x403b0003:
                current = None
            elif current is not None:
                current[tag] = value
        release(handle)
        return rows, deleted, final

    rows, _, baseline = hierarchy()
    keys = {row[0x3001001f]: row[0x65e00102] for row in rows}
    parent_key, child_key, grand_key = [keys[name] for name in ["Deletion root", "Deletion child", "Deletion grandchild"]]
    survivor_key = keys["Survivor"]
    scoped_folder, grand_folder = folder(fid(parent_key)), folder(fid(grand_key))
    messages, _, _ = hierarchy(parent=grand_folder, kind=1)
    message_key = messages[0][0x65e00102]

    def collector(parent):
        _, handles = operation(b"\x7e\0\0\1\0", [parent, 0xffffffff])
        return handles[1]

    upload, scoped = collector(root), collector(scoped_folder)
    seen = replica + b"\6" + (1).to_bytes(6, "big") + b"\0"
    state_input(upload, 0x67960102, seen)

    def checkpoint(snapshot=False):
        _, handles = operation(b"\x82\0\0\1", [upload, 0xffffffff])
        if snapshot:
            return handles[1]
        tokens = download(handles[1]); release(handles[1])
        return dict(tokens[1:-1])

    before, frozen = checkpoint(), checkpoint(True)
    returned, _ = operation(b"\x7f\0\0" + struct.pack("<I", 3), [store])
    first = int.from_bytes(returned[22:], "big")
    def source(number):
        return replica + number.to_bytes(6, "big")
    future = source(first + 1000000)
    # Hard deletion discards hints attached to a permanently removed folder.
    long_id = source(first + 1) + b"\0\0"
    data = struct.pack("<I", 1) + long_id + long_id
    operation(b"\x93\0\0" + struct.pack("<H", len(data)) + data, [grand_folder])

    def delete(keys, target=upload, flags=3, code=0):
        values = struct.pack("<HII", 1, 0x00001102, len(keys))
        values += b"".join(struct.pack("<H", len(key)) + key for key in keys)
        returned, _ = operation(b"\x74\0\0" + bytes([flags]) + values, [target], code)
        assert len(returned) == 6

    boxes = jmap("Mailbox/get", {})
    delete([])
    delete([parent_key, replica + defaults[4].to_bytes(8, "little")[2:]], code=0x80070005)
    delete([parent_key, replica + defaults[6].to_bytes(8, "little")[2:]], code=0x80070005)
    delete([child_key, survivor_key], target=scoped, code=0x80040108)
    delete([parent_key], target=scoped, code=0x80070005)
    delete([parent_key], flags=1, code=0x80040102)
    delete([parent_key], flags=2, code=0x80040108)
    delete([child_key, message_key], code=0x80070057)
    delete([child_key, uuid.uuid4().bytes_le + grand_key[16:]], code=0x80070057)
    assert jmap("Mailbox/get", {}) == boxes and mail([kept, removed, root_mail]) == original and checkpoint() == before
    delete([child_key, source(first), future], target=scoped)
    remaining = jmap("Mailbox/get", {})
    assert {item["id"] for item in remaining["list"]}.isdisjoint({child, grand})
    assert {parent, survivor} <= {item["id"] for item in remaining["list"]}
    result = mail([kept, removed, root_mail]); assert result["notFound"] == [removed]
    kept_mail = next(item for item in result["list"] if item["id"] == kept)
    assert kept_mail["blobId"] == kept_blob and kept_mail["mailboxIds"] == {survivor: True}
    assert checkpoint() == before and dict(download(frozen)[1:-1]) == before
    release(frozen)

    def binary(tag, data):
        return struct.pack("<IH", tag, len(data)) + data
    def create_native(key, name, code):
        values = binary(0x65e10102, b"") + binary(0x65e00102, key) + struct.pack("<IQ", 0x30080040, 133700000000000003)
        values += binary(0x65e20102, origin + int.from_bytes(key[16:], "big").to_bytes(8, "big")) + binary(0x65e30102, b"")
        values += struct.pack("<I", 0x3001001f) + (name + "\0").encode("utf-16le")
        extra = struct.pack("<HI", 1, 0x3001001f) + "Ignored duplicate\0".encode("utf-16le")
        operation(b"\x73\0\0" + struct.pack("<H", 6) + values + extra, [upload], code)
    create_native(grand_key, "Cannot resurrect old folder", 0x80040800)
    create_native(source(first), "Cannot resurrect unknown deleted folder", 0x80040800)
    delete([parent_key, child_key, grand_key])
    assert mail([root_mail])["notFound"] == [root_mail]
    assert parent not in {item["id"] for item in jmap("Mailbox/get", {})["list"]}
    stable = jmap("Mailbox/get", {})
    delete([survivor_key], target=scoped, code=0x8004010f)
    assert jmap("Mailbox/get", {}) == stable
    folder(fid(child_key), 0x8004010f)
    _, deleted, _ = hierarchy(baseline)
    for key in [parent_key, child_key, grand_key]:
        assert contains(deleted[0x67e50102], b"\1\0", int.from_bytes(key[16:], "big"), guid=False)
    create_native(source(first + 1), "New after folder deletion", 0)
    stable = jmap("Mailbox/get", {})
    delete([parent_key, child_key, grand_key, source(first), future])
    assert jmap("Mailbox/get", {}) == stable
    assert mail([kept])["list"][0]["blobId"] == kept_blob
    assert client.call("Disconnect", b"\0" * 4)[0] == 0
    print("Independent native hierarchy hard deletes preserve subtree scope, defaults, shared MIME, checkpoints and permanent ID non-reuse.")

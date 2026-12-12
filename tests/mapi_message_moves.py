"""Native move wire semantics checked against independent ICS and JMAP clients."""
import base64
import http.client
import json
import struct
import uuid

from mapi_fx_clients import decode
from mapi_hierarchy import contains
from mapi_import_messages import predecessors


def run(port, fixture, tls, Client, path, connect, logon):
    replica = uuid.UUID(fixture["owner"]).bytes_le
    origin = uuid.uuid4().bytes_le
    auth = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()
    management = "Bearer " + fixture["management_token"]

    def request(url, data=None, method="POST", content_type="application/json", authorization=auth, expected=200, raw=False):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request(method, url, data, {"Authorization": authorization, "Content-Type": content_type})
        response = connection.getresponse(); status, body = response.status, response.read()
        connection.close()
        assert status == expected, (url, status, body[:200])
        return body if raw or not body else json.loads(body)

    def jmap(name, arguments):
        body = json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                           "methodCalls": [[name, {"accountId": fixture["owner"], **arguments}, "r"]]}).encode()
        result = request("/jmap", body)["methodResponses"][0]
        assert result[0] == name, result
        return result[1]

    client = Client(path)
    assert client.call("Connect", connect)[0] == 0

    def operation(body, handles, code=0):
        error, returned, output = client.rops(body, handles)
        assert error == 0 and struct.unpack_from("<I", returned, 2)[0] == code, (body[:8].hex(), error, returned[:40].hex(), hex(code))
        return returned, output

    returned, handles = operation(logon, [0xffffffff]); store = handles[0]
    defaults = struct.unpack_from("<13Q", returned, 7)

    def source(number):
        return replica + number.to_bytes(6, "big")

    def short(key):
        return int.from_bytes(b"\1\0" + key[16:], "little")

    def long(value):
        return replica + value.to_bytes(8, "little")[2:]

    def folder(fid):
        _, handles = operation(b"\2\0\0\1" + struct.pack("<Q", fid) + b"\0", [store, 0xffffffff])
        return handles[1]

    returned, _ = operation(b"\7\0\0" + struct.pack("<HHHI", 0, 1, 1, 0x36d70102), [store])
    assert returned[6] == 0 and struct.unpack_from("<H", returned, 7)[0] == 46
    entry = returned[9:]
    inbox_fid, sent_fid, drafts_fid = defaults[4], defaults[6], short(entry[22:44])
    inbox, sent, drafts = [folder(fid) for fid in (inbox_fid, sent_fid, drafts_fid)]
    boxes = jmap("Mailbox/get", {})["list"]
    box_ids = {item["role"]: item["id"] for item in boxes if item.get("role")}

    def append(subject, roles):
        raw = ("From: admin@example.test\r\nSubject: " + subject + "\r\nMIME-Version: 1.0\r\n"
               "Content-Type: multipart/mixed; boundary=keep\r\n\r\n--keep\r\nContent-Type: text/plain\r\n\r\n"
               "Preserve exact body bytes.\r\n--keep\r\nContent-Type: application/octet-stream\r\n"
               "Content-Disposition: attachment; filename=data.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n"
               "/wABAgME\r\n--keep--\r\n").encode()
        blob = request("/jmap/upload/" + fixture["owner"], raw, content_type="message/rfc822", expected=201)["blobId"]
        result = jmap("Email/import", {"emails": {"m": {"blobId": blob,
                        "mailboxIds": {box_ids[role]: True for role in roles}, "keywords": {"$seen": True, "$flagged": True}}}})
        return result["created"]["m"]["id"], blob, raw

    def emails(ids=None):
        return jmap("Email/get", {"ids": ids, "properties": ["id", "subject", "blobId", "mailboxIds", "keywords"]})

    def release(handle):
        assert client.rops(b"\1\0\0", [handle])[:2] == (0, b"")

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
        raise AssertionError("native move state did not finish")

    def contents(parent, state=None):
        body = b"\x70\0\0\1" + struct.pack("<BBHHIH", 1, 0x19, 0xa139, 0, 15, 0)
        _, handles = operation(body, [parent, 0xffffffff]); handle = handles[1]
        for tag, data in (state or {}).items():
            operation(b"\x75\0\0" + struct.pack("<II", tag, len(data)), [handle])
            if data:
                operation(b"\x76\0\0" + struct.pack("<I", len(data)) + data, [handle])
            operation(b"\x77\0\0", [handle])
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

    def header(parent, subject):
        rows = [row for row in contents(parent)[0] if row.get(0x0037001f) == subject]
        assert len(rows) == 1, (subject, rows)
        return rows[0]

    def collector(parent, contents=True):
        _, handles = operation(b"\x7e\0\0\1" + bytes([contents]), [parent, 0xffffffff])
        return handles[1]

    upload, sent_upload = collector(drafts), collector(sent)

    def checkpoint(handle=upload, frozen=False):
        _, handles = operation(b"\x82\0\0\1", [handle, 0xffffffff])
        if frozen:
            return handles[1]
        values = dict(download(handles[1])[1:-1]); release(handles[1])
        return values

    returned, _ = operation(b"\x7f\0\0" + struct.pack("<I", 12), [store])
    first = int.from_bytes(returned[22:], "big")

    def move(fields, handle=upload, code=0, following=False):
        wire = b"\x78\0\0" + b"".join(struct.pack("<I", len(value)) + value for value in fields)
        returned, _ = operation(wire + (b"\x7b\0\1" if following else b""), [handle, store], code)
        length = 6 if code else 14
        assert returned[:2] == b"\x78\0"
        if not code:
            assert returned[6:14] == b"\0" * 8
        assert returned[length:] == (b"\x7b\1" + b"\0" * 8 if following else b""), returned.hex()

    pure, blob, raw = append("Pure move", ["inbox"])
    old = header(inbox, "Pure move")
    _, _, baseline = contents(inbox)
    before_mail, before_state = emails([pure]), checkpoint()
    frozen = checkpoint(frozen=True)
    _, handles = operation(b"\3\0\0\1" + struct.pack("<HQBQ", 1252, inbox_fid, 0, short(old[0x65e00102])), [store, 0xffffffff])
    old_handle = handles[1]
    inbox_upload = collector(inbox)
    pending = struct.pack("<IH", 0x65e00102, 22) + old[0x65e00102]
    pending += struct.pack("<IQ", 0x30080040, 133700000000000003)
    for tag, value in [(0x65e20102, origin + (200).to_bytes(8, "big")), (0x65e30102, old[0x65e30102])]:
        pending += struct.pack("<IH", tag, len(value)) + value
    _, handles = operation(b"\x72\0\0\1\x40" + struct.pack("<H", 4) + pending, [inbox_upload, 0xffffffff])
    pending_handle = handles[1]
    fields = [long(defaults[4]), old[0x65e00102], old[0x65e30102], source(first), origin + (1).to_bytes(8, "big")]
    wire = b"\x78\0\0" + b"".join(struct.pack("<I", len(value)) + value for value in fields)
    assert client.rops(wire, [upload], maximum=27)[0] == 0x47d
    assert emails([pure]) == before_mail and checkpoint() == before_state
    for index, value, code in [(0, b"", 0x80070057), (1, uuid.uuid4().bytes_le + fields[1][16:], 0x80070057),
                               (2, b"", 0x80070057), (2, b"\x10" + replica, 0x80070057),
                               (2, b"\x11" + origin + b"\1", 0x80070057),
                               (3, source(first + 1000000), 0x80040800),
                               (3, long(defaults[4]), 0x80040800), (3, fields[1], 0x80070057),
                               (4, long(defaults[4]), 0x80070057), (4, origin, 0x80070057)]:
        changed = fields.copy(); changed[index] = value
        move(changed, code=code)
        assert emails([pure]) == before_mail and checkpoint() == before_state
    # Fail after the source has been removed and the new version written, at
    # the destination UID update. The complete transaction and ID claim roll back.
    request("/__test/moves-lock")
    move(fields, code=0x8004010b)
    request("/__test/moves-unlock")
    assert emails([pure]) == before_mail and checkpoint() == before_state
    move(fields, following=True)
    operation(b"\7\0\0" + struct.pack("<HHHI", 0, 1, 1, 0x0037001f), [old_handle], 0x8004010f)
    release(old_handle)
    operation(b"\x0c\0\0\1\2", [inbox, pending_handle], 0x80040800)
    release(pending_handle)
    current = header(drafts, "Pure move")
    assert current[0x65e00102] == source(first) and current[0x65e20102] == fields[4]
    assert current[0x30080040] == old[0x30080040]
    assert predecessors(current[0x65e30102], old[0x65e20102]) == current[0x65e30102]
    item = emails([pure])["list"][0]
    assert item["mailboxIds"] == {box_ids["drafts"]: True} and item["blobId"] == blob
    assert item["keywords"] == before_mail["list"][0]["keywords"]
    assert request(f'/jmap/download/{fixture["owner"]}/{blob}/move.eml', method="GET", raw=True) == raw
    state = checkpoint(); counter = int.from_bytes(current[0x67a40014].to_bytes(8, "little")[2:], "big")
    assert contains(state[0x67960102], replica, counter)
    assert all(state[tag] == before_state[tag] for tag in before_state if tag != 0x67960102)
    assert dict(download(frozen)[1:-1]) == before_state; release(frozen)
    _, deleted, _ = contents(inbox, baseline)
    assert contains(deleted[0x67e50102], b"\1\0", int.from_bytes(fields[1][16:], "big"), guid=False)
    # A new RPC retry reports the gone source without duplicating mail or
    # accepting the now-used target identifier for an unrelated future move.
    stable = emails()
    move(fields, code=0x80040800)
    assert emails() == stable and checkpoint() == state

    shared, shared_blob, _ = append("Shared label move", ["inbox", "sent"])
    old = header(inbox, "Shared label move"); other = header(sent, "Shared label move")
    fields = [long(defaults[4]), old[0x65e00102], old[0x65e30102], source(first + 1), origin + (2).to_bytes(8, "big")]
    move(fields)
    item = emails([shared])["list"][0]
    assert item["mailboxIds"] == {box_ids["drafts"]: True, box_ids["sent"]: True} and item["blobId"] == shared_blob
    assert header(sent, "Shared label move")[0x65e00102] == other[0x65e00102]

    collision, collision_blob, _ = append("Destination collision", ["inbox", "sent"])
    old = header(inbox, "Destination collision"); other = header(sent, "Destination collision")
    fields = [long(defaults[4]), old[0x65e00102], old[0x65e30102], source(first + 2), origin + (3).to_bytes(8, "big")]
    # A real additional Email is charged when the destination already contains
    # this logical Email. A net-zero move must still work at that same quota.
    used = request("/api/admin/overview", method="GET", authorization=management)["mail_bytes"]

    def quota(value):
        body = json.dumps({"display_name": "Administrator", "role": "admin", "active": True, "quota_bytes": value}).encode()
        request("/api/admin/users/" + fixture["owner"], body, method="PUT", authorization=management, expected=204)

    quota(used)
    stable, unchanged = emails(), checkpoint(sent_upload)
    move(fields, handle=sent_upload, code=0x8004060c)
    assert emails() == stable and checkpoint(sent_upload) == unchanged
    moving = header(drafts, "Pure move")
    move([long(drafts_fid), moving[0x65e00102], moving[0x65e30102], source(first + 3), origin + (4).to_bytes(8, "big")], handle=collector(inbox))
    assert emails([pure])["list"][0]["mailboxIds"] == {box_ids["inbox"]: True}
    quota(1073741824)
    move(fields, handle=sent_upload)
    collisions = [item for item in emails()["list"] if item["subject"] == "Destination collision"]
    assert len(collisions) == 2 and len({item["id"] for item in collisions}) == 2
    assert all(item["blobId"] == collision_blob and item["mailboxIds"] == {box_ids["sent"]: True} for item in collisions)
    rows = [row for row in contents(sent)[0] if row.get(0x0037001f) == "Destination collision"]
    assert {row[0x65e00102] for row in rows} == {source(first + 2), other[0x65e00102]}

    newer, newer_blob, _ = append("Newer client content", ["inbox"])
    old = header(inbox, "Newer client content")
    client_change = origin + (100).to_bytes(8, "big")
    client_history = predecessors(old[0x65e30102], client_change)
    fields = [long(defaults[4]), old[0x65e00102], client_history, source(first + 4), origin + (101).to_bytes(8, "big")]
    move(fields, code=0x00040821, following=True)
    moved = header(drafts, "Newer client content")
    assert len(moved[0x65e20102]) == 22 and moved[0x65e20102][:16] == replica
    assert origin not in moved[0x65e30102] and moved[0x30080040] == old[0x30080040]
    assert emails([newer])["list"][0]["blobId"] == newer_blob
    counter = int.from_bytes(moved[0x67a40014].to_bytes(8, "little")[2:], "big")
    assert contains(checkpoint()[0x67960102], replica, counter), "successful warning did not acknowledge the moved version"
    # The warning leaves the destination available for the missing content
    # upload. Its successful save replaces immutable MIME and retains its MID.
    def binary(tag, value):
        return struct.pack("<IH", tag, len(value)) + value

    values = binary(0x65e00102, source(first + 4)) + struct.pack("<IQ", 0x30080040, 133700000000000003)
    values += binary(0x65e20102, origin + (102).to_bytes(8, "big")) + binary(0x65e30102, moved[0x65e30102])
    _, handles = operation(b"\x72\0\0\1\x40" + struct.pack("<H", 4) + values, [upload, 0xffffffff]); editor = handles[1]
    values = struct.pack("<H", 2)
    for tag, value in [(0x0037001f, "Uploaded newer client content"), (0x1000001f, "Client content after successful move.")]:
        values += struct.pack("<I", tag) + (value + "\0").encode("utf-16le")
    operation(b"\x0a\0\0" + struct.pack("<H", len(values)) + values, [editor])
    operation(b"\x0c\0\0\1\2", [drafts, editor]); release(editor)
    saved = header(drafts, "Uploaded newer client content")
    assert saved[0x65e00102] == source(first + 4) and saved[0x30080040] == 133700000000000003
    # A server-newer body survives a client's older PCL; successful application
    # of the requested CK must retain the server's full predecessor history.
    fields = [long(drafts_fid), saved[0x65e00102], bytes([24]) + origin + (99).to_bytes(8, "big"), source(first + 5), origin + (100).to_bytes(8, "big")]
    move(fields, handle=sent_upload)
    saved_move = header(sent, "Uploaded newer client content")
    assert saved_move[0x65e20102] == fields[4]
    assert predecessors(saved_move[0x65e30102], saved[0x65e20102]) == saved_move[0x65e30102]
    assert saved_move[0x30080040] == 133700000000000003
    # Conflict originals must survive both sides of a destination collision.
    # This exercises the counter-bound manifest, not just ordinary MIME copies.
    append("Conflict seed", ["inbox", "sent"])
    seed = header(inbox, "Conflict seed")
    other = header(sent, "Conflict seed")
    source_upload = collector(inbox)

    def full_import(change, history, subject, modified, source_key=seed[0x65e00102]):
        values = binary(0x65e00102, source_key) + struct.pack("<IQ", 0x30080040, modified)
        values += binary(0x65e20102, change) + binary(0x65e30102, history)
        _, handles = operation(b"\x72\0\0\1\0" + struct.pack("<H", 4) + values, [source_upload, 0xffffffff])
        values = struct.pack("<H", 2)
        for tag, value in [(0x0037001f, subject), (0x1000001f, subject + " original content.")]:
            values += struct.pack("<I", tag) + (value + "\0").encode("utf-16le")
        operation(b"\x0a\0\0" + struct.pack("<H", len(values)) + values, [handles[1]])
        operation(b"\x0c\0\0\1\2", [inbox, handles[1]]); release(handles[1])

    first_origin, second_origin = uuid.uuid4().bytes_le, uuid.uuid4().bytes_le
    full_import(first_origin + (1).to_bytes(8, "big"), seed[0x65e30102], "Conflict original A", 133700000000000010)
    full_import(second_origin + (1).to_bytes(8, "big"), seed[0x65e30102], "Conflict original B", 133700000000000020)
    originals = [row for row in contents(inbox)[0] if row.get(0x0037001f, "").startswith("Conflict original")]
    assert len(originals) == 2 and {row[0x0037001f] for row in originals} == {"Conflict original A", "Conflict original B"}
    history = b""
    for row in originals:
        history = predecessors(history + row[0x65e30102], row[0x65e20102])
    fields = [long(inbox_fid), seed[0x65e00102], history, source(first + 6), origin + (104).to_bytes(8, "big")]
    blobs_before = {item["blobId"] for item in emails()["list"] if item["subject"] == "Conflict original B"}
    assert len(blobs_before) == 1
    move(fields, handle=sent_upload)
    moved_originals = [row for row in contents(sent)[0] if row.get(0x0037001f, "").startswith("Conflict original")]
    assert len(moved_originals) == 4
    expected = {(row[0x0037001f], row[0x65e20102], row[0x65e30102], row[0x30080040]) for row in originals}
    for mid in (source(first + 6), other[0x65e00102]):
        actual = {(row[0x0037001f], row[0x65e20102], row[0x65e30102], row[0x30080040]) for row in moved_originals if row[0x65e00102] == mid}
        assert actual == expected, "move lost or rewrote conflict originals"
    notes = [item for item in emails()["list"] if item["subject"] == "Conflict original B"]
    assert len(notes) == 2 and all(item["blobId"] in blobs_before and item["mailboxIds"] == {box_ids["sent"]: True} for item in notes)
    # Every explicitly allocated target is one-use across folders and sessions.
    unchanged = emails()
    old = header(inbox, "Pure move")
    move([long(defaults[4]), old[0x65e00102], old[0x65e30102], source(first + 5), origin + (103).to_bytes(8, "big")], code=0x80040800)
    assert emails() == unchanged
    unused = source(first + 7) + b"\0\0"
    declaration = struct.pack("<I", 1) + unused + unused
    operation(b"\x93\0\0" + struct.pack("<H", len(declaration)) + declaration, [drafts])
    fields = [long(inbox_fid), old[0x65e00102], old[0x65e30102], source(first + 7), origin + (105).to_bytes(8, "big")]
    move(fields, code=0x80040800)
    assert emails() == unchanged
    move(fields, handle=sent_upload)
    assert header(sent, "Pure move")[0x65e00102] == source(first + 7)
    append("Full predecessor history", ["inbox"])
    seed = header(inbox, "Full predecessor history")
    extra = b"".join(bytes([24]) + uuid.uuid4().bytes_le + (1).to_bytes(8, "big") for _ in range(126))
    history = predecessors(seed[0x65e30102] + extra)
    full_import(origin + (106).to_bytes(8, "big"), history, "Full predecessor history", 133700000000000030, seed[0x65e00102])
    unknown = uuid.uuid4().bytes_le
    fields = [long(inbox_fid), seed[0x65e00102], bytes([24]) + unknown + (1).to_bytes(8, "big"), source(first + 8), unknown + (2).to_bytes(8, "big")]
    # A warning does not store the client's unknown namespace. A full but
    # valid server PCL therefore still has room for its existing native GUID.
    move(fields, code=0x00040821)
    full = header(drafts, "Full predecessor history")
    assert unknown not in full[0x65e30102] and full[0x65e00102] == source(first + 8)
    assert client.call("Disconnect", b"\0" * 4)[0] == 0
    print("Independent native moves preserve immutable MIME, labels, quotas, lineage, atomic rollback, framing and newer-client content uploads.")

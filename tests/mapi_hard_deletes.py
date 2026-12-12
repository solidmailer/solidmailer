"""Native hard-delete batches cross-checked against the shared JMAP mail store."""
import base64
import http.client
import json
import struct
import uuid

from mapi_fx_clients import decode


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

    def folder(fid):
        _, handles = operation(b"\2\0\0\1" + struct.pack("<Q", fid) + b"\0", [store, 0xffffffff])
        return handles[1]

    inbox, other = folder(defaults[4]), folder(defaults[5])
    returned, _ = operation(b"\7\0\0" + struct.pack("<HHHI", 0, 1, 1, 0x3001001f), [other])
    assert returned[6] == 0
    other_name = returned[7:-2].decode("utf-16le")
    boxes = jmap("Mailbox/get", {})["list"]
    inbox_id = next(item["id"] for item in boxes if item["role"] == "inbox")
    other_id = next(item["id"] for item in boxes if item["name"] == other_name)

    def append(subject, mailbox_ids):
        raw = ("From: admin@example.test\r\nSubject: " + subject + "\r\n\r\nPreserved immutable bytes.\r\n").encode()
        blob = request("/jmap/upload/" + fixture["owner"], raw, "message/rfc822", 201)["blobId"]
        item = jmap("Email/import", {"emails": {"m": {"blobId": blob, "mailboxIds": dict.fromkeys(mailbox_ids, True)}}})["created"]["m"]
        return item["id"]

    kept = append("Keep another label", [inbox_id, other_id])
    removed = append("Only in INBOX", [inbox_id])
    unrelated = append("Only in other folder", [other_id])

    def get(ids):
        return jmap("Email/get", {"ids": ids, "properties": ["id", "subject", "blobId", "mailboxIds"]})

    original = get([kept, removed, unrelated])
    kept_blob = next(item["blobId"] for item in original["list"] if item["id"] == kept)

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
        raise AssertionError("native hard-delete state transfer did not finish")

    def sources(parent):
        body = b"\x70\0\0\1" + struct.pack("<BBHHIH", 1, 0x19, 0xa139, 0, 15, 0)
        _, handles = operation(body, [parent, 0xffffffff])
        values, header = {}, None
        for tag, value in download(handles[1]):
            if tag == 0x40120003:
                header = {}
            elif tag == 0x0037001f:
                values[value] = header[0x65e00102]
            elif header is not None:
                header[tag] = value
        assert client.rops(b"\1\0\0", [handles[1]])[:2] == (0, b"")
        return values

    keys, other_keys = sources(inbox), sources(other)
    first_key, second_key = keys["Keep another label"], keys["Only in INBOX"]
    other_key = other_keys["Only in other folder"]
    _, handles = operation(b"\x7e\0\0\1\1", [inbox, 0xffffffff])
    upload = handles[1]
    _, handles = operation(b"\x7e\0\0\1\1", [other, 0xffffffff])
    other_upload = handles[1]
    returned, _ = operation(b"\x7f\0\0" + struct.pack("<I", 4), [store])
    first = int.from_bytes(returned[22:], "big")

    def source(number):
        return replica + number.to_bytes(6, "big")

    def binary(tag, data):
        return struct.pack("<IH", tag, len(data)) + data

    def stage(number, target=upload, code=0):
        values = binary(0x65e00102, source(number)) + struct.pack("<IQ", 0x30080040, 133700000000000003)
        values += binary(0x65e20102, origin + number.to_bytes(8, "big")) + binary(0x65e30102, b"")
        _, handles = operation(b"\x72\0\0\1\x40" + struct.pack("<H", 4) + values, [target, 0xffffffff], code)
        return handles[1]

    def save(handle, parent, code=0):
        values = struct.pack("<HI", 1, 0x0037001f) + "New after delete\0".encode("utf-16le")
        operation(b"\x0a\0\0" + struct.pack("<H", len(values)) + values, [handle])
        operation(b"\x0c\0\0\1\2", [parent, handle], code)

    pending = stage(first)
    # Upload collectors accept Seen/read state. Given belongs to the client's
    # download state, and cannot be supplied to an upload collector.
    _, handles = operation(b"\x7e\0\0\1\1", [inbox, 0xffffffff])
    deletion = handles[1]
    pending_key, future = source(first), source(first + 1000000)
    seen = replica + b"\6" + (1).to_bytes(6, "big") + b"\0"
    operation(b"\x75\0\0" + struct.pack("<II", 0x67960102, len(seen)), [deletion])
    operation(b"\x76\0\0" + struct.pack("<I", len(seen)) + seen, [deletion])
    operation(b"\x77\0\0", [deletion])

    def checkpoint(snapshot=False):
        _, handles = operation(b"\x82\0\0\1", [deletion, 0xffffffff])
        if snapshot:
            return handles[1]
        tokens = download(handles[1])
        assert client.rops(b"\1\0\0", [handles[1]])[:2] == (0, b"")
        return dict(tokens[1:-1])

    before = checkpoint()
    frozen = checkpoint(True)

    def delete(keys, flags=2, code=0, handle=deletion):
        values = struct.pack("<HI", 1, 0x00001102) + struct.pack("<I", len(keys))
        values += b"".join(struct.pack("<H", len(key)) + key for key in keys)
        returned, _ = operation(b"\x74\0\0" + bytes([flags]) + values, [handle], code)
        assert len(returned) == 6

    operation(b"\x74\0\0\2\0\0", [deletion], 0x80070057)
    delete([])
    delete([first_key], flags=4, code=0x80070057)
    delete([first_key], flags=3, code=0x80040108)
    delete([first_key], handle=inbox, code=0x80040108)
    # Until retained soft deletion is implemented, a soft request must never be
    # silently converted into a destructive hard deletion.
    delete([first_key], flags=0, code=0x80040102)
    delete([first_key, uuid.uuid4().bytes_le + second_key[16:]], code=0x80070057)
    delete([first_key, second_key[:-1]], code=0x80070057)
    delete([first_key, replica + defaults[4].to_bytes(8, "little")[2:]], code=0x80070057)
    assert get([kept, removed, unrelated]) == original and checkpoint() == before
    delete([other_key])
    assert get([kept, removed, unrelated]) == original, "a scoped delete removed another folder's message"
    delete([first_key, second_key, pending_key, first_key, future])
    result = get([kept, removed, unrelated])
    assert result["notFound"] == [removed]
    kept_mail = next(item for item in result["list"] if item["id"] == kept)
    assert kept_mail["blobId"] == kept_blob and kept_mail["mailboxIds"] == {other_id: True}
    assert next(item for item in result["list"] if item["id"] == unrelated)["mailboxIds"] == {other_id: True}
    after = checkpoint()
    assert after == before, "a deletion incorrectly acknowledged content or read changes"
    assert dict(download(frozen)[1:-1]) == before, "a deletion changed an earlier checkpoint snapshot"
    save(pending, inbox, 0x80040800)
    stage(first, code=0x80040800)
    stage(first, other_upload, 0x80040800)
    save(stage(first + 1), inbox)
    stable = jmap("Email/query", {})
    delete([first_key, second_key, pending_key, future])
    assert jmap("Email/query", {}) == stable, "an already completed deletion changed mail again"
    # Unused-ID hint storage must not stop deleting real mail. Its full budget
    # must remain independent of native hard deletes' non-reuse guarantees.
    returned, _ = operation(b"\x7f\0\0" + struct.pack("<I", 8192), [store])
    block = int.from_bytes(returned[22:], "big")
    def declare(ranges):
        data = struct.pack("<I", len(ranges))
        for low, high in ranges:
            data += replica + low.to_bytes(6, "big") + b"\0\0" + replica + high.to_bytes(6, "big") + b"\0\0"
        operation(b"\x93\0\0" + struct.pack("<H", len(data)) + data, [other])
    for batch in range(4):
        declare([(block + 2 * index, block + 2 * index) for index in range(batch * 1024, (batch + 1) * 1024)])
    delete([other_key], handle=other_upload)
    assert get([unrelated])["notFound"] == [unrelated]
    assert get([kept])["list"][0]["blobId"] == kept_blob
    # The account-wide free-ID interval budget is separate from unused-ID hint
    # storage. A failure here must leave live mail and ID bookkeeping intact.
    returned, _ = operation(b"\x7f\0\0" + struct.pack("<I", 8192), [store])
    fragmented = int.from_bytes(returned[22:], "big")
    for batch in range(3):
        delete([source(fragmented + 2 * index) for index in range(batch * 1024, (batch + 1) * 1024)])
    doomed = [source(fragmented + 2 * index) for index in range(3072, 4096)]
    doomed.append(other_keys["Keep another label"])
    before_fragment = get([kept])
    delete(doomed, code=0x8004060c, handle=other_upload)
    assert get([kept]) == before_fragment, "free-ID quota failure deleted live mail"
    pending_after_rejection = stage(fragmented + 6144, other_upload)
    # Consuming the neighboring unused odd IDs collapses free intervals. The
    # same rejected batch can then commit while the hint budget stays full.
    delete([source(fragmented + 2 * index + 1) for index in range(1024)])
    delete(doomed, handle=other_upload)
    assert get([kept])["notFound"] == [kept]
    save(pending_after_rejection, other, 0x80040800)
    assert client.call("Disconnect", b"\0" * 4)[0] == 0
    print("Independent native hard-delete batches preserve shared labels, state snapshots, atomic rejection and private-upload fences.")

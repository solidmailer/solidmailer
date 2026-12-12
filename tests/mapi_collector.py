"""Independent upload collector state and mixed read imports over actual TLS."""
import base64
import http.client
import json
import struct
import uuid

from mapi_fx_clients import decode
from mapi_hierarchy import contains

GIVEN, SEEN, FAI, READ = 0x40170003, 0x67960102, 0x67da0102, 0x67d20102


def run(port, fixture, tls, Client, path, connect, logon):
    auth = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()

    def request(url, data, content_type="application/json", expected=200):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request("POST", url, data, {"Authorization": auth, "Content-Type": content_type})
        response = connection.getresponse()
        status, wire = response.status, response.read()
        connection.close()
        assert status == expected, (status, wire[:200])
        return json.loads(wire)

    def jmap(name, arguments):
        result = request("/jmap", json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                         "methodCalls": [[name, {"accountId": fixture["owner"], **arguments}, "r"]]}).encode())["methodResponses"][0]
        assert result[0] == name, result
        return result[1]

    inbox = next(item["id"] for item in jmap("Mailbox/get", {})["list"] if item["role"] == "inbox")
    shared = jmap("Mailbox/set", {"create": {"s": {"name": "Shared view"}}})["created"]["s"]["id"]
    ids = {}
    for subject in ("One", "Two"):
        raw = ("From: admin@example.test\r\nSubject: " + subject + "\r\n\r\nBody.\r\n").encode()
        if subject == "One":
            raw = (b"From: admin@example.test\r\nTo: Previous <previous@example.test>\r\nSubject: One\r\n"
                   b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=before\r\n\r\n"
                   b"--before\r\nContent-Type: text/plain\r\n\r\nPrevious body.\r\n"
                   b"--before\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=before.bin\r\n\r\nPrevious attachment.\r\n--before--\r\n")
        blob = request("/jmap/upload/" + fixture["owner"], raw, "message/rfc822", 201)["blobId"]
        boxes = {inbox: True, **({shared: True} if subject == "One" else {})}
        ids[subject] = jmap("Email/import", {"emails": {"n": {"blobId": blob, "mailboxIds": boxes}}})["created"]["n"]["id"]

    def flags():
        value = jmap("Email/get", {"ids": list(ids.values()), "properties": ["id", "keywords"]})
        return {subject: next(item for item in value["list"] if item["id"] == eid)["keywords"].get("$seen", False)
                for subject, eid in ids.items()}, value["state"]

    client = Client(path)
    assert client.call("Connect", connect)[0] == 0
    error, returned, handles = client.rops(logon, [0xffffffff])
    assert error == 0 and returned[:6] == b"\xfe\0" + b"\0" * 4
    defaults = struct.unpack_from("<13Q", returned, 7)
    store = handles[0]
    live = {store}

    def operation(body, handles, code=0):
        error, returned, result = client.rops(body, handles)
        assert error == 0 and struct.unpack_from("<I", returned, 2)[0] == code, (body[:8].hex(), error, returned[:30].hex(), hex(code))
        return returned, result

    _, handles = operation(b"\2\0\0\1" + struct.pack("<Q", defaults[4]) + b"\0", [handles[0], 0xffffffff])
    folder = handles[1]
    live.add(folder)

    def release(handle):
        assert client.rops(b"\1\0\0", [handle])[:2] == (0, b"")
        live.remove(handle)

    def download(handle):
        wire = b""
        cuts = []
        for _ in range(1000):
            returned, _ = operation(b"\x4e\0\0" + struct.pack("<H", 65000), [handle])
            status, _, _, reserved, length = struct.unpack_from("<HHHBH", returned, 6)
            assert status in (1, 2, 3) and reserved == 0 and len(returned) == 15 + length
            wire += returned[15:]
            if length:
                cuts.append(len(wire))
            if status == 3:
                return decode(wire, cuts, synchronization=True)
        raise AssertionError("collector download did not finish")

    def input_state(handle, state):
        for tag, wire in state.items():
            operation(b"\x75\0\0" + struct.pack("<II", tag, len(wire)), [handle])
            if wire:
                operation(b"\x76\0\0" + struct.pack("<I", len(wire)) + wire, [handle])
            operation(b"\x77\0\0", [handle])

    def checkpoint(handle, read=True):
        _, handles = operation(b"\x82\0\0\1", [handle, 0xffffffff])
        live.add(handles[1])
        if not read:
            return handles[1]
        tokens = download(handles[1])
        release(handles[1])
        assert tokens[0] == (0x403a0003, None) and tokens[-1] == (0x403b0003, None)
        return dict(tokens[1:-1])

    def contents(state=None, flags=0x129, restriction=b""):
        configure = b"\x70\0\0\1" + struct.pack("<BBHH", 1, 9, flags, len(restriction)) + restriction + struct.pack("<IH", 5, 0)
        _, handles = operation(configure, [folder, 0xffffffff])
        handle = handles[1]
        live.add(handle)
        if state is not None:
            input_state(handle, state)
        tokens = download(handle)
        state = checkpoint(handle)
        release(handle)
        return tokens, state

    initial, baseline = contents()
    keys, numbers, headers = {}, {}, {}
    current, header = None, False
    for tag, value in initial:
        if tag == 0x40120003:
            current, header = {}, True
        elif tag == 0x40150003:
            header = False
        elif header:
            current[tag] = value
        elif tag == 0x0037001f:
            keys[value] = current[0x65e00102]
            numbers[value] = current[0x67a40014]
            headers[value] = current.copy()
    assert set(keys) == {"One", "Two"}

    def collector(contents=True):
        _, handles = operation(b"\x7e\0\0\1" + bytes([contents]), [folder, 0xffffffff])
        live.add(handles[1])
        return handles[1]

    def read(handle, rows, code=0):
        wire = b"".join(struct.pack("<H", len(key)) + key + bytes([seen]) for key, seen in rows)
        operation(b"\x80\0\0" + struct.pack("<H", len(wire)) + wire, [handle], code)

    upload = collector()
    empty = checkpoint(upload)
    assert empty == {SEEN: b"", FAI: b"", READ: b""}
    operation(b"\x75\0\0" + struct.pack("<II", GIVEN, 0), [upload], 0x80070057)
    input_state(upload, {tag: value for tag, value in baseline.items() if tag != GIVEN})
    before = checkpoint(upload)
    old = checkpoint(upload, read=False)
    foreign = uuid.uuid4().bytes_le + keys["Two"][16:]
    read(upload, [(keys["One"], True), (foreign, False)], 0x80070057)
    assert flags()[0] == {"One": False, "Two": False} and checkpoint(upload) == before
    read(upload, [], 0x80070057)
    hierarchy = collector(False)
    assert checkpoint(hierarchy) == {SEEN: b""}
    read(hierarchy, [(keys["One"], True)], 0x80040108)
    release(hierarchy)

    read(upload, [(keys["One"], True), (keys["Two"], False)])
    assert flags()[0] == {"One": True, "Two": False}
    after = checkpoint(upload)
    tokens = download(old)
    release(old)
    assert dict(tokens[1:-1]) == before, "later read imports changed an older checkpoint"
    suppressed, _ = contents({**baseline, READ: after[READ]})
    assert not any(tag in (0x40120003, 0x402f0003) for tag, _ in suppressed)
    changed, _ = contents(baseline)
    assert not any(tag == 0x40120003 for tag, _ in changed), "read import changed the content version"
    reads = dict((tag, value) for tag, value in changed if tag == 0x402d0102)
    assert contains(reads[0x402d0102], b"\1\0", int.from_bytes(keys["One"][16:], "big"), guid=False)
    _, state = flags()
    read(upload, [(keys["One"], True)])
    assert flags()[1] == state and checkpoint(upload) == after, "no-op import allocated another read version"
    read(upload, [(keys["One"], False), (keys["Two"], True)])
    assert flags()[0] == {"One": False, "Two": True}
    operation(b"\x75\0\0" + struct.pack("<II", READ, 0), [upload], 0x80040102)
    import mapi_import_messages
    mapi_import_messages.run(fixture,store,folder,defaults[4],upload,operation,checkpoint,contents,jmap,live,release,headers)
    for handle in list(live):
        release(handle)
    assert client.call("Disconnect", b"\0" * 4)[0] == 0
    print("Independent upload collectors preserve shared read flags, content versions, atomic validation and checkpoint snapshots.")

"""Independent native sync metadata checks; the Rust parent verifies the DB too."""
import struct
import uuid
import base64
import http.client
import json


def run(port, fixture, tls, Client, path, connect, logon):
    mid = int.from_bytes(b"\1\0" + fixture["sync_mid_counter"].to_bytes(6, "big"), "little")
    client = Client(path)
    assert client.call("Connect", connect)[0] == 0
    _, logged, handles = client.rops(logon, [0xffffffff])
    store = handles[0]
    folders = struct.unpack_from("<13Q", logged, 7)
    _, opened, handles = client.rops(b"\2\0\0\1" + struct.pack("<Q", folders[4]) + b"\0", [store, 0xffffffff])
    assert opened == b"\2\1" + b"\0" * 6
    inbox = handles[1]
    _, opened, handles = client.rops(b"\3\0\0\1" + struct.pack("<HQBQ", 0x0fff, folders[4], 1, mid), [store, 0xffffffff])
    assert opened[:6] == b"\3\1" + b"\0" * 4, opened[:6].hex()
    message = handles[1]
    tags = [0x67a40014, 0x65e20102, 0x65e30102, 0x30080040]

    def properties(handle):
        _, response, _ = client.rops(b"\7\0\0" + struct.pack("<HHH", 0, 1, len(tags)) + struct.pack("<4I", *tags), [handle])
        assert response[:7] == b"\7\0" + b"\0" * 5, response[:7].hex()
        offset, values = 7, []
        for tag in tags:
            if tag & 0xffff in (0x14, 0x40):
                values.append(struct.unpack_from("<Q", response, offset)[0])
                offset += 8
            else:
                size, = struct.unpack_from("<H", response, offset)
                values.append(response[offset + 2:offset + 2 + size])
                offset += size + 2
        assert offset == len(response)
        assert values[1] == uuid.UUID(fixture["owner"]).bytes_le + struct.pack("<Q", values[0])[2:]
        assert values[2] == b"\x16" + values[1]
        return values

    original = properties(message)
    folder_before = properties(inbox)
    assert client.rops(b"\x11\0\0\1\0", [inbox, message])[1] == b"\x11\0" + b"\0" * 5
    assert properties(message) == original, "no-op read changed content provenance"
    assert properties(inbox) == folder_before

    value = struct.pack("<HI", 1, 0x0037001f) + "Native sync version save\0".encode("utf-16le")
    assert client.rops(b"\x0a\0\0" + struct.pack("<H", len(value)) + value, [message])[1] == b"\x0a\0" + b"\0" * 6
    _, saved, _ = client.rops(b"\x0c\0\0\1\1", [inbox, message])
    assert saved == b"\x0c\0" + b"\0" * 4 + b"\1" + struct.pack("<Q", mid)
    current = properties(message)
    assert int.from_bytes(current[1][16:], "big") > int.from_bytes(original[1][16:], "big")
    assert current[3] >= original[3]
    assert properties(inbox) == folder_before, "saving message MIME changed the containing folder's hierarchy version"

    # A virtual IPM parent also has a durable change key. Creating a child
    # versions it; merely reopening its properties must not allocate a version.
    _, opened, handles = client.rops(b"\2\0\0\1" + struct.pack("<Q", folders[3]) + b"\0", [store, 0xffffffff])
    assert opened == b"\2\1" + b"\0" * 6
    ipm = handles[1]
    before = properties(ipm)
    assert properties(ipm) == before
    def mailbox(arguments):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        authorization = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()
        connection.request("POST", "/jmap", json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [["Mailbox/set", {"accountId": fixture["owner"], **arguments}, "c"]]}).encode(),
            {"Authorization": authorization, "Content-Type": "application/json"})
        response = connection.getresponse()
        result = json.loads(response.read())["methodResponses"][0]
        assert response.status == 200 and result[0] == "Mailbox/set", result
        connection.close()
        return result[1]
    child = mailbox({"create": {"n": {"name": "Native parent version child"}}})["created"]["n"]["id"]
    after_create = properties(ipm)
    assert int.from_bytes(after_create[1][16:], "big") > int.from_bytes(before[1][16:], "big")
    assert mailbox({"destroy": [child]})["destroyed"] == [child]
    after_delete = properties(ipm)
    assert int.from_bytes(after_delete[1][16:], "big") > int.from_bytes(after_create[1][16:], "big")
    _, opened, handles = client.rops(b"\4\0\0\1\x50", [ipm, 0xffffffff])
    assert opened[:6] == b"\4\1" + b"\0" * 4
    table = handles[1]
    table_tags = [0x67480014] + tags
    assert client.rops(b"\x12\0\0\0" + struct.pack("<H", len(table_tags)) + struct.pack("<5I", *table_tags), [table])[1] == b"\x12\0" + b"\0" * 5
    _, response, _ = client.rops(b"\x15\0\0\0\1\x40\0", [table])
    assert response[:6] == b"\x15\0" + b"\0" * 4
    _, count = struct.unpack_from("<BH", response, 6)
    offset, inbox_row = 9, None
    for _ in range(count):
        assert response[offset] == 0
        fid, cn = struct.unpack_from("<QQ", response, offset + 1)
        offset += 17
        binary = []
        for _ in range(2):
            size, = struct.unpack_from("<H", response, offset)
            binary.append(response[offset + 2:offset + 2 + size])
            offset += size + 2
        modified, = struct.unpack_from("<Q", response, offset)
        offset += 8
        if fid == folders[4]:
            inbox_row = [cn, *binary, modified]
    assert offset == len(response) and inbox_row == properties(inbox), "hierarchy cells disagree with folder change keys"
    client.rops(b"\1\0\0", [table])
    assert client.call("Disconnect", b"\0" * 4)[0] == 0
    print("Native message/folder change keys and PCLs survive read no-ops; content saves retain the native MID.")

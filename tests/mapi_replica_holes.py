"""Unused offline IDs remain compressed, durable and local to their folder."""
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

    def opened():
        client = Client(path)
        assert client.call("Connect", connect)[0] == 0
        error, returned, handles = client.rops(logon, [0xffffffff])
        assert error == 0 and returned[:6] == b"\xfe\0" + b"\0" * 4
        return client, handles[0], struct.unpack_from("<13Q", returned, 7)

    client, store, defaults = opened()

    def operation(body, handles, code=0, selected=None):
        error, returned, output = (selected or client).rops(body, handles)
        assert error == 0 and struct.unpack_from("<I", returned, 2)[0] == code, (body[:8].hex(), error, returned[:32].hex(), hex(code))
        return returned, output

    def folder(fid, selected=None, handle=None):
        _, handles = operation(b"\2\0\0\1" + struct.pack("<Q", fid) + b"\0", [store if handle is None else handle, 0xffffffff], selected=selected)
        return handles[1]

    def collector(handle):
        _, handles = operation(b"\x7e\0\0\1\1", [handle, 0xffffffff])
        return handles[1]

    inbox, other = folder(defaults[4]), folder(defaults[5])
    upload, other_upload = collector(inbox), collector(other)
    returned, _ = operation(b"\x7f\0\0" + struct.pack("<I", 65536), [store])
    assert returned[6:22] == replica
    first = int.from_bytes(returned[22:], "big")

    def binary(tag, value):
        return struct.pack("<IH", tag, len(value)) + value

    def stage(number, target=upload, code=0):
        source = replica + number.to_bytes(6, "big")
        values = binary(0x65e00102, source) + struct.pack("<IQ", 0x30080040, 133700000000000003)
        values += binary(0x65e20102, origin + number.to_bytes(8, "big")) + binary(0x65e30102, b"")
        _, handles = operation(b"\x72\0\0\1\x40" + struct.pack("<H", 4) + values, [target, 0xffffffff], code)
        return handles[1]

    def save(handle, parent, code=0):
        encoded = struct.pack("<H", 2)
        for tag, text in [(0x0037001f, "Scoped unused ID"), (0x1000001f, "An independent native upload.")]:
            encoded += struct.pack("<I", tag) + (text + "\0").encode("utf-16le")
        operation(b"\x0a\0\0" + struct.pack("<H", len(encoded)) + encoded, [handle])
        returned, _ = operation(b"\x0c\0\0\1\2", [parent, handle], code)
        if not code:
            return struct.unpack_from("<Q", returned, 7)[0]

    def declare(ranges, code=0, selected=None, handle=None):
        data = struct.pack("<I", len(ranges))
        for low, high, guid in ranges:
            data += guid + low.to_bytes(6, "big") + b"\0\0" + guid + high.to_bytes(6, "big") + b"\0\0"
        returned, _ = operation(b"\x93\0\0" + struct.pack("<H", len(data)) + data, [inbox if handle is None else handle], code, selected)
        assert len(returned) == 6

    pending = stage(first)
    # The complete batch must be validated before any range is installed.
    declare([(first + 1, first + 1, replica), (first + 1000000, first + 1000000, replica)], 0x80070057)
    saved = save(stage(first + 1), inbox)
    assert saved.to_bytes(8, "little")[2:] == (first + 1).to_bytes(6, "big")
    # A range that overlaps a live object must not hide/delete that message.
    declare([(first, first + 65535, replica)], 0x80070057)
    declare([(first, first, uuid.uuid4().bytes_le)], 0x80070057)
    declare([(first, first, replica)], 0x80040108, handle=store)
    concurrent, concurrent_store, _ = opened()
    concurrent_inbox = folder(defaults[4], concurrent, concurrent_store)
    declare([(first, first, replica)], selected=concurrent, handle=concurrent_inbox)
    assert concurrent.call("Disconnect", b"\0" * 4)[0] == 0
    save(pending, inbox, 0x80040800)
    stage(first, code=0x80040800)
    # A declaration for INBOX does not consume an ID globally. The client can
    # still assign it to a different folder in the future.
    save(stage(first, other_upload), other)
    # Use the rest of the block as one large range; never expand all 65k IDs.
    declare([(first + 2, first + 65535, replica)])
    declare([(first + 2, first + 65535, replica)])
    # Delete the two real messages, then include their previously issued IDs.
    connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
    def jmap(name, arguments):
        body = json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [[name, {"accountId": fixture["owner"], **arguments}, "r"]]}).encode()
        connection.request("POST", "/jmap", body, {"Authorization": auth, "Content-Type": "application/json"})
        response = connection.getresponse(); result = json.loads(response.read())["methodResponses"][0]
        assert response.status == 200 and result[0] == name, result
        return result[1]
    ids = jmap("Email/query", {})["ids"]
    mails = jmap("Email/get", {"ids": ids, "properties": ["id", "subject"]})["list"]
    ids = [item["id"] for item in mails if item["subject"] == "Scoped unused ID"]
    assert len(ids) == 2, "unused-ID declaration affected live messages"
    assert len(jmap("Email/set", {"destroy": ids})["destroyed"]) == 2
    connection.close()
    declare([(first, first + 65535, replica)])
    # A client that had assigned this entire block receives one compressed
    # deletion range. The final Given state must no longer include those IDs.
    request = b"\x70\0\0\1" + struct.pack("<BBHHIH", 1, 0x19, 0xa139, 0, 15, 0)
    _, handles = operation(request, [inbox, 0xffffffff])
    sync = handles[1]
    given = replica + b"\x52" + first.to_bytes(6, "big") + (first + 65535).to_bytes(6, "big") + b"\0"
    operation(b"\x75\0\0" + struct.pack("<II", 0x40170003, len(given)), [sync])
    operation(b"\x76\0\0" + struct.pack("<I", len(given)) + given, [sync])
    operation(b"\x77\0\0", [sync])
    wire, cuts = b"", []
    for _ in range(1000):
        returned, _ = operation(b"\x4e\0\0" + struct.pack("<H", 65000), [sync])
        status, _, _, _, size = struct.unpack_from("<HHHBH", returned, 6)
        assert size == len(returned) - 15
        wire += returned[15:]
        if size:
            cuts.append(len(wire))
        if status == 3:
            break
    else:
        raise AssertionError("unused-ID synchronization did not finish")
    tokens = dict(decode(wire, cuts, synchronization=True))
    deleted = tokens[0x67e50102]
    assert len(deleted) < 32 and contains(deleted, b"\1\0", first, guid=False) and contains(deleted, b"\1\0", first + 65535, guid=False)
    assert not contains(tokens[0x40170003], replica, first)
    # Fill the stored interval limit with actual reserved IDs. A rejected extra
    # interval must not become a hidden declaration or consume the reservation.
    returned, _ = operation(b"\x7f\0\0" + struct.pack("<I", 8194), [store])
    second = int.from_bytes(returned[22:], "big")
    for batch in range(4):
        ranges = [(second + 2 * index, second + 2 * index, replica) for index in range(batch * 1024, (batch + 1) * 1024)]
        declare(ranges, handle=other)
    declare([(second + 8192, second + 8192, replica)], 0x8004060c, handle=other)
    save(stage(second + 8192, other_upload), other)
    # A wider interval may merge the 4,096 fragments and free the interval
    # budget. Its storage and request cost depend on ranges, not ID count.
    declare([(second, second + 8191, replica)], handle=other)
    assert client.call("Disconnect", b"\0" * 4)[0] == 0
    reopened, new_store, _ = opened()
    new_inbox = folder(defaults[4], reopened, new_store)
    declare([(first, first + 65535, replica)], selected=reopened, handle=new_inbox)
    assert reopened.call("Disconnect", b"\0" * 4)[0] == 0
    print("Independent native unused-ID declarations preserve scope, bounded ranges, retries, atomic rejection and open-upload fences.")

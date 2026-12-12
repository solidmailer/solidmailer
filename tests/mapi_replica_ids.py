"""Independent offline ID range framing and concurrency over actual TLS."""
import base64
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import struct
import uuid


def run(port, fixture, tls, Client, path, connect, logon):
    auth = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()
    replica = uuid.UUID(fixture["owner"]).bytes_le

    def request(url, data=None, content_type="application/json"):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request("POST", url, data, {"Authorization": auth, "Content-Type": content_type})
        response = connection.getresponse()
        status, wire = response.status, response.read()
        connection.close()
        assert status in (200, 201), (status, wire[:200])
        return json.loads(wire)

    def jmap(name, arguments):
        wire = json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                           "methodCalls": [[name, {"accountId": fixture["owner"], **arguments}, "r"]]}).encode()
        result = request("/jmap", wire)["methodResponses"][0]
        assert result[0] == name, result
        return result[1]

    inbox = next(item["id"] for item in jmap("Mailbox/get", {})["list"] if item["role"] == "inbox")
    blob = request("/jmap/upload/" + fixture["owner"], b"From: admin@example.test\r\nSubject: Concurrent allocation\r\n\r\nBody.\r\n", "message/rfc822")["blobId"]

    def opened():
        client = Client(path)
        assert client.call("Connect", connect)[0] == 0
        error, returned, handles = client.rops(logon, [0xffffffff])
        assert error == 0 and returned[:6] == b"\xfe\0" + b"\0" * 4
        return client, handles[0]

    client, store = opened()

    def reserve(client, store, count, code=0):
        error, returned, handles = client.rops(b"\x7f\0\0" + struct.pack("<I", count), [store])
        assert error == 0 and handles == [store]
        assert returned[:6] == b"\x7f\0" + struct.pack("<I", code), returned[:30].hex()
        if code:
            assert len(returned) == 6
            return None
        assert len(returned) == 28 and returned[6:22] == replica
        first = int.from_bytes(returned[22:], "big")
        assert 0 < first <= first + count - 1 < 1 << 48
        return first, first + count

    reserve(client, store, 0, code=0x80070057)
    reserve(client, store, 65537, code=0x80070057)
    a = reserve(client, store, 65536)
    b = reserve(client, store, 512)
    assert a[1] == b[0], "a second allocation skipped the uncalled sequence boundary"
    request("/__test/replica-lock")
    reserve(client, store, 512, code=0x8004010b)
    request("/__test/replica-unlock")
    c = reserve(client, store, 17)
    assert b[1] == c[0], "a failed reservation advanced the acknowledged sequence boundary"

    def allocations():
        other, handle = opened()
        result = [reserve(other, handle, 512) for _ in range(4)]
        assert other.call("Disconnect", b"\0" * 4)[0] == 0
        return result

    def appends():
        for _ in range(4):
            emails = {str(index): {"blobId": blob, "mailboxIds": {inbox: True}} for index in range(4)}
            assert len(jmap("Email/import", {"emails": emails})["created"]) == 4
        return []

    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = [executor.submit(allocations), executor.submit(appends), executor.submit(allocations), executor.submit(appends)]
        ranges = [a, b, c] + [interval for future in futures for interval in future.result()]
    ranges.sort()
    assert all(previous[1] <= current[0] for previous, current in zip(ranges, ranges[1:])), "client ID reservations overlap"
    assert client.call("Disconnect", b"\0" * 4)[0] == 0
    print("Independent native client IDs preserve framing, full-sized batches, retries and concurrent server allocation.")

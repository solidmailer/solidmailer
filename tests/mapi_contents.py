"""Independent contents ICS framing/state checks through the public TLS APIs."""
import base64
import datetime
import http.client
import itertools
import json
import struct
import uuid

from mapi_fx_clients import decode
from mapi_hierarchy import contains, idsets

GIVEN, SEEN, FAI, READ = 0x40170003, 0x67960102, 0x67da0102, 0x67d20102
TAGS = (GIVEN, SEEN, FAI, READ)


def counter(mid):
    return int.from_bytes(mid.to_bytes(8, "little")[2:], "big")


def run(port, fixture, tls, Client, path, connect, logon):
    auth = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()
    replica = uuid.UUID(fixture["owner"]).bytes_le

    def request(method, url, data=None, headers=None, expected=200):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request(method, url, data, {"Authorization": auth, **(headers or {})})
        response = connection.getresponse()
        status, wire = response.status, response.read()
        connection.close()
        assert status == expected, (status, wire[:200])
        return json.loads(wire)

    def jmap(name, arguments):
        body = {"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                "methodCalls": [[name, {"accountId": fixture["owner"], **arguments}, "s"]]}
        result = request("POST", "/jmap", json.dumps(body).encode(), {"Content-Type": "application/json"})["methodResponses"][0]
        assert result[0] == name, result
        return result[1]

    inbox = next(box["id"] for box in jmap("Mailbox/get", {})["list"] if box["role"] == "inbox")

    def append(subject, day, text=None):
        raw = ("From: admin@example.test\r\nTo: receiver@example.test\r\nSubject: " + subject
               + "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
               + (text or subject + " body") + "\r\n").encode()
        blob = request("POST", "/jmap/upload/" + fixture["owner"], raw,
                       {"Content-Type": "message/rfc822"}, expected=201)["blobId"]
        result = jmap("Email/import", {"emails": {"new": {"blobId": blob, "mailboxIds": {inbox: True},
                       "receivedAt": f"2026-12-{day:02d}T12:00:00Z"}}})
        return result["created"]["new"]["id"]

    a = append("Newest captured", 10, "snapshot-body-" * 6000)
    b = append("Middle", 9)
    c = append("Oldest", 8)
    client = Client(path)
    assert client.call("Connect", connect)[0] == 0
    error, logged, handles = client.rops(logon, [0xffffffff])
    assert error == 0 and logged[:6] == b"\xfe\0\0\0\0\0"
    defaults = struct.unpack_from("<13Q", logged, 7)
    store = handles[0]
    live = set()

    def operation(body, handles, code=0):
        error, returned, output = client.rops(body, handles)
        assert error == 0 and struct.unpack_from("<I", returned, 2)[0] == code, (body[:8].hex(), error, returned[:30].hex(), hex(code))
        return returned, output

    _, opened = operation(b"\2\0\0\1" + struct.pack("<Q", defaults[4]) + b"\0", [store, 0xffffffff])
    folder = opened[1]
    live.add(folder)

    def release(handle):
        error, returned, _ = client.rops(b"\1\0\0", [handle])
        assert error == 0 and not returned
        live.discard(handle)

    def configure(state=None, flags=0xa139, extra=15, options=0x19, tags=(), restriction=b"", code=0):
        body = b"\x70\0\0\1" + struct.pack("<BBHH", 1, options, flags, len(restriction)) + restriction
        body += struct.pack("<IH", extra, len(tags)) + b"".join(struct.pack("<I", tag) for tag in tags)
        _, handles = operation(body, [folder, 0xffffffff], code)
        if code:
            assert handles[1] == 0xffffffff
            return None
        handle = handles[1]
        live.add(handle)
        if state is not None:
            for tag in TAGS:
                data = state[tag]
                operation(b"\x75\0\0" + struct.pack("<II", tag, len(data)), [handle])
                for position in range(0, len(data), 31):
                    chunk = data[position:position + 31]
                    operation(b"\x76\0\0" + struct.pack("<I", len(chunk)) + chunk, [handle])
                operation(b"\x77\0\0", [handle])
        return handle

    def buffer(handle, count):
        returned, _ = operation(b"\x4e\0\0" + struct.pack("<H", count), [handle])
        status, progress, total, reserved, length = struct.unpack_from("<HHHBH", returned, 6)
        assert reserved == 0 and len(returned) == 15 + length
        return status, progress, total, returned[15:]

    def download(handle, wire=b"", cuts=None):
        cuts = list(cuts or [])
        previous = 0
        sizes = itertools.cycle((1, 2, 7, 17, 127, 4096, 65500))
        for _ in range(30000):
            status, progress, total, chunk = buffer(handle, next(sizes))
            assert status in (1, 2, 3) and previous <= progress <= total
            assert status != 2 or not chunk
            previous = progress
            wire += chunk
            if chunk:
                cuts.append(len(wire))
            if status == 3:
                return decode(wire, cuts, synchronization=True)
        raise AssertionError("contents download did not finish")

    def checkpoint(handle):
        _, handles = operation(b"\x82\0\0\1", [handle, 0xffffffff])
        live.add(handles[1])
        tokens = download(handles[1])
        release(handles[1])
        assert tokens[0][0] == 0x403a0003 and tokens[-1][0] == 0x403b0003
        state = dict(tokens[1:-1])
        assert set(state) == set(TAGS)
        return state

    def records(tokens):
        changes, deleted, reads, state, progress = [], {}, {}, {}, []
        current, stack = None, []
        for tag, value in tokens:
            if tag == 0x40120003:
                assert not stack
                changes.append({"header": {}, "body": {}})
                current = changes[-1]["header"]
            elif tag == 0x40150003:
                current = changes[-1]["body"]
            elif tag == 0x40130003:
                current = deleted
            elif tag == 0x402f0003:
                current = reads
            elif tag == 0x403a0003:
                current = state
            elif tag in (0x4074000b, 0x4075000b):
                progress.append((tag, {}))
                current = progress[-1][1]
            elif tag in (0x403b0003, 0x40140003):
                current = None
            elif tag in (0x40030003, 0x40000003, 0x40010003):
                stack.append(tag)
            elif tag in (0x40040003, 0x400e0003, 0x40020003):
                assert stack
                stack.pop()
            elif tag == 0x40160003:
                assert value in (0x0e12000d, 0x0e13000d), "unknown child replacement meta-property"
            else:
                assert tag not in (0x400c0003, 0x400d0003), "contents used root message-list markers"
                if not stack:
                    assert current is not None and tag not in current, (hex(tag), list(current or {}))
                    current[tag] = value
        assert not stack and tokens[-1] == (0x40140003, None) and set(state) == set(TAGS)
        assert set(deleted) <= {0x67e50102, 0x40210102} and set(reads) <= {0x402d0102, 0x402e0102}
        return changes, deleted, reads, state, progress

    handle = configure()
    assert buffer(handle, 0)[0] == 2
    empty = checkpoint(handle)
    assert empty == {tag: b"" for tag in TAGS}
    assert buffer(handle, 1)[0] == 2  # Captures metadata and progress only.
    status, _, _, preamble = buffer(handle, 4096)
    assert status == 1 and decode(preamble, [len(preamble)], synchronization=True)[0][0] == 0x4074000b
    request("POST", "/__test/contents-lock")
    operation(b"\x4e\0\0" + struct.pack("<H", 4096), [handle], code=0x8004010b)
    request("POST", "/__test/contents-unlock")
    assert checkpoint(handle) == empty
    late = append("Appended after capture", 11)
    wire, cuts = preamble, [len(preamble)]
    while True:
        status, _, _, chunk = buffer(handle, 4096)
        wire += chunk
        if chunk:
            cuts.append(len(wire))
        if "snapshot-body-".encode("utf-16le") in wire:
            break
        assert status != 3
    assert checkpoint(handle) == empty
    assert a in jmap("Email/set", {"destroy": [a]})["destroyed"]
    assert b in jmap("Email/set", {"update": {b: {"keywords/$draft": True, "keywords/$seen": True}}})["updated"]
    changes, deleted, reads, state0, progress = records(download(handle, wire, cuts))
    assert not deleted and not reads and len(changes) == 3
    assert [row["body"][0x0037001f] for row in changes] == ["Newest captured", "Middle", "Oldest"]
    assert changes[0]["body"][0x1000001f].count("snapshot-body-") == 6000
    assert changes[1]["body"][0x0e070003] & 9 == 9
    mids = {row["body"][0x0037001f]: counter(row["header"][0x674a0014]) for row in changes}
    for row in changes:
        header = row["header"]
        assert list(header) == [0x65e00102, 0x30080040, 0x65e20102, 0x65e30102, 0x67aa000b, 0x674a0014, 0x0e080003, 0x67a40014]
        assert header[0x67aa000b] == 0 and header[0x65e00102][:16] == replica
        assert contains(state0[GIVEN], replica, counter(header[0x674a0014]))
        assert contains(state0[SEEN], replica, counter(header[0x67a40014]))
    assert [tag for tag, _ in progress] == [0x4074000b] + [0x4075000b] * 3
    total = progress[0][1][0x102]
    assert len(total) == 32 and struct.unpack_from("<I", total, 16)[0] == 3
    assert checkpoint(handle) == state0
    release(handle)

    handle = configure(state0)
    changes, deleted, reads, state1, _ = records(download(handle))
    assert [row["body"][0x0037001f] for row in changes] == ["Appended after capture"]
    late_cn = counter(changes[0]["header"][0x67a40014])
    late_mid = counter(changes[0]["header"][0x674a0014])
    assert not contains(state0[SEEN], replica, late_cn), "fresh later body hid an earlier post-capture append"
    assert contains(deleted[0x67e50102], b"\1\0", mids["Newest captured"], guid=False)
    assert not contains(state1[GIVEN], replica, mids["Newest captured"]) and not reads
    release(handle)
    handle = configure(state1)
    changes, deleted, reads, state2, _ = records(download(handle))
    assert not changes and not deleted and not reads
    release(handle)

    # Read-only changes do not force MIME downloads. Suppressing read changes
    # in an intermediate round must not hide them from the next reader.
    jmap("Email/set", {"update": {b: {"keywords/$seen": None}, c: {"keywords/$seen": True}}})
    handle = configure(state2, flags=0x121)
    changes, deleted, reads, held, _ = records(download(handle))
    assert not changes and not deleted and not reads
    release(handle)
    handle = configure(held, flags=0x109)
    changes, deleted, reads, state3, _ = records(download(handle))
    assert not changes and not deleted
    assert contains(reads[0x402d0102], b"\1\0", mids["Oldest"], guid=False)
    assert contains(reads[0x402e0102], b"\1\0", mids["Middle"], guid=False)
    release(handle)

    # A fresher read flag in a changed body wins over the captured read delta.
    jmap("Email/set", {"update": {c: {"keywords/$draft": True, "keywords/$seen": None}}})
    handle = configure(state3)
    assert buffer(handle, 1)[0] == 2
    jmap("Email/set", {"update": {c: {"keywords/$seen": True}}})
    changes, deleted, reads, state4, _ = records(download(handle))
    assert len(changes) == 1 and changes[0]["body"][0x0037001f] == "Oldest"
    assert changes[0]["body"][0x0e070003] & 1 and not reads and not deleted
    release(handle)
    handle = configure(state4)
    changes, deleted, reads, _, _ = records(download(handle))
    assert not changes and not deleted and not reads
    release(handle)

    # Required headers are independent of include filters and unknown extras.
    handle = configure(flags=0x21a1, extra=0x80000001, tags=(0x0037001f,))
    changes, _, _, _, _ = records(download(handle))
    assert len(changes) == 3 and all(set(row["body"]) == {0x0037001f} for row in changes)
    assert all(list(row["header"]) == [0x65e00102, 0x30080040, 0x65e20102, 0x65e30102, 0x67aa000b, 0x674a0014] for row in changes)
    release(handle)

    # Reuse state only with the same scope. Draft transitions change content
    # versions, and allow real restriction removals and subsequent re-entry.
    restriction = b"\6\1" + struct.pack("<II", 0x0e070003, 8)
    handle = configure(restriction=restriction)
    changes, _, _, draft_state, _ = records(download(handle))
    assert {row["body"][0x0037001f] for row in changes} == {"Middle", "Oldest"}
    release(handle)
    jmap("Email/set", {"update": {b: {"keywords/$draft": None}}})
    handle = configure(draft_state, restriction=restriction)
    changes, deleted, reads, scoped, _ = records(download(handle))
    assert not changes and not reads and set(deleted) == {0x40210102}
    assert contains(deleted[0x40210102], b"\1\0", mids["Middle"], guid=False)
    release(handle)
    handle = configure(draft_state, flags=0xa13b, restriction=restriction)
    changes, deleted, reads, suppressed, _ = records(download(handle))
    assert not changes and not deleted and not reads
    assert contains(suppressed[GIVEN], replica, mids["Middle"])
    release(handle)
    handle = configure(suppressed, restriction=restriction)
    _, deleted, _, _, _ = records(download(handle))
    assert contains(deleted[0x40210102], b"\1\0", mids["Middle"], guid=False)
    release(handle)
    handle = configure(draft_state, flags=0xa13d, restriction=restriction)
    _, deleted, _, ignored, _ = records(download(handle))
    assert not deleted and contains(ignored[GIVEN], replica, mids["Middle"])
    release(handle)
    jmap("Email/set", {"update": {b: {"keywords/$draft": True}}})
    handle = configure(scoped, restriction=restriction)
    changes, deleted, reads, _, _ = records(download(handle))
    assert len(changes) == 1 and changes[0]["body"][0x0037001f] == "Middle"
    assert not deleted and not reads
    release(handle)
    cutoff = int((datetime.datetime(2026, 12, 10, tzinfo=datetime.timezone.utc).timestamp() + 11644473600) * 10000000)
    date_scope = b"\4\3" + struct.pack("<IIQ", 0x0e060040, 0x0e060040, cutoff)
    handle = configure(restriction=date_scope)
    changes, _, _, _, _ = records(download(handle))
    assert [row["body"][0x0037001f] for row in changes] == ["Appended after capture"]
    release(handle)

    # Flags must not fabricate body changes for an empty FAI set.
    carried = {**state4, FAI: replica + b"\6" + (123).to_bytes(6, "big") + b"\0"}
    handle = configure(carried, flags=0x111)
    changes, deleted, reads, final, _ = records(download(handle))
    assert not changes and not deleted and not reads
    assert idsets(final[FAI]) == idsets(carried[FAI])
    assert checkpoint(handle) == final
    release(handle)
    assert b in jmap("Email/set", {"destroy": [b]})["destroyed"]
    handle = configure(state4, flags=0xa13b)
    _, deleted, _, suppressed, _ = records(download(handle))
    assert not deleted and contains(suppressed[GIVEN], replica, mids["Middle"])
    release(handle)
    handle = configure(suppressed)
    _, deleted, _, after_delete, _ = records(download(handle))
    assert contains(deleted[0x67e50102], b"\1\0", mids["Middle"], guid=False)
    release(handle)
    archive = jmap("Mailbox/set", {"create": {"archive": {"name": "Move target"}}})["created"]["archive"]["id"]
    assert late in jmap("Email/set", {"update": {late: {"mailboxIds": {archive: True}}}})["updated"]
    handle = configure(after_delete)
    _, deleted, _, _, _ = records(download(handle))
    assert set(deleted) == {0x67e50102} and contains(deleted[0x67e50102], b"\1\0", late_mid, guid=False)
    release(handle)
    for handle in list(live):
        release(handle)
    assert client.call("Disconnect", b"\0" * 4)[0] == 0
    print("Independent contents ICS bodies, versions, delayed appends, read changes, scope removals, filters and frozen state passed.")

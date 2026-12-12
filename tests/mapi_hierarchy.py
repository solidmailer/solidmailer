"""Independent hierarchy ICS client, including persisted state and scope moves."""
import base64
import http.client
import itertools
import json
import struct
import uuid

from mapi_fx_clients import decode

GIVEN, SEEN = 0x40170003, 0x67960102


def idsets(data, guid=True):
    position, result = 0, {}
    while position < len(data):
        size = 16 if guid else 2
        replica = data[position:position + size]
        assert len(replica) == size
        position += size
        stack, ranges = [], []
        while True:
            code = data[position]
            position += 1
            prefix = b"".join(stack)
            if code == 0:
                assert not stack
                break
            if 1 <= code <= 6:
                value = data[position:position + code]
                assert len(value) == code and len(prefix) + code <= 6
                position += code
                stack.append(value)
                if len(prefix) + code == 6:
                    number = int.from_bytes(prefix + value, "big")
                    ranges.append((number, number))
                    stack.pop()
            elif code == 0x50:
                assert stack
                stack.pop()
            elif code == 0x52:
                size = 6 - len(prefix)
                low = int.from_bytes(prefix + data[position:position + size], "big")
                position += size
                high = int.from_bytes(prefix + data[position:position + size], "big")
                position += size
                assert low <= high
                ranges.append((low, high))
            else:
                raise AssertionError(("unrecognized server GLOBSET command", code))
        assert replica not in result
        result[replica] = ranges
    assert position == len(data)
    return result


def contains(data, replica, number, guid=True):
    return any(low <= number <= high for low, high in idsets(data, guid).get(replica, []))


def run(port, fixture, tls, Client, path, connect, logon):
    auth = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()
    replica = uuid.UUID(fixture["owner"]).bytes_le

    def request(method, url, body=None, headers=None, expected=200):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request(method, url, body, {"Authorization": auth, **(headers or {})})
        response = connection.getresponse()
        status, data = response.status, response.read()
        connection.close()
        assert status == expected, (status, data[:300])
        return json.loads(data)

    def jmap(method, arguments):
        arguments = {"accountId": fixture["owner"], **arguments}
        result = request("POST", "/jmap", json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                         "methodCalls": [[method, arguments, "s"]]}).encode(), {"Content-Type": "application/json"})["methodResponses"][0]
        assert result[0] == method, result
        return result[1]

    def create(name, parent=None):
        properties = {"name": name}
        if parent is not None:
            properties["parentId"] = parent
        return jmap("Mailbox/set", {"create": {"new": properties}})["created"]["new"]["id"]

    a, b = create("Sync A"), create("Sync B")
    child = create("Child", a)
    raw = b"From: admin@example.test\r\nSubject: Counted hierarchy message\r\n\r\nReal mail.\r\n"
    blob = request("POST", "/jmap/upload/" + fixture["owner"], raw, {"Content-Type": "message/rfc822"}, expected=201)["blobId"]
    assert "seed" in jmap("Email/import", {"emails": {"seed": {"blobId": blob, "mailboxIds": {a: True}}}})["created"]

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

    def release(handle):
        error, returned, _ = client.rops(b"\1\0\0", [handle])
        assert error == 0 and not returned
        live.discard(handle)

    def open_folder(folder):
        _, handles = operation(b"\2\0\0\1" + struct.pack("<Q", folder) + b"\0", [store, 0xffffffff])
        live.add(handles[1])
        return handles[1]

    root = open_folder(defaults[0])

    def configure(source=root, flags=0x101, extra=1, tags=(), options=9, kind=2, restriction=b"", code=0):
        body = b"\x70\0\0\1" + struct.pack("<BBHH", kind, options, flags, len(restriction)) + restriction
        body += struct.pack("<IH", extra, len(tags)) + b"".join(struct.pack("<I", tag) for tag in tags)
        returned, handles = operation(body, [source, 0xffffffff], code)
        assert returned[:2] == b"\x70\1"
        if code:
            assert handles[1] == 0xffffffff
            return None
        live.add(handles[1])
        return handles[1]

    def upload(handle, state, binary_given=False):
        for tag in (GIVEN, SEEN):
            data = state[tag]
            wire_tag = 0x40170102 if tag == GIVEN and binary_given else tag
            operation(b"\x75\0\0" + struct.pack("<II", wire_tag, len(data)), [handle])
            step = 13 if len(data) < 4096 else 50000
            for position in range(0, len(data), step):
                chunk = data[position:position + step]
                operation(b"\x76\0\0" + struct.pack("<I", len(chunk)) + chunk, [handle])
            operation(b"\x77\0\0", [handle])

    def buffer(handle, count, code=0):
        returned, _ = operation(b"\x4e\0\0" + struct.pack("<H", count), [handle], code)
        assert len(returned) >= 15
        status, progress, total, reserved, length = struct.unpack_from("<HHHBH", returned, 6)
        assert reserved == 0 and len(returned) == 15 + length
        if code:
            assert status == length == 0
        return status, progress, total, returned[15:]

    def download(handle, large=False):
        wire, cuts, previous = b"", [], 0
        sizes = itertools.cycle((65500,) if large else (1, 2, 5, 7, 17, 127, 4096))
        for _ in range(30000):
            status, progress, total, chunk = buffer(handle, next(sizes))
            assert status in (1, 2, 3) and previous <= progress <= total
            if status == 2:
                assert not chunk
            previous = progress
            wire += chunk
            if chunk:
                cuts.append(len(wire))
            if status == 3:
                return decode(wire, cuts, synchronization=True)
        raise AssertionError("hierarchy transfer did not finish")

    def checkpoint(handle, read=True):
        _, handles = operation(b"\x82\0\0\1", [handle, 0xffffffff])
        live.add(handles[1])
        if not read:
            return handles[1]
        tokens = download(handles[1])
        release(handles[1])
        assert tokens[0][0] == 0x403a0003 and tokens[-1][0] == 0x403b0003
        return dict(tokens[1:-1])

    def records(tokens):
        changed, deleted, state, current = [], {}, {}, None
        for tag, value in tokens:
            if tag == 0x40120003:
                current = {}
                changed.append(current)
            elif tag == 0x40130003:
                current = deleted
            elif tag == 0x403a0003:
                current = state
            elif tag in (0x403b0003, 0x40140003):
                current = None
            else:
                assert current is not None and tag not in current
                current[tag] = value
        assert tokens[-1] == (0x40140003, None) and set(state) == {GIVEN, SEEN}
        assert set(deleted) <= {0x67e50102}, "hierarchy used a contents-only deletion field"
        return changed, deleted, state

    # Invalid configurations do not allocate a usable output handle. Contents
    # are explicitly unsupported here until the actual message engine is wired.
    configure(kind=3, code=0x80070057)
    configure(kind=1, flags=0x121, code=0x80040102)
    for flags in (0x1101, 0x105, 0x181, 0x100):
        configure(flags=flags, code=0x80070057)
    configure(restriction=b"\0", code=0x80070057)

    first = configure()
    assert buffer(first, 0)[0] == 2
    empty = checkpoint(first)
    assert empty == {GIVEN: b"", SEEN: b""}
    operation(b"\x86\0\0" + struct.pack("<3H", 15, 0, 1), [first])
    assert buffer(first, 1)[0] == 2  # Captures a view; not even a tag can fit.
    late = create("Created after capture")
    assert checkpoint(first) == empty
    rows, deleted, state0 = records(download(first))
    assert not deleted and len(rows) >= 18
    known, names = set(), {}
    for row in rows:
        required = {0x65e00102, 0x65e10102, 0x30080040, 0x65e20102, 0x65e30102, 0x3001001f, 0x67480014, 0x67490014}
        assert required <= row.keys(), (row.keys(), required)
        assert 0x67a40014 not in row, "contents-only CN escaped into hierarchy properties"
        source, parent = row[0x65e00102], row[0x65e10102]
        assert len(source) == 22 and source[:16] == replica
        assert not parent or parent in known, "a child preceded its parent"
        known.add(source)
        names[row[0x3001001f]] = row
        assert contains(state0[GIVEN], replica, int.from_bytes(source[16:], "big"))
        assert contains(state0[SEEN], replica, int.from_bytes(row[0x65e20102][16:], "big"))
        assert row[0x65e30102] == b"\x16" + row[0x65e20102]
    assert "Created after capture" not in names and names["Sync A"][0x36020003] == 1
    assert names["Child"][0x65e10102] == names["Sync A"][0x65e00102]
    assert checkpoint(first) == state0
    release(first)

    second = configure(extra=0x80000005)
    frozen_empty = checkpoint(second, read=False)
    upload(second, state0, binary_given=True)
    assert dict(download(frozen_empty)[1:-1]) == empty
    release(frozen_empty)
    assert checkpoint(second) == state0
    rows, _, state1 = records(download(second))
    assert all(0x67a40014 not in row for row in rows)
    assert "Created after capture" in {row[0x3001001f] for row in rows}
    release(second)

    clean = configure()
    upload(clean, state1)
    rows, deleted, unchanged = records(download(clean))
    assert not rows and not deleted and unchanged == state1
    release(clean)

    a_handle = open_folder(names["Sync A"][0x67480014])
    scoped = configure(a_handle)
    rows, _, scope_state = records(download(scoped))
    assert [row[0x3001001f] for row in rows] == ["Child"] and rows[0][0x65e10102] == b""
    release(scoped)
    jmap("Mailbox/set", {"update": {child: {"parentId": b}}})
    scoped = configure(a_handle)
    upload(scoped, scope_state)
    rows, deleted, moved_state = records(download(scoped))
    number = int.from_bytes(names["Child"][0x65e00102][16:], "big")
    assert not rows and contains(deleted[0x67e50102], b"\1\0", number, guid=False)
    assert not contains(moved_state[GIVEN], replica, number)
    release(scoped)

    moved = configure()
    upload(moved, state1)
    rows, deleted, state2 = records(download(moved))
    assert not deleted
    moved_rows = {row[0x3001001f]: row for row in rows}
    assert moved_rows["Child"][0x65e10102] == names["Sync B"][0x65e00102]
    assert rows.index(moved_rows["Sync B"]) < rows.index(moved_rows["Child"])
    release(moved)

    scoped = configure(a_handle)
    frozen = checkpoint(scoped, read=False)
    release(scoped)
    removed = jmap("Mailbox/set", {"destroy": [a], "onDestroyRemoveEmails": True})
    assert a in removed["destroyed"], removed
    assert dict(download(frozen)[1:-1]) == empty, "checkpoint depended on its deleted scope"
    release(frozen)
    release(a_handle)
    held_deletions = configure(flags=0x103)
    upload(held_deletions, state2)
    _, deleted, held_state = records(download(held_deletions))
    a_number = int.from_bytes(names["Sync A"][0x65e00102][16:], "big")
    assert not deleted and contains(held_state[GIVEN], replica, a_number)
    release(held_deletions)
    normal = configure()
    upload(normal, held_state)
    _, deleted, state3 = records(download(normal))
    assert contains(deleted[0x67e50102], b"\1\0", a_number, guid=False)
    assert not contains(state3[GIVEN], replica, a_number)
    release(normal)

    # A bad replacement upload leaves the last complete input state intact.
    malformed = configure()
    upload(malformed, state3)
    operation(b"\x75\0\0" + struct.pack("<II", SEEN, 1), [malformed])
    operation(b"\x77\0\0", [malformed], 0x80070057)
    operation(b"\x76\0\0" + struct.pack("<I", 2) + b"xx", [malformed], 0x80070057)
    operation(b"\x76\0\0" + struct.pack("<I", 1) + b"x", [malformed])
    operation(b"\x77\0\0", [malformed], 0x80070057)
    assert checkpoint(malformed) == state3
    foreign = uuid.uuid4().bytes_le + b"\6" + b"\0" * 5 + b"\1\0"
    operation(b"\x75\0\0" + struct.pack("<II", GIVEN, len(foreign)), [malformed])
    operation(b"\x76\0\0" + struct.pack("<I", len(foreign)) + foreign, [malformed])
    operation(b"\x77\0\0", [malformed], 0x80040109)
    assert checkpoint(malformed) == state3
    operation(b"\x75\0\0" + struct.pack("<II", GIVEN, 2 * 1024 * 1024 + 1), [malformed], 0x8004060c)
    release(malformed)

    filtered = configure(tags=(0x3001001f, 0x65e00102, 0x65e10102, 0x30080040, 0x65e20102, 0x65e30102, 0x67480014, 0x0fff0102))
    rows, _, _ = records(download(filtered))
    assert all(0x0fff0102 not in row and 0x3001001f in row and 0x67480014 in row for row in rows)
    release(filtered)

    # A full legal Given set can describe a large deleted history. Removing
    # deletions before adding current folders must avoid an artificial range
    # overflow even though the final Given state is small.
    ghosts = range(1000000, 1000000 + 131072 * 2, 2)
    old_history = replica + b"".join(b"\6" + number.to_bytes(6, "big") for number in ghosts) + b"\0"
    historical = configure()
    upload(historical, {GIVEN: old_history, SEEN: b""})
    rows, deleted, recovered_history = records(download(historical, large=True))
    assert len(idsets(deleted[0x67e50102], guid=False)[b"\1\0"]) == 131072
    assert not contains(recovered_history[GIVEN], replica, 1000000)
    assert rows and contains(recovered_history[GIVEN], replica, int.from_bytes(rows[0][0x65e00102][16:], "big"))
    release(historical)

    # Declared upload allocation is admitted before bytes arrive. Shared account
    # limits apply across contexts; releasing one restores real capacity.
    pending = []
    denied = None
    for _ in range(40):
        candidate = configure()
        pending.append(candidate)
        error, returned, _ = client.rops(b"\x75\0\0" + struct.pack("<II", GIVEN, 2 * 1024 * 1024), [candidate])
        assert error == 0
        code = struct.unpack_from("<I", returned, 2)[0]
        if code:
            assert code == 0x8004010b
            denied = candidate
            break
    assert denied is not None and len(pending) > 2
    release(pending.pop(0))
    operation(b"\x75\0\0" + struct.pack("<II", GIVEN, 2 * 1024 * 1024), [denied])
    for handle in list(live):
        release(handle)
    assert client.call("Disconnect", b"\0" * 4)[0] == 0
    print("Independent hierarchy ICS initial/incremental, moves/deletions, frozen state, atomic uploads, wire atoms and memory admission passed.")

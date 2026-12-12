"""Independent message-list transfer checks, including tight file admission."""
import base64
import http.client
import json
import struct
from mapi_fx_clients import decode


def run(port, fixture, tls, Client, path, connect, logon):
    authorization = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()

    def jmap(name, arguments):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request("POST", "/jmap", json.dumps({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [[name, {"accountId": fixture["owner"], **arguments}, "c"]],
        }).encode(), {"Authorization": authorization, "Content-Type": "application/json"})
        response = connection.getresponse()
        result = json.loads(response.read())["methodResponses"][0]
        assert response.status == 200 and result[0] == name, result
        connection.close()
        return result[1]

    client = Client(path)
    assert client.call("Connect", connect)[0] == 0
    _, logged, handles = client.rops(logon, [0xffffffff])
    store = handles[0]
    folders = struct.unpack_from("<13Q", logged, 7)
    _, opened, handles = client.rops(b"\2\0\0\1" + struct.pack("<Q", folders[4]) + b"\0", [store, 0xffffffff])
    assert opened == b"\2\1" + b"\0" * 6
    inbox = handles[1]
    inbox_id, = [item["id"] for item in jmap("Mailbox/get", {"properties": ["id", "role"]})["list"] if item.get("role") == "inbox"]
    subjects = ["Lazy FX first café 📨", "Lazy FX second", "Lazy FX third"]
    bodies = [(f"{index} full lazy transfer café 📨\n" * 2100) for index in range(3)]
    created = jmap("Email/set", {"create": {str(index): {
        "mailboxIds": {inbox_id: True}, "from": [{"email": fixture["email"]}],
        "to": [{"email": "reader@example.test"}], "subject": subject,
        "textBody": [{"partId": "text", "type": "text/plain"}],
        "bodyValues": {"text": {"value": bodies[index]}},
    } for index, subject in enumerate(subjects)}})["created"]
    _, _, handles = client.rops(b"\5\0\0\1\x50", [inbox, 0xffffffff])
    table = handles[1]
    assert client.rops(b"\x12\0\0\0" + struct.pack("<HII", 2, 0x674a0014, 0x0037001f), [table])[1] == b"\x12\0" + b"\0" * 5
    _, rows, _ = client.rops(b"\x15\0\0\0\1\x40\0", [table])
    assert rows[:6] == b"\x15\0" + b"\0" * 4
    count, = struct.unpack_from("<H", rows, 7)
    offset, mapping = 9, {}
    for _ in range(count):
        assert rows[offset] == 0
        mid, = struct.unpack_from("<Q", rows, offset + 1)
        offset += 9
        start = offset
        while rows[offset:offset + 2] != b"\0\0":
            assert offset < len(rows)
            offset += 2
        mapping[rows[start:offset].decode("utf-16le")] = mid
        offset += 2
    assert offset == len(rows) and set(mapping) == set(subjects)
    mids = [mapping[subject] for subject in subjects]
    client.rops(b"\1\0\0", [table])

    def release(handle):
        assert client.rops(b"\1\0\0", [handle])[1] == b""

    def open_message(mid, mode=0):
        _, response, handles = client.rops(b"\3\0\0\1" + struct.pack("<HQBQ", 0x0fff, folders[4], mode, mid), [store, 0xffffffff])
        assert response[:6] == b"\3\1" + b"\0" * 4, response[:6].hex()
        return handles[1]

    def configure(ids, flags=0x30, options=9, source=inbox, error=None):
        request = b"\x4b\0\0\1" + struct.pack("<H", len(ids))
        request += b"".join(struct.pack("<Q", mid) for mid in ids) + bytes([flags, options])
        _, response, handles = client.rops(request, [source, 0xffffffff])
        code = 0 if error is None else error
        assert response == b"\x4b\1" + struct.pack("<I", code), response.hex()
        if error is None:
            return handles[1]
        assert handles == [source, 0xffffffff]

    def portion(handle, count=32768, error=None):
        request = b"\x4e\0\0" + struct.pack("<H", count) + b"\x7b\0\1"
        _, response, _ = client.rops(request, [handle, store])
        expected = 0 if error is None else error
        assert response[:6] == b"\x4e\0" + struct.pack("<I", expected), response[:15].hex()
        status, progress, total, reserved, length = struct.unpack_from("<HHHBH", response, 6)
        assert reserved == 0 and length <= count
        assert response[15 + length:] == b"\x7b\1" + b"\0" * 8, "message-list buffer damaged the following ROP"
        if error is not None:
            assert (status, progress, total, length) == (0, 0, 0, 0)
        else:
            assert status in (1, 2, 3) and progress <= total
        return status, progress, total, response[15:15 + length]

    def download(handle, total, prefix=b"", cuts=None, progress=0):
        data, cuts = bytearray(prefix), list(cuts or [])
        for _ in range(200):
            status, current, steps, value = portion(handle)
            assert steps == total and current >= progress
            data.extend(value)
            cuts.append(len(data))
            progress = current
            if status == 3:
                break
        else:
            raise AssertionError("message-list transfer did not finish")
        assert progress == total
        assert portion(handle, 0) == (3, total, total, b"")
        values = decode(bytes(data), cuts, message_list=True)
        messages, warnings, current = [], [], None
        for tag, value in values:
            if tag == 0x400c0003:
                assert current is None
                current = []
            elif tag == 0x400d0003:
                assert current and current[0][0] == 0x674a0014
                messages.append(current)
                current = None
            elif current is None:
                assert tag == 0x400f0003, hex(tag)
                warnings.append(value)
            else:
                current.append((tag, value))
        assert current is None
        return messages, warnings

    def root(message):
        properties = {}
        for tag, value in message:
            if tag == 0x40160003:
                break
            properties[tag] = value
        return properties

    configure([], error=0x80070057)
    configure([mids[0]], flags=8, error=0x80070057)
    configure([mids[0]], options=0x10, error=0x80070057)
    configure([mids[0]], source=store, error=0x80040108)
    configure([folders[3]], error=0x8004010f)

    sent_id, = [item["id"] for item in jmap("Mailbox/get", {"properties": ["id", "role"]})["list"] if item.get("role") == "sent"]
    scoped = jmap("Email/set", {"create": {"n": {
        "mailboxIds": {sent_id: True}, "from": [{"email": fixture["email"]}],
        "to": [{"email": "reader@example.test"}], "subject": "Other-folder scope",
        "textBody": [{"partId": "text", "type": "text/plain"}],
        "bodyValues": {"text": {"value": "Other folder"}},
    }}})["created"]["n"]["id"]
    _, opened, handles = client.rops(b"\2\0\0\1" + struct.pack("<Q", folders[6]) + b"\0", [store, 0xffffffff])
    assert opened == b"\2\1" + b"\0" * 6
    sent = handles[1]
    _, _, handles = client.rops(b"\5\0\0\1\x50", [sent, 0xffffffff])
    table = handles[1]
    assert client.rops(b"\x12\0\0\0" + struct.pack("<HI", 1, 0x674a0014), [table])[1] == b"\x12\0" + b"\0" * 5
    _, rows, _ = client.rops(b"\x15\0\0\0\1\1\0", [table])
    assert rows[7:10] == b"\1\0\0"
    scoped_mid, = struct.unpack_from("<Q", rows, 10)
    release(table)
    configure([mids[0], scoped_mid], error=0x8004010f)
    configure([mids[0]], source=sent, error=0x8004010f)
    sequence = configure([scoped_mid], source=sent)
    messages, warnings = download(sequence, 1)
    assert not warnings and root(messages[0])[0x0037001f] == "Other-folder scope"
    release(sequence)
    release(sent)
    assert jmap("Email/set", {"destroy": [scoped]})["destroyed"] == [scoped]

    # Fifteen snapshots occupy thirty files. CopyMessages must still configure
    # in the remaining two slots: only its target-ID file exists at this point.
    source = open_message(mids[0])
    def snapshot():
        request = b"\x69\0\0\1\1\0\x09" + struct.pack("<HI", 1, 0x0037001f)
        _, response, handles = client.rops(request, [source, 0xffffffff])
        assert response == b"\x69\1" + b"\0" * 4, response.hex()
        return handles[1]
    retained = [snapshot() for _ in range(15)]
    order = [mids[2], mids[0], mids[1], mids[0]]
    sequence = configure(order)
    assert portion(sequence, 0) == (2, 0, 4, b""), "zero-size probe materialized a message"
    portion(sequence, error=0x8004010b)  # Only one file remains; a pair cannot fit.
    release(retained.pop())
    portion(sequence, error=0x8004010b)  # A failed context remains failed.
    release(sequence)
    sequence = configure(order)
    # Twenty-eight retained files + one target file leave room for one pair,
    # never two. All four messages must nevertheless download completely.
    messages, warnings = download(sequence, 4)
    assert not warnings and [message[0][1] for message in messages] == order
    for message in messages:
        props = root(message)
        index = mids.index(message[0][1])
        assert props[0x0037001f] == subjects[index]
        assert props[0x1000001f].replace("\r\n", "\n") == bodies[index]
        assert all(tag in props for tag in [0x65e00102, 0x65e20102, 0x65e30102, 0x30080040, 0x3a120102])
        assert 0x0fff0102 not in props
        original = open_message(message[0][1])
        _, response, _ = client.rops(b"\7\0\0" + struct.pack("<HHHI", 0, 1, 1, 0x0fff0102), [original])
        assert response[:7] == b"\7\0" + b"\0" * 5
        length, = struct.unpack_from("<H", response, 7)
        assert props[0x3a120102] == response[9:] and length == len(response) - 9
        release(original)
    release(sequence)
    for handle in retained:
        release(handle)
    release(source)

    sequence = configure([mids[0], mids[1]], flags=0x11)
    status, progress, total, first = portion(sequence, 1024)
    assert (status, progress, total) == (1, 0, 2)
    def rename(mid, subject):
        message = open_message(mid, mode=1)
        values = struct.pack("<HI", 1, 0x0037001f) + (subject + "\0").encode("utf-16le")
        assert client.rops(b"\x0a\0\0" + struct.pack("<H", len(values)) + values, [message])[1] == b"\x0a\0" + b"\0" * 6
        assert client.rops(b"\x0c\0\0\1\1", [inbox, message])[1][:6] == b"\x0c\0" + b"\0" * 4
        release(message)
    rename(mids[0], "First changed after capture")
    rename(mids[1], "Second changed before capture")
    messages, warnings = download(sequence, 2, prefix=first, cuts=[len(first)])
    assert not warnings and root(messages[0])[0x0037001f] == subjects[0], "materialized message changed midway"
    assert root(messages[1])[0x0037001f] == "Second changed before capture", "later message was eagerly captured"
    for message in messages:
        assert all(tag not in root(message) for tag in [0x65e00102, 0x65e20102, 0x65e30102, 0x30080040, 0x3a120102, 0x0fff0102])
    release(sequence)
    assert jmap("Email/query", {"filter": {"subject": "Second changed before capture"}})["ids"], "logical move flag deleted source mail"

    # Recovery is explicit: a missing item yields a warning, then the next real
    # message. Without RecoverMode the same deletion is a sticky transfer error.
    failed = configure([mids[2], mids[1]])
    recovered = configure([mids[2], mids[1]], options=0x0d)
    assert jmap("Email/set", {"destroy": [created["2"]["id"]]})["destroyed"] == [created["2"]["id"]]
    portion(failed, error=0x8004010f)
    portion(failed, error=0x8004010f)
    messages, warnings = download(recovered, 2)
    assert warnings == [0x8004010f] and [message[0][1] for message in messages] == [mids[1]]
    assert root(messages[0])[0x0037001f] == "Second changed before capture"
    release(failed)
    release(recovered)

    # A captured item's bytes remain usable after the underlying view/blob is
    # deleted. A later occurrence of that ID reports the deletion explicitly.
    sequence = configure([mids[0], mids[0]], options=0x0d)
    status, progress, total, first = portion(sequence, 4093)
    assert (status, progress, total) == (1, 0, 2)
    current_id, = jmap("Email/query", {"filter": {"subject": "First changed after capture"}})["ids"]
    assert jmap("Email/set", {"destroy": [current_id]})["destroyed"] == [current_id]
    messages, warnings = download(sequence, 2, prefix=first, cuts=[len(first)])
    assert warnings == [0x8004010f] and len(messages) == 1
    assert root(messages[0])[0x0037001f] == "First changed after capture"
    assert root(messages[0])[0x1000001f].replace("\r\n", "\n") == bodies[0]
    release(sequence)
    assert client.call("Disconnect", b"\0" * 4)[0] == 0

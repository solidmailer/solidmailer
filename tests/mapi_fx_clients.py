"""Independent MS-OXCFXICS decoder and real HTTPS ROP interoperability checks."""
import base64
import http.client
import itertools
import json
import struct
from email.message import EmailMessage
from email.policy import SMTP

MARKERS = {0x40000003, 0x40010003, 0x40020003, 0x40030003, 0x40040003,
           0x40090003, 0x400a0003, 0x400b0003, 0x400c0003, 0x400d0003,
           0x400e0003, 0x40100003}


def decode(data, cuts=(), message_list=False, synchronization=False):
    offset, result, atoms, expect_mid = 0, [], [], False

    def atom(size):
        nonlocal offset
        start = offset
        value = data[offset:offset + size]
        assert len(value) == size, (offset, size, len(data))
        offset += size
        atoms.append((start, offset))
        return int.from_bytes(value, "little")

    while offset < len(data):
        tag = atom(4)
        mandatory_mid = expect_mid
        if expect_mid:
            assert tag == 0x674a0014, "messageList MID was missing or out of position"
            expect_mid = False
        if tag in MARKERS or synchronization and tag in (0x40120003, 0x40130003, 0x40140003, 0x40150003, 0x402f0003, 0x403a0003, 0x403b0003, 0x4074000b, 0x4075000b):
            if message_list and tag in (0x400c0003, 0x40100003):
                expect_mid = True
            result.append((tag, None))
            continue
        kind = tag & 0xffff
        if synchronization and tag == 0x40170003:
            kind = 0x102  # Integer32 tag, Binary value: MS-OXCFXICS 3.2.5.2.1.
        assert tag >> 16 < 0x8000, "named property was missing its descriptor"
        assert not 0x6600 <= tag >> 16 <= 0x67ff or mandatory_mid or synchronization and tag in (0x67480014, 0x67490014, 0x674a0014, 0x67aa000b, 0x67a40014, 0x67960102, 0x67da0102, 0x67d20102, 0x67e50102), "internal property leaked into transfer"
        if kind in (3, 0xa):
            value = atom(4)
        elif kind in (0x14, 0x40):
            value = atom(8)
        elif kind == 0xb:
            value = atom(2)
            assert value in (0, 1)
        else:
            assert kind in (0x1e, 0x1f, 0x84b0, 0x102, 0xfb), hex(tag)
            size = atom(4)
            value = data[offset:offset + size]
            assert len(value) == size
            offset += size
            if kind in (0x1f, 0x84b0):
                assert value.endswith(b"\0\0")
                value = value[:-2].decode("utf-16le")
            elif kind == 0x1e:
                assert value.endswith(b"\0")
                value = value[:-1].decode("cp1252")
        result.append((tag, value))
    assert not expect_mid
    atoms.sort()
    cursor = 0
    for cut in sorted(cuts):
        while cursor < len(atoms) and atoms[cursor][1] <= cut:
            cursor += 1
        assert cursor == len(atoms) or not atoms[cursor][0] < cut < atoms[cursor][1], (cut, atoms[cursor])
    return result


def run(port, fixture, tls, Client, path, connect, logon):
    authorization = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()

    def request(path, data, content_type):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request("POST", path, data, {"Authorization": authorization, "Content-Type": content_type})
        response = connection.getresponse()
        result = json.loads(response.read())
        assert response.status in (200, 201), result
        connection.close()
        return result

    def jmap(name, arguments):
        result = request("/jmap", json.dumps({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [[name, {"accountId": fixture["owner"], **arguments}, "c"]],
        }).encode(), "application/json")["methodResponses"][0]
        assert result[0] == name, result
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
    body = "Native FX café 📨 body.\n" * 1800
    payload = bytes(range(256)) * 600
    deep_payload = b"nested\0\xff\xa1" * 200
    nested = EmailMessage(policy=SMTP)
    nested["From"], nested["To"], nested["Subject"] = fixture["email"], "Reader <reader@example.test>", "Embedded FX café 📨"
    nested.set_content("Embedded body café 📨\n")
    nested.add_attachment(deep_payload, maintype="application", subtype="octet-stream", filename="deep.bin")
    mime = EmailMessage(policy=SMTP)
    mime["From"], mime["To"], mime["Subject"] = fixture["email"], "Reader <reader@example.test>", "FX café 📨"
    mime.set_content(body)
    mime.add_alternative("<html><body>FX café 📨</body></html>\n", subtype="html")
    mime.add_attachment(payload, maintype="application", subtype="octet-stream", filename="payload café 📨.bin")
    mime.add_attachment(nested, filename="nested.eml")
    blob = request(f'/jmap/upload/{fixture["owner"]}', mime.as_bytes(), "message/rfc822")["blobId"]
    email_id = jmap("Email/import", {"emails": {"n": {"blobId": blob, "mailboxIds": {inbox_id: True}}}})["created"]["n"]["id"]
    _, _, handles = client.rops(b"\5\0\0\1\x50", [inbox, 0xffffffff])
    table = handles[1]
    assert client.rops(b"\x12\0\0\0" + struct.pack("<HI", 1, 0x674a0014), [table])[1] == b"\x12\0" + b"\0" * 5
    _, rows, _ = client.rops(b"\x15\0\0\0\1\1\0", [table])
    assert rows[:10] == b"\x15\0" + b"\0" * 4 + b"\2\1\0\0", rows[:10].hex()
    mid, = struct.unpack_from("<Q", rows, 10)
    client.rops(b"\1\0\0", [table])

    def open_message():
        _, opened, handles = client.rops(b"\3\0\0\1" + struct.pack("<HQBQ", 0x0fff, folders[4], 1, mid), [store, 0xffffffff])
        assert opened[:6] == b"\3\1" + b"\0" * 4, opened[:6].hex()
        return handles[1]

    message = open_message()

    def configure(source=message, tags=(), include=False, level=0, options=9, flags=0, error=None):
        tag = 0x69 if include else 0x4d
        config = bytes([tag, 0, 0, 1, level]) + struct.pack("<B" if include else "<I", flags)
        config += struct.pack("<BH", options, len(tags)) + b"".join(struct.pack("<I", tag) for tag in tags)
        _, response, handles = client.rops(config, [source, 0xffffffff])
        if error is not None:
            assert response == bytes([tag, 1]) + struct.pack("<I", error), response.hex()
            assert handles == [source, 0xffffffff]
            return
        assert response == bytes([tag, 1]) + b"\0" * 4, response.hex()
        return handles[1]

    def download(handle, small=False, steps=65535, message_list=False):
        data, cuts, previous = bytearray(), [], 0
        sizes = itertools.cycle([1, 2, 3, 5, 7, 13, 4093, 8179, 0xbabe] if small else [0xbabe])
        for _ in range(500):
            size = next(sizes)
            call = b"\x4e\0\0" + struct.pack("<H", size) + (struct.pack("<H", 32768) if size == 0xbabe else b"")
            _, reply, _ = client.rops(call + b"\x7b\0\1", [handle, store])
            assert reply[:6] == b"\x4e\0" + b"\0" * 4, reply[:15].hex()
            status, progress, total, reserved, length = struct.unpack_from("<HHHBH", reply, 6)
            assert reserved == 0 and status in (1, 2, 3) and previous <= progress <= total == steps
            previous = progress
            assert reply[15 + length:] == b"\x7b\1" + b"\0" * 8, "GetBuffer swallowed the later ROP"
            assert length <= (32768 if size == 0xbabe else size)
            if status == 2:
                assert length == 0
            data.extend(reply[15:15 + length])
            cuts.append(len(data))
            if status == 3:
                break
        else:
            raise AssertionError("FastTransfer did not finish")
        assert client.rops(b"\x4e\0\0\0\0", [handle])[1] == b"\x4e\0" + b"\0" * 4 + struct.pack("<HHHBH", 3, steps, steps, 0, 0)
        return decode(bytes(data), cuts, message_list=message_list)

    handle = configure()
    _, short, _ = client.rops(b"\x4e\0\0\0\x80\x7b\0\1", [handle, store], maximum=44)
    assert short == b"\x4e\0" + b"\0" * 4 + struct.pack("<HHHBH", 2, 0, 65535, 0, 0) + b"\x7b\1" + b"\0" * 8, "small output buffer split an atom or consumed the later ROP's reservation"
    assert client.rops(b"\x86\0\0" + struct.pack("<3H", 0x800f, 0x41b, 0x1000), [handle])[1] == b"\x86\0" + b"\0" * 4
    values = download(handle, small=True)
    assert (0x0037001f, "FX café 📨") in values
    assert (0x1000001f, body.replace("\n", "\r\n")) in values
    assert (0x37010102, payload) in values and (0x37010102, deep_payload) in values
    assert (0x0037001f, "Embedded FX café 📨") in values
    assert [tag for tag, _ in values].count(0x40000003) == 3
    assert [tag for tag, _ in values].count(0x40010003) == 1
    assert (0x3003001f, "reader@example.test") in values
    client.rops(b"\1\0\0", [handle])

    # Operation flags apply to embedded messages too. Recipient directory IDs
    # and attachment timestamps retain their own ordinary property semantics.
    list_request = b"\x4b\0\0\1" + struct.pack("<HQBB", 1, mid, 0x10, 9)
    _, response, handles = client.rops(list_request, [inbox, 0xffffffff])
    assert response == b"\x4b\1" + b"\0" * 4
    handle = handles[1]
    values = download(handle, steps=1, message_list=True)
    starts = {0x400c0003: "message", 0x40000003: "attachment", 0x40010003: "embedded", 0x40030003: "recipient"}
    ends = {0x400d0003: "message", 0x400e0003: "attachment", 0x40020003: "embedded", 0x40040003: "recipient"}
    stack = []
    for tag, _ in values:
        if tag in starts:
            stack.append(starts[tag])
        elif tag in ends:
            assert stack.pop() == ends[tag]
        elif stack[-1] in ("message", "embedded"):
            assert tag not in (0x65e00102, 0x65e20102, 0x65e30102, 0x30080040, 0x3a120102, 0x0fff0102)
    assert not stack and (0x37010102, payload) in values and (0x37010102, deep_payload) in values
    client.rops(b"\1\0\0", [handle])

    # Root filters never propagate to descendants. A request for just recipients
    # still needs all their identifying fields; excluded root body does not
    # exclude an embedded message's body.
    handle = configure(tags=[0x0037001f, 0x0e12000d], include=True)
    values = download(handle)
    assert values[0] == (0x0037001f, "FX café 📨") and (0x3003001f, "reader@example.test") in values
    assert all(tag != 0x1000001f and tag != 0x40000003 for tag, _ in values)
    client.rops(b"\1\0\0", [handle])
    handle = configure(tags=[0x1000001f, 0x0e12000d, 0x37010102])
    values = download(handle)
    assert (0x37010102, payload) in values and (0x1000001f, "Embedded body café 📨\r\n") in values
    assert values.count((0x40160003, 0x0e12000d)) == 1, "root recipient filter propagated to embedded message"
    client.rops(b"\1\0\0", [handle])
    handle = configure(level=1)
    values = download(handle)
    assert all(tag not in MARKERS and tag != 0x40160003 for tag, _ in values)
    client.rops(b"\1\0\0", [handle])
    handle = configure(tags=[0x0037001f], include=True, options=3)
    assert client.rops(b"\x86\0\0" + struct.pack("<3H", 0x800f, 0x41b, 0x1000), [handle])[1] == b"\x86\0" + b"\0" * 4
    values = download(handle)
    assert values == [(0x003784b0, "FX café 📨")]
    client.rops(b"\1\0\0", [handle])
    configure(include=True, error=0x80070057)
    configure(options=0x10, error=0x80070057)
    configure(flags=1, error=0x80070057)

    # Attachment roots use attachmentContent (without NewAttach/EndAttach).
    # Level is ignored for attachments, including an embedded message child.
    def open_attachment(number, flags=0):
        _, response, handles = client.rops(b"\x22\0\0\1" + struct.pack("<BI", flags, number), [message, 0xffffffff])
        assert response == b"\x22\1" + b"\0" * 4, response.hex()
        return handles[1]
    attachment = open_attachment(0)
    handle = configure(source=attachment, include=True, tags=[0x37010102], level=1)
    assert download(handle) == [(0x37010102, payload)]
    client.rops(b"\1\0\0", [handle])
    client.rops(b"\1\0\0", [attachment])
    attachment = open_attachment(0, flags=1)
    frozen = configure(source=attachment, include=True, tags=[0x37010102])
    changed = b"private edited attachment\0\xff"
    fields = struct.pack("<HIH", 2, 0x37010102, len(changed)) + changed
    fields += struct.pack("<I", 0x3707001f) + "private.bin\0".encode("utf-16le")
    assert client.rops(b"\x0a\0\0" + struct.pack("<H", len(fields)) + fields, [attachment])[1] == b"\x0a\0" + b"\0" * 6
    handle = configure(source=attachment, include=True, tags=[0x37010102, 0x3707001f])
    assert dict(download(handle)) == {0x37010102: changed, 0x3707001f: "private.bin"}
    assert download(frozen) == [(0x37010102, payload)], "later attachment edits mutated an existing transfer"
    client.rops(b"\1\0\0", [handle])
    client.rops(b"\1\0\0", [frozen])
    client.rops(b"\1\0\0", [attachment])
    attachment = open_attachment(1)
    handle = configure(source=attachment, include=True, tags=[0x3701000d], level=1)
    values = download(handle)
    assert values[0] == (0x40010003, None) and values[-1] == (0x40020003, None)
    assert (0x0037001f, "Embedded FX café 📨") in values and (0x37010102, deep_payload) in values
    embedded_properties = list(itertools.takewhile(lambda pair: pair[0] != 0x40160003, values[1:]))
    assert all(tag not in (0x0fff0102, 0x65e00102, 0x65e20102, 0x65e30102) for tag, _ in embedded_properties)
    client.rops(b"\1\0\0", [handle])
    _, response, handles = client.rops(b"\x46\0\0\1" + struct.pack("<HB", 0x0fff, 0), [attachment, 0xffffffff])
    assert response[:6] == b"\x46\1" + b"\0" * 4, response[:6].hex()
    embedded = handles[1]
    handle = configure(source=embedded, include=True, tags=[0x0037001f, 0x1000001f])
    assert download(handle) == [(0x0037001f, "Embedded FX café 📨"), (0x1000001f, "Embedded body café 📨\r\n")]
    client.rops(b"\1\0\0", [handle])
    client.rops(b"\1\0\0", [embedded])
    client.rops(b"\1\0\0", [attachment])
    handle = configure(source=inbox, level=1, include=True, tags=[0x3001001f])
    assert download(handle) == [(0x3001001f, "INBOX")]
    client.rops(b"\1\0\0", [handle])

    # Both files share the normal account file quota. Releasing a context must
    # immediately return its admissions, even after an unsuccessful allocation.
    retained = [configure(include=True, tags=[0x0037001f]) for _ in range(16)]
    configure(include=True, tags=[0x0037001f], error=0x8004010b)
    client.rops(b"\1\0\0", [retained.pop()])
    retained.append(configure(include=True, tags=[0x0037001f]))
    other = Client(path)
    assert other.call("Connect", connect)[0] == 0
    assert other.rops(logon, [0xffffffff])[1][:6] == b"\xfe\0" + b"\0" * 4
    assert other.rops(b"\x4e\0\0\x00\x40", [retained[0]])[1] == b"\x4e\0" + struct.pack("<I", 0x80040108) + b"\0" * 9
    assert other.call("Disconnect", b"\0" * 4)[0] == 0
    for handle in retained:
        client.rops(b"\1\0\0", [handle])

    # Saved native recipient columns must survive the full-value projection.
    columns = [0x5ff70102]
    extra = b"custom\0\xff\xa1"
    recipient = struct.pack("<H", 0x025b) + "reader@example.test\0FX Reader\0".encode("utf-16le")
    recipient += struct.pack("<H", 1) + b"\0" + struct.pack("<H", len(extra)) + extra
    modify = b"\x0e\0\0" + struct.pack("<HIH", 1, columns[0], 1) + struct.pack("<IBH", 0, 1, len(recipient)) + recipient
    assert client.rops(modify, [message])[1] == b"\x0e\0" + b"\0" * 4
    assert client.rops(b"\x0c\0\0\1\1", [inbox, message])[1][:6] == b"\x0c\0" + b"\0" * 4
    client.rops(b"\1\0\0", [message])
    message = open_message()
    handle = configure(source=message, tags=[0x0e12000d], include=True)
    values = download(handle)
    assert (0x5ff70102, extra) in values and (0x3001001f, "FX Reader") in values
    client.rops(b"\1\0\0", [handle])
    email_id, = jmap("Email/query", {"filter": {"subject": "FX café"}})["ids"]
    handle = configure(source=message)
    jmap("Email/set", {"destroy": [email_id]})
    expected = b"\x4e\0" + struct.pack("<I", 0x8004010f) + b"\0" * 9 + b"\x7b\1" + b"\0" * 8
    for _ in range(2):
        assert client.rops(b"\x4e\0\0\x00\x40\x7b\0\1", [handle, store])[1] == expected, "failed transfer was not sticky or misframed the following ROP"
    client.rops(b"\1\0\0", [handle])
    assert client.call("Disconnect", b"\0" * 4)[0] == 0

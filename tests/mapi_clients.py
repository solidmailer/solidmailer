"""Independent binary MAPI/HTTP lifecycle client over actual TLS sockets."""
import base64
import http.client
import json
import struct
import uuid
import xml.etree.ElementTree as ET
from email.message import EmailMessage
from email.parser import BytesParser
from email.policy import SMTP
from email.utils import getaddresses
from xml.sax.saxutils import escape, quoteattr
from urllib.parse import urlsplit
from dissect.util.compression import lzxpress


def run(port, fixture, tls, mode=None):
    # Validate the published DIRECT2 patterns with a separate decoder as well
    # as the native Rust codec's structured property tests.
    for data, expected in [(b"\0\0\0\x11ABC\x10\0DEF", b"ABCABCDEF"),
                           (b"\0\0\0\x60A\x07\0\x0fK", b"A" * 101),
                           (b"\0\0\0\x58A\x07\0\x10B\x07\0", b"A" * 11 + b"B" * 12),
                           (b"\0\0\0\x60A\x07\0\x0f\xff\x15\x01", b"A" * 281)]:
        assert lzxpress.decompress(data) == expected

    class Client:
        def __init__(self, path, user=None, password=None):
            self.path, self.cookie, self.guid, self.counter = path, None, uuid.uuid4(), 0
            self.user, self.password = user or fixture["email"], password or fixture["password"]

        def call(self, kind, body=b"", cookie=None, user=None, password=None, authenticate=True, path=None):
            connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
            self.counter += 1
            request_id = str(self.guid) + ":" + str(self.counter)
            headers = {"Content-Type": "application/mapi-http", "X-RequestType": kind,
                       "X-RequestId": request_id, "X-ClientInfo": str(self.guid),
                       "X-ClientApplication": "solidMailer independent protocol test/1.0"}
            if authenticate:
                headers["Authorization"] = "Basic " + base64.b64encode(((user or self.user) + ":" + (password or self.password)).encode()).decode()
            if cookie or self.cookie:
                headers["Cookie"] = cookie or self.cookie
            connection.request("POST", path or self.path, body, headers)
            response = connection.getresponse()
            result, status, returned = response.read(), response.status, response.getheader("Set-Cookie")
            if status == 401:
                assert response.getheader("WWW-Authenticate")
                connection.close()
                return 401, b""
            assert status == 200, (kind, status, result[:100])
            assert response.getheader("X-RequestId") == request_id
            assert response.getheader("X-RequestType") == kind
            code = int(response.getheader("X-ResponseCode"))
            metadata, result = result.split(b"\r\n\r\n", 1)
            lines = metadata.split(b"\r\n")
            assert lines[0] == b"PROCESSING" and b"DONE" in lines
            done = lines.index(b"DONE")
            assert all(line == b"PENDING" for line in lines[1:done])
            completed = dict(line.split(b": ", 1) for line in lines[done + 1:])
            code = int(completed.get(b"X-ResponseCode", str(code).encode()))
            assert int(completed[b"X-ElapsedTime"]) >= 0 and completed[b"X-StartTime"]
            content_type = completed.get(b"Content-Type", response.getheader("Content-Type").encode()).decode()
            assert content_type.startswith("application/mapi-http" if code == 0 else "text/html")
            if returned:
                assert "Secure" in returned and "HttpOnly" in returned
                self.cookie = returned.split(";", 1)[0]
            connection.close()
            return code, result

        def rops(self, operations, handles, maximum=262144):
            data = struct.pack("<H", len(operations) + 2) + operations + struct.pack("<" + "I" * len(handles), *handles)
            packet = struct.pack("<HHHH", 0, 4, len(data), len(data)) + data
            code, result = self.call("Execute", struct.pack("<II", 0, len(packet)) + packet + struct.pack("<II", maximum, 0))
            assert code == 0, code
            status, = struct.unpack_from("<I", result)
            if status:
                assert result == struct.pack("<II", status, 0)
                return status, b"", []
            status, error, flags, length = struct.unpack_from("<4I", result)
            assert status == flags == 0 and len(result) == 20 + length
            if error:
                assert length == 0
                return error, b"", []
            version, flags, size, actual = struct.unpack_from("<4H", result, 16)
            assert version == 0 and flags == 4 and size == actual == length - 8
            payload = result[24:24 + size]
            end, = struct.unpack_from("<H", payload)
            assert 2 <= end <= size and (size - end) % 4 == 0
            return 0, payload[2:end], list(struct.unpack("<" + "I" * ((size - end) // 4), payload[end:]))

    authorization = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()
    discovery = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
    ns = "http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006"
    result_ns = "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a"
    body = f'<Autodiscover xmlns="{ns}"><Request><EMailAddress>{fixture["email"]}</EMailAddress><AcceptableResponseSchema>{result_ns}</AcceptableResponseSchema></Request></Autodiscover>'
    discovery.request("POST", "/autodiscover/autodiscover.xml", body.encode(),
                      {"Authorization": authorization, "X-MapiHttpCapability": "1", "Content-Type": "text/xml"})
    response = discovery.getresponse()
    document = ET.fromstring(response.read())
    assert response.status == 200
    discovery.close()
    dn = document.find(f".//{{{result_ns}}}LegacyDN").text
    paths, published = [], []
    for name in ("MailStore", "AddressBook"):
        published.append(document.find(f".//{{{result_ns}}}{name}/{{{result_ns}}}ExternalUrl").text)
        url = urlsplit(published[-1])
        paths.append(url.path + "?" + url.query)
    mail, address_book = Client(paths[0]), Client(paths[1])
    if mode:
        connect = dn.encode("ascii") + b"\0" + struct.pack("<5I", 0, 1252, 1033, 1033, 0)
        logon = b"\xfe\0\0\1" + struct.pack("<IIH", 0, 0, len(dn) + 1) + dn.encode("ascii") + b"\0"
        import mapi_notifications
        if mode == "table-budget":
            mapi_notifications.budget(port, fixture, tls, Client, paths[0], connect, logon)
        elif mode == "sync-state":
            import mapi_sync_clients
            mapi_sync_clients.run(port, fixture, tls, Client, paths[0], connect, logon)
        elif mode == "fast-transfer":
            import mapi_fx_clients
            mapi_fx_clients.run(port, fixture, tls, Client, paths[0], connect, logon)
        elif mode == "fx-sequence":
            import mapi_fx_sequence
            mapi_fx_sequence.run(port, fixture, tls, Client, paths[0], connect, logon)
        elif mode == "folder-uploads":
            import mapi_folder_uploads
            mapi_folder_uploads.run(port, fixture, tls, Client, paths[0], connect, logon)
        elif mode == "hierarchy-sync":
            import mapi_hierarchy
            mapi_hierarchy.run(port, fixture, tls, Client, paths[0], connect, logon)
        elif mode == "contents-sync":
            import mapi_contents
            mapi_contents.run(port, fixture, tls, Client, paths[0], connect, logon)
        elif mode == "replica-ids":
            import mapi_replica_ids
            mapi_replica_ids.run(port, fixture, tls, Client, paths[0], connect, logon)
        elif mode == "replica-holes":
            import mapi_replica_holes
            mapi_replica_holes.run(port, fixture, tls, Client, paths[0], connect, logon)
        elif mode == "hard-deletes":
            import mapi_hard_deletes
            mapi_hard_deletes.run(port, fixture, tls, Client, paths[0], connect, logon)
        elif mode == "hierarchy-deletes":
            import mapi_hierarchy_deletes
            mapi_hierarchy_deletes.run(port, fixture, tls, Client, paths[0], connect, logon)
        elif mode == "message-moves":
            import mapi_message_moves
            mapi_message_moves.run(port, fixture, tls, Client, paths[0], connect, logon)
        elif mode == "collector-read":
            import mapi_collector
            mapi_collector.run(port, fixture, tls, Client, paths[0], connect, logon)
        else:
            mapi_notifications.run(port, fixture, tls, Client, paths[0], connect, logon)
        return
    server_dn = document.find(f".//{{{result_ns}}}ServerDN").text
    database_dn = document.find(f".//{{{result_ns}}}MdbDN").text

    def referral(kind, name, expected, error=0, **options):
        payload = struct.pack("<I", 0xffffffff) + (name + "\0").encode("utf-16le") + b"\0" * 4
        code, result = address_book.call(kind, payload, **options)
        assert code == 0 and struct.unpack_from("<II", result) == (0, error)
        assert result[-4:] == b"\0" * 4 and result[8:-4].decode("utf-16le") == expected + "\0"

    # Referrals work before Bind, with authentication but no context allocation.
    referral("GetAddressBookUrl", dn, published[1])
    referral("GetAddressBookUrl", "", published[1])
    referral("GetAddressBookUrl", dn.upper(), published[1], cookie="MapiContext=unknown")
    referral("GetMailboxUrl", server_dn, published[0])
    referral("GetMailboxUrl", database_dn.upper(), published[0])
    referral("GetMailboxUrl", "/o=solidMailer/ou=Servers/cn=Configuration/cn=Servers/cn=" + urlsplit(published[0]).hostname, published[0])
    for kind in ("GetAddressBookUrl", "GetMailboxUrl"):
        referral(kind, "https://attacker.invalid/redirect", "", error=0x8004010f)
        referral(kind, "/o=other/ou=other/cn=Configuration/cn=Servers/cn=other", "", error=0x8004010f)
        assert address_book.call(kind, b"\0" * 4 + b"\0\0" + b"\0" * 4, authenticate=False)[0] == 401
        assert address_book.call(kind, b"\0" * 5)[0] == 12
    assert address_book.cookie is None and address_book.call("PING")[0] == 13
    connect = dn.encode("ascii") + b"\0" + struct.pack("<5I", 0, 1252, 1033, 1033, 0)
    code, body = mail.call("Connect", connect)
    assert code == 0 and struct.unpack_from("<5I", body) == (0, 0, 300000, 3, 1000)
    prefix, display = body[20:].split(b"\0", 1)
    assert prefix == b"/o=solidMailer/ou=Servers/cn=Recipients/cn="
    end = next(index for index in range(0, len(display) - 1, 2) if display[index:index + 2] == b"\0\0")
    assert display[:end].decode("utf-16le") and struct.unpack("<I", display[end + 2:]) == (0,)
    assert mail.call("PING")[0] == 0
    assert mail.call("PING", authenticate=False)[0] == 401, "context cookies must not authenticate HTTP"
    assert mail.call("PING", user="alice@example.test", password="correct alice password", path="/mapi/emsmdb/")[0] == 11
    assert mail.call("PING", password=fixture["primary_password"])[0] == 11, "contexts must remain bound to their creating credential"
    code, bound = address_book.call("Bind", struct.pack("<IBI", 0, 0, 0))
    assert code == 0 and len(bound) == 28 and struct.unpack_from("<II", bound) == (0, 0)
    book_guid = uuid.UUID(bytes_le=bound[8:24])
    assert book_guid.int != 0
    before_referral = address_book.cookie
    referral("GetAddressBookUrl", dn, published[1])
    referral("GetMailboxUrl", server_dn, published[0])
    assert address_book.cookie == before_referral and address_book.call("PING")[0] == 0
    assert address_book.call("GetAddressBookUrl", b"\0" * 5)[0] == 12
    assert address_book.call("PING")[0] == 0
    assert mail.call("GetAddressBookUrl", b"\0" * 4 + (dn + "\0").encode("utf-16le") + b"\0" * 4)[0] == 5
    assert mail.call("PING")[0] == 0
    assert address_book.call("PING", cookie=mail.cookie)[0] == 11
    import nspi_clients
    directory = nspi_clients.run(address_book, fixture, book_guid)
    referral("GetAddressBookUrl", directory["alice_entry"][28:-1].decode("ascii"), "", error=0x8004010f)
    assert address_book.call("PING")[0] == 0
    assert address_book.call("Unbind", b"\0" * 8)[0] == 0
    assert address_book.call("PING")[0] == 10
    logon = b"\xfe\0\0\1" + struct.pack("<IIH", 0, 0, len(dn) + 1) + dn.encode("ascii") + b"\0"
    assert mail.rops(logon, [0xffffffff], maximum=16)[0] == 0x47d
    error, unprocessed, unchanged = mail.rops(logon, [0xffffffff], maximum=128)
    assert error == 0 and unprocessed[:1] == b"\xff" and unprocessed[3:] == logon and unchanged == [0xffffffff]
    assert struct.unpack_from("<H", unprocessed, 1)[0] == 180
    _, rejected, _ = mail.rops(b"\x7b\0\0", [0xffffffff])
    assert struct.unpack_from("<I", rejected, 2)[0] == 0x80040108, "a buffer-size failure created a logon"
    error, logged_on, handles = mail.rops(logon, [0xffffffff])
    assert error == 0 and len(logged_on) == 166 and logged_on[:7] == b"\xfe\0\0\0\0\0\1"
    folders = struct.unpack_from("<13Q", logged_on, 7)
    assert len(set(folders)) == 13 and all(struct.pack("<Q", folder)[:2] == b"\1\0" for folder in folders)
    assert uuid.UUID(bytes_le=logged_on[112:128]) == uuid.UUID(fixture["owner"])
    assert struct.unpack_from("<H", logged_on, 128)[0] == 1
    assert uuid.UUID(bytes_le=logged_on[130:146]) == uuid.UUID(fixture["owner"])
    assert handles[0] != 0xffffffff
    store = handles[0]
    _, received, _ = mail.rops(b"\x27\0\0IPM.Note\0", [store])
    assert received[:6] == b"\x27\0\0\0\0\0" and struct.unpack_from("<Q", received, 6)[0] == folders[4]
    _, opened, opened_handles = mail.rops(b"\2\0\0\1" + struct.pack("<Q", folders[4]) + b"\0", [store, 0xffffffff])
    assert opened == b"\2\1\0\0\0\0\0\0" and opened_handles[1] != 0xffffffff
    inbox_handle = opened_handles[1]

    class PropertyReader:
        def __init__(self, value):
            self.value, self.offset = value, 0

        def take(self, count):
            assert 0 <= count <= len(self.value) - self.offset
            data = self.value[self.offset:self.offset + count]
            self.offset += count
            return data

        def integer(self, size):
            return int.from_bytes(self.take(size), "little")

        def property(self, kind):
            if kind in (3, 0xa):
                return self.integer(4)
            if kind in (0x14, 0x40):
                return self.integer(8)
            if kind == 0xb:
                return bool(self.integer(1))
            if kind in (0x102, 0xfb):
                return self.take(self.integer(2))
            if kind in (0x1e, 0x1f):
                unit = 1 if kind == 0x1e else 2
                data = bytearray()
                while True:
                    part = self.take(unit)
                    if not any(part):
                        break
                    data.extend(part)
                return bytes(data).decode("cp1252" if unit == 1 else "utf-16le")
            raise AssertionError(("unknown property type", kind))

        def row(self, tags):
            flagged = self.integer(1)
            assert flagged in (0, 1)
            values = []
            for tag in tags:
                kind = tag & 0xffff
                if not kind:
                    kind = self.integer(2)
                flag = self.integer(1) if flagged else 0
                assert flag in (0, 1, 0xa)
                values.append({"error": self.integer(4)} if flag == 0xa else None if flag == 1 else self.property(kind))
            return values

    def get_properties(handle, tags, size=0, maximum=262144, follow=b""):
        request = b"\7\0\0" + struct.pack("<HHH", size, 1, len(tags)) + struct.pack("<" + "I" * len(tags), *tags)
        error, response, _ = mail.rops(request + follow, [handle], maximum)
        assert error == 0 and response[:6] == b"\7\0\0\0\0\0", (error, response)
        reader = PropertyReader(response[6:])
        values = reader.row(tags)
        if not follow:
            assert reader.offset == len(reader.value)
        return values, response[6 + reader.offset:]

    values, _ = get_properties(store, [0x0fff0102, 0x661b0102, 0x661c0000, 0x35e00102, 0x35e20102, 0x35e40102, 0x66380102])
    assert values[0][4:20] == bytes.fromhex("38a1bb1005e5101aa1bb08002b2a56c2") and values[0].endswith(dn.encode() + b"\0")
    assert values[1][4:20] == bytes.fromhex("dca740c8c042101ab4b908002b2fe182") and values[1].endswith(dn.encode() + b"\0")
    assert isinstance(values[2], str) and values[2]
    for entry, index in zip(values[3:6], (3, 5, 6)):
        assert len(entry) == 46 and uuid.UUID(bytes_le=entry[4:20]) == uuid.UUID(fixture["owner"])
        assert entry[22:38] == entry[4:20] and entry[38:44] == struct.pack("<Q", folders[index])[2:]
    assert values[6] == b"\1\0" + uuid.UUID(fixture["owner"]).bytes_le
    tags = [0x3001001f, 0x0ffe0003, 0x67480014, 0x67490014, 0x0fff0102, 0x36020003, 0x12340003, 0x3001000b]
    values, _ = get_properties(inbox_handle, tags)
    assert values[:4] == ["INBOX", 3, folders[4], folders[3]] and len(values[4]) == 46
    assert values[5] == 0 and values[6:] == [{"error": 0x8004010f}] * 2
    values, _ = get_properties(inbox_handle, [0x3001001f], size=2)
    assert values == [{"error": 0x8007000e}]
    values, later = get_properties(store, [0x0fff0102], maximum=64, follow=b"\x7b\0\0")
    assert values == [{"error": 0x8007000e}] and later == b"\x7b\0" + b"\0" * 8
    _, all_properties, _ = mail.rops(b"\10\0\0" + struct.pack("<HH", 0, 1), [inbox_handle])
    assert all_properties[:6] == b"\10\0\0\0\0\0"
    reader = PropertyReader(all_properties[6:])
    count = reader.integer(2)
    properties = {}
    for _ in range(count):
        tag = reader.integer(4)
        properties[tag] = reader.property(tag & 0xffff)
    assert reader.offset == len(reader.value) and properties[0x67480014] == folders[4] and properties[0x3001001f] == "INBOX"
    _, listed, _ = mail.rops(b"\11\0\0", [inbox_handle])
    assert listed[:6] == b"\11\0\0\0\0\0" and set(struct.unpack("<" + "I" * count, listed[8:])) == set(properties)

    def jmap(name, arguments):
        arguments["accountId"] = fixture["owner"]
        payload = json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                              "methodCalls": [[name, arguments, "c"]]}).encode()
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request("POST", "/jmap", payload, {"Authorization": authorization, "Content-Type": "application/json"})
        response = connection.getresponse()
        value = json.loads(response.read())["methodResponses"][0]
        assert response.status == 200 and value[0] == name, value
        connection.close()
        return value[1]

    def upload_bytes(raw, content_type="application/octet-stream"):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request("POST", f'/jmap/upload/{fixture["owner"]}', raw,
                           {"Authorization": authorization, "Content-Type": content_type})
        response = connection.getresponse()
        result = json.loads(response.read())
        assert response.status == 201, result
        connection.close()
        return result["blobId"]

    parent = jmap("Mailbox/set", {"create": {"p": {"name": "MAPI café"}}})["created"]["p"]["id"]
    child = jmap("Mailbox/set", {"create": {"c": {"name": "Child 📨", "parentId": parent}}})["created"]["c"]["id"]
    _, _, ipm = mail.rops(b"\2\0\0\1" + struct.pack("<Q", folders[3]) + b"\0", [store, 0xffffffff])
    # These property/stream checks opt out of unsolicited table notifications;
    # the dedicated notification client exercises enabled live table watches.
    _, hierarchy, table_handles = mail.rops(b"\4\0\0\1\x54", [ipm[1], 0xffffffff])
    assert hierarchy[:6] == b"\4\1\0\0\0\0"
    total = struct.unpack_from("<I", hierarchy, 6)[0]
    table = table_handles[1]
    _, unset_columns, _ = mail.rops(b"\x15\0\0\0\1\1\0", [table])
    assert struct.unpack_from("<I", unset_columns, 2)[0] == 0x4b9
    table_columns = [0x3001001f, 0x67480014, 0x67490014, 0x30050003, 0x3613001f]
    set_columns = b"\x12\0\0\0" + struct.pack("<H", len(table_columns)) + struct.pack("<5I", *table_columns)
    assert mail.rops(set_columns, [table])[1] == b"\x12\0" + b"\0" * 5

    def table_rows(count=2, flags=0, forward=True, maximum=262144):
        error, result, _ = mail.rops(b"\x15\0\0" + bytes([flags, int(forward)]) + struct.pack("<H", count), [table], maximum)
        assert error == 0 and result[:6] == b"\x15\0\0\0\0\0", (error, result)
        reader = PropertyReader(result[6:])
        origin, number = reader.integer(1), reader.integer(2)
        values = [reader.row(table_columns) for _ in range(number)]
        assert reader.offset == len(reader.value) and number <= count
        return origin, values

    assert table_rows(flags=1) == table_rows(flags=1), "NoAdvance moved the cursor"
    _, position, _ = mail.rops(b"\x17\0\0", [table])
    assert struct.unpack_from("<II", position, 6) == (0, total)
    # A too-small table response must leave the cursor in place.
    _, too_small, _ = mail.rops(b"\x15\0\0\0\1\1\0", [table], maximum=32)
    assert struct.unpack_from("<I", too_small, 2)[0] == 0x47d
    found = []
    for _ in range(total + 1):
        origin, rows = table_rows()
        found.extend(rows)
        if origin == 2:
            break
    assert len(found) == total and len({row[1] for row in found}) == total
    by_name = {row[0]: row for row in found}
    assert {"INBOX", "Calendar", "Contacts", "MAPI café", "Child 📨"}.issubset(by_name)
    assert by_name["MAPI café"][2:4] == [folders[3], 1]
    assert by_name["Child 📨"][2:4] == [by_name["MAPI café"][1], 2]
    assert by_name["Calendar"][4] == "IPF.Appointment" and by_name["Contacts"][4] == "IPF.Contact"
    assert table_rows(count=2, forward=False)[1] == found[-2:], "backward hierarchy reads reversed table order"
    seek = b"\x18\0\0\2" + struct.pack("<i", -1) + b"\1"
    assert mail.rops(seek, [table])[1] == b"\x18\0" + b"\0" * 5 + struct.pack("<i", -1)
    assert table_rows(count=1)[1] == [found[-1]]
    assert mail.rops(b"\x1a\0\0" + struct.pack("<II", 0, 1), [table])[1] == b"\x1a\0" + b"\0" * 4
    # Concurrent deletion cannot strand a stable cursor on a vanished row.
    assert jmap("Mailbox/set", {"destroy": [child]})["destroyed"] == [child]
    origin, after_delete = table_rows(count=256)
    assert origin == 2 and len(after_delete) == total - 1 and all(row[0] != "Child 📨" for row in after_delete)
    mail.rops(b"\1\0\0", [table])

    # Build native JMAP messages, then discover and read the same physical
    # mailbox views through independent MAPI encoders and property decoders.
    inbox_id = next(box["id"] for box in jmap("Mailbox/get", {})["list"] if box["role"] == "inbox")
    long_subject = "L" * 9000
    plain_body = "Shared MAPI message body.\n" + "café 📨 & text.\n" * 6000
    html_body = "<html><body><p>HTML café 📨 &amp; text.</p></body></html>"
    binary_attachment = bytes(range(256)) * 1024 + b"\0\r\n\xff"
    text_attachment = "café\r\n".encode("cp1252")
    binary_blob, text_blob = upload_bytes(binary_attachment), upload_bytes(text_attachment)
    nested_payload = b"nested\0payload\xff"
    nested_body = "Nested café 📨 body.\n"
    deep_body = "Deep message body.\n"
    deep = EmailMessage(policy=SMTP)
    deep["From"], deep["To"], deep["Subject"] = "deep@example.test", "reader@example.test", "Deep message"
    deep.set_content(deep_body)
    nested = EmailMessage(policy=SMTP)
    nested["From"] = "Nested Sender <nested@example.test>"
    nested["To"] = "Nested Reader <reader@example.test>"
    nested["Subject"] = "Re: Embedded café 📨"
    nested["Date"] = "Fri, 11 Dec 2026 12:13:14 +0000"
    nested["Message-ID"] = "<nested@example.test>"
    nested.set_content(nested_body)
    nested.add_attachment(nested_payload, maintype="application", subtype="octet-stream", filename="nested.bin")
    nested.add_attachment(deep)
    nested_blob = upload_bytes(nested.as_bytes(), "message/rfc822")
    created = jmap("Email/set", {"create": {
        "a": {"mailboxIds": {inbox_id: True}, "keywords": {"$draft": True},
              "from": [{"email": fixture["email"], "name": "Admin café"}],
              "to": [{"email": "alice@example.test", "name": "Alice 📨"}],
              "cc": [{"email": "cc@example.test", "name": "Carbon"}],
              "bcc": [{"email": "hidden@example.test", "name": "Hidden"}],
              "subject": "Re: Native café 📨", "sentAt": "2026-01-02T03:04:05Z",
              "textBody": [{"partId": "text", "type": "text/plain"}],
              "attachments": [{"blobId": binary_blob, "type": "application/octet-stream", "name": "payload café 📨.bin"},
                              {"blobId": text_blob, "type": "text/plain", "charset": "windows-1252", "name": "latin1.txt"},
                              {"blobId": nested_blob, "type": "message/rfc822", "name": "attached.eml"}],
              "bodyValues": {"text": {"value": plain_body}}},
        "b": {"mailboxIds": {inbox_id: True}, "subject": "Second native message",
              "htmlBody": [{"partId": "html", "type": "text/html"}],
              "bodyValues": {"html": {"value": html_body}}},
        "large": {"mailboxIds": {inbox_id: True}, "subject": long_subject},
    }})
    assert set(created["created"]) == {"a", "b", "large"}, created
    native_ids = [created["created"][key]["id"] for key in ("a", "b", "large")]
    _, contents, content_handles = mail.rops(b"\5\0\0\1\x50", [inbox_handle, 0xffffffff])
    assert contents[:6] == b"\5\1\0\0\0\0" and struct.unpack_from("<I", contents, 6)[0] == 3
    table = content_handles[1]
    table_columns = [0x674a0014, 0x67480014, 0x0037001f, 0x0e070003, 0x0fff0102, 0x00390040]
    columns_request = b"\x12\0\0\0" + struct.pack("<H", len(table_columns)) + struct.pack("<6I", *table_columns)
    assert mail.rops(columns_request, [table])[1] == b"\x12\0" + b"\0" * 5
    assert table_rows(flags=1, count=1) == table_rows(flags=1, count=1)
    origin, messages = table_rows(count=100)
    assert origin == 2 and len(messages) == 3
    assert table_rows(count=2, forward=False)[1] == messages[-2:], "backward content reads reversed table order"
    message = next(row for row in messages if row[2] == "Re: Native café 📨")
    mid = message[0]
    assert all(row[1] == folders[4] for row in messages) and len({row[0] for row in messages}) == 3
    assert message[3] & 8 and not message[3] & 1
    assert message[4][20:22] == b"\7\0" and len(message[4]) == 70
    assert message[4][38:44] == struct.pack("<Q", folders[4])[2:]
    assert message[4][62:68] == struct.pack("<Q", mid)[2:]
    assert message[5] == 134117966450000000  # 2026-01-02T03:04:05Z as FILETIME
    large_mid = next(row[0] for row in messages if row[2] == {"error": 0x8007000e})

    def open_message(client, store_handle, folder, message_id, codepage=0x0fff, mode=0):
        return client.rops(b"\3\0\0\1" + struct.pack("<HQBQ", codepage, folder, mode, message_id), [store_handle, 0xffffffff])

    _, opened, message_handles = open_message(mail, store, folders[4], mid)
    assert opened[:7] == b"\3\1" + b"\0" * 5
    reader = PropertyReader(opened[7:])

    def typed_string(reader):
        typ = reader.integer(1)
        if typ == 0:
            return None
        if typ == 1:
            return ""
        assert typ in (2, 4)
        return reader.property(0x1e if typ == 2 else 0x1f)

    prefix, normalized = typed_string(reader), typed_string(reader)
    assert (prefix or "") + (normalized or "") == "Re: Native café 📨"
    assert reader.integer(2) == 3 and reader.integer(2) == 0

    def recipient_rows(reader, count, read=False, columns=(), details=False):
        recipients = []
        for index in range(count):
            row_id = reader.integer(4) if read else index
            kind, cpid, reserved, length = reader.integer(1), reader.integer(2), reader.integer(2), reader.integer(2)
            assert cpid == 1252 and reserved == 0
            row = PropertyReader(reader.take(length))
            flags = row.integer(2)
            assert flags & 7 in (1, 3) and flags & 0x218 == 0x218
            directory = None
            if flags & 7 == 1:
                assert row.integer(1) == 0
                row.integer(1)
                directory = row.property(0x1e)
            email, name = row.property(0x1f), row.property(0x1f)
            simple = row.property(0x1f) if flags & 0x400 else None
            transmittable = row.property(0x1f) if flags & 0x20 else None
            assert row.integer(2) == len(columns)
            extra = dict(zip(columns, row.row(columns)))
            assert row.offset == len(row.value)
            row_id = extra.get(0x30000003, row_id)
            recipient = (row_id, kind, email, name)
            recipients.append(recipient + (extra, directory, simple, transmittable) if details else recipient)
        assert reader.offset == len(reader.value)
        return recipients

    recipients = recipient_rows(reader, reader.integer(1))
    assert recipients == [(0, 1, "alice@example.test", "Alice 📨"), (1, 2, "cc@example.test", "Carbon"), (2, 3, "hidden@example.test", "Hidden")]
    message_handle = message_handles[1]
    _, read_recipients, _ = mail.rops(b"\x0f\0\0" + struct.pack("<IH", 1, 0), [message_handle])
    assert read_recipients[:6] == b"\x0f\0" + b"\0" * 4
    reader = PropertyReader(read_recipients[6:])
    assert recipient_rows(reader, reader.integer(1), read=True) == recipients[1:]
    values, _ = get_properties(message_handle, [0x0037001f, 0x0e1d001f, 0x003d001f, 0x0e04001f, 0x0e03001f, 0x0e02001f, 0x0e070003, 0x0e69000b])
    assert values == ["Re: Native café 📨", "Native café 📨", "Re: ", "Alice 📨", "Carbon", "Hidden", 24, False], values
    assert get_properties(message_handle, [0x0ff40003, 0x0ff70003])[0] == [2, 0]
    versions = [0x30080040, 0x67a40014, 0x65e20102, 0x67090040, 0x65e30102]
    version = get_properties(message_handle, versions)[0]
    assert len(version[2]) == 22 and version[2] == uuid.UUID(fixture["owner"]).bytes_le + struct.pack("<Q", version[1])[2:]
    assert version[4] == b"\x16" + version[2], "native predecessor list must include its current change key"
    source_key = uuid.UUID(fixture["owner"]).bytes_le + struct.pack("<Q", mid)[2:]
    parent_key = uuid.UUID(fixture["owner"]).bytes_le + struct.pack("<Q", folders[4])[2:]
    assert get_properties(message_handle, [0x65e00102, 0x65e10102])[0] == [source_key, parent_key]

    def mark_read(flags, maximum=262144):
        return mail.rops(b"\x11\0\0\1" + bytes([flags]), [inbox_handle, message_handle], maximum=maximum)

    assert mark_read(0, maximum=24)[0] == 0x47d
    assert get_properties(message_handle, [0x0e69000b])[0] == [False], "short reply mutated read state"
    # Validate every handle index before executing any operation in a batch.
    malformed = Client(paths[0])
    assert malformed.call("Connect", connect)[0] == 0
    _, _, malformed_store = malformed.rops(logon, [0xffffffff])
    _, _, malformed_folder = malformed.rops(b"\2\0\0\1" + struct.pack("<Q", folders[4]) + b"\0", [malformed_store[0], 0xffffffff])
    _, _, malformed_message = open_message(malformed, malformed_store[0], folders[4], mid)
    operations = b"\x11\0\0\1\0" + b"\x11\0\2\xff\0"
    data = struct.pack("<H", len(operations) + 2) + operations + struct.pack("<II", malformed_folder[1], malformed_message[1])
    packet = struct.pack("<HHHH", 0, 4, len(data), len(data)) + data
    assert malformed.call("Execute", struct.pack("<II", 0, len(packet)) + packet + struct.pack("<II", 262144, 0))[0] == 12
    assert malformed.call("PING")[0] == 15
    assert get_properties(message_handle, [0x0e69000b])[0] == [False]
    assert mark_read(0)[1] == b"\x11\0" + b"\0" * 5, "private-store ReadStatusChanged must be zero"
    assert get_properties(message_handle, [0x0e070003, 0x0e69000b])[0] == [25, True]
    read_email = jmap("Email/get", {"ids": [native_ids[0]], "properties": ["id", "keywords"]})
    assert read_email["list"][0]["keywords"]["$seen"] is True
    for flags in [1, 0x0b, 0x10, 0x20, 0x40, 0x60]:
        assert mark_read(flags)[1] == b"\x11\0" + b"\0" * 5
    assert jmap("Email/get", {"ids": [native_ids[0]], "properties": ["id"]})["state"] == read_email["state"], "unchanged/notification-only read flags generated changes"
    assert get_properties(message_handle, versions)[0] == version, "read status changed the content version or time"
    _, invalid, _ = mark_read(0x14)
    assert struct.unpack_from("<I", invalid, 2)[0] == 0x80070057
    assert mark_read(5)[1] == b"\x11\0" + b"\0" * 5
    assert get_properties(message_handle, [0x0e070003, 0x0e69000b])[0] == [24, False]
    assert get_properties(message_handle, versions)[0] == version
    # Table cells and full-message projections have distinct bounded budgets.
    _, _, large_handles = open_message(mail, store, folders[4], large_mid)
    assert get_properties(large_handles[1], [0x0037001f])[0] == [long_subject]
    assert get_properties(large_handles[1], [0x0037001f], size=64)[0] == [{"error": 0x8007000e}]

    # Best-body discovery must identify real MIME formats while large body
    # values use property streams instead of expanding a property/table row.
    best_body = [0x1000001f, 0x10090102, 0x10130102, 0x0e1f000b, 0x10160003]
    missing, streamed = {"error": 0x8004010f}, {"error": 0x8007000e}
    assert get_properties(message_handle, best_body)[0] == [streamed, missing, missing, False, 1]
    html_mid = next(row[0] for row in messages if row[2] == "Second native message")
    _, _, html_handles = open_message(mail, store, folders[4], html_mid)
    html_version = get_properties(html_handles[1], versions)[0]
    missing_mid = int.from_bytes(b"\1\0" + b"\xff" * 6, "little")

    def mark_many(flags, ids, folder_handle=inbox_handle, asynchronous=False):
        request = b"\x66\0\0" + bytes([int(asynchronous), flags]) + struct.pack("<H", len(ids)) + struct.pack("<" + "Q" * len(ids), *ids)
        return mail.rops(request, [folder_handle])

    _, partial, _ = mark_many(1, [mid, mid, html_mid, missing_mid, 2], asynchronous=True)
    assert partial == b"\x66\0" + b"\0" * 4 + b"\1"
    assert get_properties(message_handle, [0x0e69000b])[0] == [True]
    assert get_properties(html_handles[1], [0x0e69000b])[0] == [True]
    assert get_properties(message_handle, versions)[0] == version
    assert get_properties(html_handles[1], versions)[0] == html_version
    assert mark_many(5, [mid, html_mid])[1] == b"\x66\0" + b"\0" * 5
    _, _, sent_folder = mail.rops(b"\2\0\0\1" + struct.pack("<Q", folders[6]) + b"\0", [store, 0xffffffff])
    assert mark_many(0, [mid], folder_handle=sent_folder[1])[1] == b"\x66\0" + b"\0" * 4 + b"\1"
    mail.rops(b"\1\0\0", [sent_folder[1]])
    assert get_properties(message_handle, [0x0e69000b])[0] == [False]
    assert get_properties(html_handles[1], [0x0e69000b])[0] == [False]
    assert get_properties(html_handles[1], best_body)[0] == [streamed, missing, streamed, False, 3]
    assert get_properties(html_handles[1], [0x1000001f, 0x10160003])[0] == [streamed, 1], "best body did not fit requested formats"
    assert get_properties(html_handles[1], [0x3fde0003])[0] == [65001]

    def open_stream(message_handle, tag, client=mail, mode=0):
        error, response, handles = client.rops(b"\x2b\0\0\1" + struct.pack("<IB", tag, mode), [message_handle, 0xffffffff])
        assert error == 0 and response[:6] == b"\x2b\1" + b"\0" * 4, (error, response)
        assert len(response) == 10
        return handles[1], struct.unpack_from("<I", response, 6)[0]

    def read_stream(handle, count=65535, extended=False, client=mail):
        body = struct.pack("<HI", 0xbabe, count) if extended else struct.pack("<H", count)
        error, response, _ = client.rops(b"\x2c\0\0" + body, [handle])
        assert error == 0 and response[:6] == b"\x2c\0" + b"\0" * 4, (error, response)
        length = struct.unpack_from("<H", response, 6)[0]
        assert len(response) == 8 + length and length <= count
        return response[8:]

    def seek_stream(handle, origin, offset):
        error, response, _ = mail.rops(b"\x2e\0\0" + struct.pack("<Bq", origin, offset), [handle])
        assert error == 0 and response[:6] == b"\x2e\0" + b"\0" * 4, (error, response)
        return struct.unpack_from("<Q", response, 6)[0]

    def all_stream(handle, length):
        # Split UTF-16 code units deliberately, then use extended and bounded
        # ordinary reads; byte streams must preserve every original byte.
        chunks = [read_stream(handle, 7), read_stream(handle, 7)]
        while sum(map(len, chunks)) < length:
            part = read_stream(handle, 2000000, extended=True)
            assert part
            chunks.append(part)
        assert read_stream(handle) == b""
        assert sum(map(len, chunks)) == length
        _, response, _ = mail.rops(b"\x5e\0\0", [handle])
        assert response == b"\x5e\0" + b"\0" * 4 + struct.pack("<I", length)
        return b"".join(chunks)

    body_stream, length = open_stream(message_handle, 0x1000001f)
    _, undersized, same_handles = mail.rops(b"\x2c\0\0" + struct.pack("<H", 16), [body_stream], maximum=22)
    assert undersized[:1] == b"\xff" and same_handles == [body_stream], "a short response buffer was reported as stream EOF"
    decoded_body = all_stream(body_stream, length)
    assert decoded_body.decode("utf-16le").replace("\r\n", "\n") == plain_body
    assert seek_stream(body_stream, 2, -8) == length - 8
    assert read_stream(body_stream) == decoded_body[-8:]
    assert seek_stream(body_stream, 0, 0) == 0 and read_stream(body_stream, 0) == b""
    _, invalid, _ = mail.rops(b"\x2e\0\0" + struct.pack("<Bq", 0, -1), [body_stream])
    assert struct.unpack_from("<I", invalid, 2)[0] == 0x80030019
    assert read_stream(body_stream, 8) == decoded_body[:8], "a failed seek moved the stream"
    for origin, offset, expected in [(0, 0x80000001, 0x80030019), (3, 0, 0x80030057)]:
        _, invalid, _ = mail.rops(b"\x2e\0\0" + struct.pack("<Bq", origin, offset), [body_stream])
        assert struct.unpack_from("<I", invalid, 2)[0] == expected
    assert seek_stream(body_stream, 2, 1000) == length + 1000 and read_stream(body_stream) == b""
    mail.rops(b"\1\0\0", [body_stream])
    _, released, _ = mail.rops(b"\x2c\0\0\1\0", [body_stream])
    assert struct.unpack_from("<I", released, 2)[0] == 0x80040108
    for handle, tag, expected, encoding in [
        (large_handles[1], 0x0037001f, long_subject, "utf-16le"),
        # Native MIME canonicalization retains its required final CRLF.
        (html_handles[1], 0x10130102, html_body + "\n", "utf-8"),
    ]:
        stream, length = open_stream(handle, tag)
        actual = all_stream(stream, length).decode(encoding).replace("\r\n", "\n")
        assert actual == expected, (hex(tag), len(actual), len(expected), repr(actual[-100:]))
        mail.rops(b"\1\0\0", [stream])
    stream, length = open_stream(html_handles[1], 0x1000001e)
    assert "HTML café ? & text." in all_stream(stream, length).decode("cp1252")
    mail.rops(b"\1\0\0", [stream])
    stream, length = open_stream(message_handle, 0x65e00102)
    assert length == 22 and all_stream(stream, length) == source_key
    mail.rops(b"\1\0\0", [stream])
    stream, length = open_stream(html_handles[1], 0x007d001f)
    assert "Subject: Second native message" in all_stream(stream, length).decode("utf-16le")
    mail.rops(b"\1\0\0", [stream])

    # Attachment tables have a six-byte constructor reply, not the contents
    # table's extra RowCount. Exercise metadata, paging and exact binary bytes.
    _, attachment_table, attachment_tables = mail.rops(b"\x21\0\0\1\x40", [message_handle, 0xffffffff])
    assert attachment_table == b"\x21\1" + b"\0" * 4
    attachment_table = attachment_tables[1]
    attachment_columns = [0x0e210003, 0x3707001f, 0x0e200003, 0x37050003, 0x370e001f, 0x7ffe000b]
    mail.rops(b"\x12\0\0\0" + struct.pack("<H", len(attachment_columns)) + struct.pack("<6I", *attachment_columns), [attachment_table])

    def attachment_rows(count=1, flags=0, forward=True):
        _, response, _ = mail.rops(b"\x15\0\0" + bytes([flags, int(forward)]) + struct.pack("<H", count), [attachment_table])
        assert response[:6] == b"\x15\0" + b"\0" * 4, response
        reader = PropertyReader(response[6:])
        origin, count = reader.integer(1), reader.integer(2)
        rows = [reader.row(attachment_columns) for _ in range(count)]
        assert reader.offset == len(reader.value)
        return origin, rows

    assert attachment_rows(flags=1) == attachment_rows(flags=1)
    first, second = attachment_rows()[1][0], attachment_rows()[1][0]
    assert [first, second] == [[0, "payload café 📨.bin", len(binary_attachment), 1, "application/octet-stream", False],
                               [1, "latin1.txt", len(text_attachment), 1, "text/plain", False]]
    assert attachment_rows(count=2, forward=False)[1] == [first, second]
    _, valid, _ = mail.rops(b"\x52\0\0", [message_handle])
    assert valid == b"\x52\0" + b"\0" * 4 + struct.pack("<HIII", 3, 0, 1, 2)
    _, small_ids, _ = mail.rops(b"\x52\0\0", [message_handle], maximum=22)
    assert struct.unpack_from("<I", small_ids, 2)[0] == 0x47d

    def open_attachment(parent, number, flags=3, client=mail):
        _, response, handles = client.rops(b"\x22\0\0\1" + struct.pack("<BI", flags, number), [parent, 0xffffffff])
        assert response == b"\x22\1" + b"\0" * 4, response
        return handles[1]

    attachment_handle = open_attachment(message_handle, 0)
    assert get_properties(attachment_handle, [0x3707001f, 0x3703001f, 0x0ffe0003, 0x37010102])[0] == ["payload café 📨.bin", ".bin", 7, streamed]
    unmodified_record, = get_properties(attachment_handle, [0x0ff90102])[0]
    attachment_stream, length = open_stream(attachment_handle, 0x37010102)
    assert length == len(binary_attachment) and all_stream(attachment_stream, length) == binary_attachment
    mail.rops(b"\1\0\0", [attachment_stream])
    text_handle = open_attachment(message_handle, 1)
    assert get_properties(text_handle, [0x371b001f])[0] == ["windows-1252"]
    stream, length = open_stream(text_handle, 0x37010102)
    assert all_stream(stream, length) == text_attachment, "text attachment bytes were transcoded"
    mail.rops(b"\1\0\0", [stream])
    stream, length = open_stream(attachment_handle, 0x3707001f)
    assert all_stream(stream, length).decode("utf-16le") == "payload café 📨.bin"
    mail.rops(b"\1\0\0", [stream])
    _, invalid, _ = mail.rops(b"\x22\0\0\1" + struct.pack("<BI", 0, 99999), [message_handle, 0xffffffff])
    assert struct.unpack_from("<I", invalid, 2)[0] == 0x8004010f
    _, denied, _ = mail.rops(b"\x22\0\0\1" + struct.pack("<BI", 1, 0), [message_handle, 0xffffffff])
    assert struct.unpack_from("<I", denied, 2)[0] == 0x80070005, "read-only parent granted write access"
    _, invalid, _ = mail.rops(b"\x22\0\0\1" + struct.pack("<BI", 2, 0), [message_handle, 0xffffffff])
    assert struct.unpack_from("<I", invalid, 2)[0] == 0x80070057
    # message/rfc822 attachments are native message objects, including their
    # own recipients, attachment numbering and recursively embedded messages.
    embedded_attachment = open_attachment(message_handle, 2)
    assert get_properties(embedded_attachment, [0x37050003, 0x370e001f, 0x37010102])[0] == [5, "message/rfc822", missing]
    _, unprocessed, unchanged = mail.rops(b"\x46\0\0\1" + struct.pack("<HB", 0x0fff, 0), [embedded_attachment, 0xffffffff], maximum=32)
    assert unprocessed[:1] == b"\xff" and unchanged == [embedded_attachment, 0xffffffff]

    def open_embedded(attachment, subject, expected_recipient, client=mail):
        _, response, handles = client.rops(b"\x46\0\0\1" + struct.pack("<HB", 0x0fff, 0), [attachment, 0xffffffff])
        assert response[:7] == b"\x46\1" + b"\0" * 5, response
        reader = PropertyReader(response[7:])
        identifier = reader.integer(8)
        assert identifier != mid and struct.pack("<Q", identifier)[:2] == b"\1\0"
        assert reader.integer(1) == 0
        prefix, normalized = typed_string(reader), typed_string(reader)
        assert (prefix or "") + (normalized or "") == subject
        assert reader.integer(2) == 1 and reader.integer(2) == 0
        assert recipient_rows(reader, reader.integer(1)) == [expected_recipient]
        return handles[1], identifier

    embedded_handle, embedded_mid = open_embedded(embedded_attachment, "Re: Embedded café 📨", (0, 1, "reader@example.test", "Nested Reader"))
    reopened_embedded, same_mid = open_embedded(embedded_attachment, "Re: Embedded café 📨", (0, 1, "reader@example.test", "Nested Reader"))
    assert same_mid == embedded_mid, "embedded MID changed on reopening"
    mail.rops(b"\1\0\0", [reopened_embedded])
    assert get_properties(embedded_handle, [0x0037001f, 0x674a0014, 0x0fff0102, 0x0e1b000b, 0x0ff40003])[0] == ["Re: Embedded café 📨", embedded_mid, missing, True, 2]
    _, standalone, _ = open_message(mail, store, folders[4], embedded_mid)
    assert struct.unpack_from("<I", standalone, 2)[0] == 0x8004010f, "embedded message acquired standalone folder membership"
    _, rows, _ = mail.rops(b"\x0f\0\0" + struct.pack("<IH", 0, 0), [embedded_handle])
    reader = PropertyReader(rows[6:])
    assert recipient_rows(reader, reader.integer(1), read=True) == [(0, 1, "reader@example.test", "Nested Reader")]
    stream, length = open_stream(embedded_handle, 0x1000001f)
    assert all_stream(stream, length).decode("utf-16le").replace("\r\n", "\n") == nested_body
    mail.rops(b"\1\0\0", [stream])
    nested_attachment = open_attachment(embedded_handle, 0)
    stream, length = open_stream(nested_attachment, 0x37010102)
    assert all_stream(stream, length) == nested_payload
    mail.rops(b"\1\0\0", [stream])
    deep_attachment = open_attachment(embedded_handle, 1)
    deep_handle, deep_mid = open_embedded(deep_attachment, "Deep message", (0, 1, "reader@example.test", "reader@example.test"))
    assert deep_mid != embedded_mid
    stream, length = open_stream(deep_handle, 0x1000001f)
    assert all_stream(stream, length).decode("utf-16le").replace("\r\n", "\n") == deep_body
    mail.rops(b"\1\0\0", [stream])
    _, nested_ids, _ = mail.rops(b"\x52\0\0", [embedded_handle])
    assert nested_ids == b"\x52\0" + b"\0" * 4 + struct.pack("<HII", 2, 0, 1)
    _, table_result, nested_tables = mail.rops(b"\x21\0\0\1\x40", [embedded_handle, 0xffffffff])
    assert table_result == b"\x21\1" + b"\0" * 4
    nested_table = nested_tables[1]
    columns = [0x0e210003, 0x3707001f, 0x37050003]
    mail.rops(b"\x12\0\0\0" + struct.pack("<H3I", 3, *columns), [nested_table])
    _, rows, _ = mail.rops(b"\x15\0\0\0\1\x10\0", [nested_table])
    reader = PropertyReader(rows[6:])
    assert reader.integer(1) == 2 and reader.integer(2) == 2
    assert [reader.row(columns), reader.row(columns)] == [[0, "nested.bin", 1], [1, "attachment", 5]]
    assert reader.offset == len(reader.value)
    _, wrong_type, _ = mail.rops(b"\x46\0\0\1" + struct.pack("<HB", 0x0fff, 0), [attachment_handle, 0xffffffff])
    assert struct.unpack_from("<I", wrong_type, 2)[0] == 0x8004010f
    _, denied, _ = mail.rops(b"\x46\0\0\1" + struct.pack("<HB", 0x0fff, 1), [embedded_attachment, 0xffffffff])
    assert struct.unpack_from("<I", denied, 2)[0] == 0x80070005
    _, unknown_codepage, _ = mail.rops(b"\x46\0\0\1" + struct.pack("<HB", 932, 0), [embedded_attachment, 0xffffffff])
    assert struct.unpack_from("<I", unknown_codepage, 2)[0] == 0x3ef
    _, wrong_parent, _ = mail.rops(b"\x46\0\0\1" + struct.pack("<HB", 0x0fff, 0), [message_handle, 0xffffffff])
    assert struct.unpack_from("<I", wrong_parent, 2)[0] == 0x4b9
    # An EWS MIME edit retains the MID but changes its immutable blob. Handles
    # from the earlier version must not silently retarget an attachment number.
    stale_stream, _ = open_stream(attachment_handle, 0x37010102)
    S, M, T = "http://schemas.xmlsoap.org/soap/envelope/", "http://schemas.microsoft.com/exchange/services/2006/messages", "http://schemas.microsoft.com/exchange/services/2006/types"
    namespaces = {"s": S, "m": M, "t": T}

    def soap(op, content, attributes=""):
        payload = f'<s:Envelope xmlns:s="{S}" xmlns:m="{M}" xmlns:t="{T}"><s:Body><m:{op} {attributes}>{content}</m:{op}></s:Body></s:Envelope>'.encode()
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request("POST", "/EWS/Exchange.asmx", payload, {"Authorization": authorization, "Content-Type": "text/xml"})
        response = connection.getresponse()
        result = ET.fromstring(response.read())
        codes = [node.text for node in result.findall(".//m:ResponseCode", namespaces)]
        assert response.status == 200 and codes == ["NoError"], (op, response.status, codes, [node.text for node in result.findall(".//m:MessageText", namespaces)])
        connection.close()
        return result

    found = soap("FindItem", '<m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape><m:ParentFolderIds><t:DistinguishedFolderId Id="inbox"/></m:ParentFolderIds>', 'Traversal="Shallow"')
    item = next(item.find("t:ItemId", namespaces) for item in found.findall(".//t:Message", namespaces) if item.find("t:Subject", namespaces).text == "Re: Native café 📨")
    identifier = f'<t:ItemId Id={quoteattr(item.attrib["Id"])} ChangeKey={quoteattr(item.attrib["ChangeKey"])}/>'
    soap("UpdateItem", '<m:ItemChanges><t:ItemChange>' + identifier + '<t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Subject"/><t:Message><t:Subject>MAPI attachment edit</t:Subject></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges>', 'ConflictResolution="AutoResolve" MessageDisposition="SaveOnly"')
    native_ids[0], = jmap("Email/query", {"filter": {"subject": "MAPI attachment edit"}})["ids"]
    for request, handle in [(b"\7\0\0" + struct.pack("<HHHI", 0, 1, 1, 0x3707001f), attachment_handle),
                            (b"\x2c\0\0\1\0", stale_stream),
                            (b"\x15\0\0\0\1\1\0", attachment_table),
                            (b"\7\0\0" + struct.pack("<HHHI", 0, 1, 1, 0x0037001f), embedded_handle),
                            (b"\x0f\0\0" + struct.pack("<IH", 0, 0), deep_handle),
                            (b"\7\0\0" + struct.pack("<HHHI", 0, 1, 1, 0x3707001f), nested_attachment),
                            (b"\x15\0\0\0\1\1\0", nested_table)]:
        _, changed, _ = mail.rops(request, [handle])
        assert struct.unpack_from("<I", changed, 2)[0] == 0x80040109, "stale attachment object retargeted edited MIME"
    mail.rops(b"\1\0\0", [stale_stream])
    _, _, refreshed = open_message(mail, store, folders[4], mid)
    message_handle = refreshed[1]
    fresh_attachment = open_attachment(message_handle, 0)
    stream, length = open_stream(fresh_attachment, 0x37010102)
    assert all_stream(stream, length) == binary_attachment, "MIME editing changed attachment payload bytes"
    mail.rops(b"\1\0\0", [stream])
    fresh_text = open_attachment(message_handle, 1)
    assert get_properties(fresh_text, [0x371b001f])[0] == ["windows-1252"]
    stream, length = open_stream(fresh_text, 0x37010102)
    assert all_stream(stream, length) == text_attachment, "MIME editing transcoded a text attachment"
    mail.rops(b"\1\0\0", [stream])
    fresh_embedded_attachment = open_attachment(message_handle, 2)
    fresh_embedded, fresh_embedded_mid = open_embedded(fresh_embedded_attachment, "Re: Embedded café 📨", (0, 1, "reader@example.test", "Nested Reader"))
    assert fresh_embedded_mid != embedded_mid, "a replaced MIME version reused an embedded identity"

    # Native draft transactions are private until save and replace immutable
    # MIME without changing the server-assigned MID on subsequent saves.
    drafts_fid = by_name["Drafts"][1]
    _, _, opened_drafts = mail.rops(b"\2\0\0\1" + struct.pack("<Q", drafts_fid) + b"\0", [store, 0xffffffff])
    drafts_handle = opened_drafts[1]
    draft_mailbox_id = next(box["id"] for box in jmap("Mailbox/get", {})["list"] if box.get("role") == "drafts")
    def native_ews_id(email_id):
        return base64.b64encode(b"SMV1" + uuid.UUID(fixture["owner"]).bytes + uuid.UUID(email_id).bytes + uuid.UUID(draft_mailbox_id).bytes).decode()

    def find_draft_mid(subject):
        _, _, handles = mail.rops(b"\5\0\0\1\x10", [drafts_handle, 0xffffffff])
        handle = handles[1]
        tags = [0x674a0014, 0x0037001f]
        mail.rops(b"\x12\0\0\0" + struct.pack("<HII", 2, *tags), [handle])
        _, response, _ = mail.rops(b"\x15\0\0\0\1" + struct.pack("<H", 100), [handle])
        assert response[:6] == b"\x15\0" + b"\0" * 4
        reader = PropertyReader(response[6:])
        reader.integer(1)
        rows = [reader.row(tags) for _ in range(reader.integer(2))]
        assert reader.offset == len(reader.value)
        mail.rops(b"\1\0\0", [handle])
        return next(row[0] for row in rows if row[1] == subject)
    create_request = b"\6\0\0\1" + struct.pack("<HQB", 0x0fff, drafts_fid, 0)
    assert mail.rops(create_request, [store, 0xffffffff], maximum=32)[0] == 0x47d
    _, created_draft, draft_handles = mail.rops(create_request, [store, 0xffffffff])
    assert created_draft[:7] == b"\6\1" + b"\0" * 4 + b"\1" and len(created_draft) == 15
    draft_mid = struct.unpack_from("<Q", created_draft, 7)[0]
    draft_handle = draft_handles[1]

    def set_properties(handle, values, maximum=262144):
        encoded = struct.pack("<H", len(values)) + b"".join(struct.pack("<I", tag) + raw for tag, raw in values)
        return mail.rops(b"\x0a\0\0" + struct.pack("<H", len(encoded)) + encoded, [handle], maximum=maximum)

    def unicode_property(identifier, value):
        return identifier << 16 | 0x1f, (value + "\0").encode("utf-16le")

    def save_draft(handle, flags=2):
        return mail.rops(b"\x0c\0\0\1" + bytes([flags]), [drafts_handle, handle])

    def modify_recipients(handle, rows, columns=(), maximum=262144):
        request = b"\x0e\0\0" + struct.pack("<H", len(columns)) + b"".join(struct.pack("<I", tag) for tag in columns)
        request += struct.pack("<H", len(rows))
        for row_id, kind, value in rows:
            value = value or b""
            request += struct.pack("<IBH", row_id, kind, len(value)) + value
        return mail.rops(request, [handle], maximum)

    def smtp_recipient(email, name, extra=()):
        return struct.pack("<H", 0x025b) + (email + "\0" + name + "\0").encode("utf-16le") + struct.pack("<H", len(extra)) + b"\0" + b"".join(extra)

    def read_native_recipients(handle, start=0, columns=(), details=False):
        _, response, _ = mail.rops(b"\x0f\0\0" + struct.pack("<IH", start, 0), [handle])
        assert response[:6] == b"\x0f\0" + b"\0" * 4, response
        reader = PropertyReader(response[6:])
        return recipient_rows(reader, reader.integer(1), read=True, columns=columns, details=details)

    def reload_message(handle):
        _, response, _ = mail.rops(b"\x10\0\0\0\0", [handle])
        assert response[:7] == b"\x10\0" + b"\0" * 5, response
        reader = PropertyReader(response[7:])
        subject = (typed_string(reader) or "") + (typed_string(reader) or "")
        total, count = reader.integer(2), reader.integer(2)
        columns = [reader.integer(4) for _ in range(count)]
        rows = recipient_rows(reader, reader.integer(1), columns=columns, details=True)
        assert len(rows) == total
        return subject, columns, rows

    recipient_columns = [0x39fe001f, 0x0ffe0003, 0x5fff0003, 0x5ff70102]
    recipient_binary = b"one-off\0\xa1\xff"
    def recipient_extra(email):
        return [(email + "\0").encode("utf-16le"), struct.pack("<I", 6), struct.pack("<I", 0), struct.pack("<H", len(recipient_binary)) + recipient_binary]
    # X500 uses the server's Connect address prefix plus a suffix. Its ANSI
    # display fields and independent Unicode columns use their declared types.
    address_prefix = dn[:-32]
    directory_row = struct.pack("<HBB", 0x0551, len(address_prefix), 0) + dn[-32:].encode() + b"\0"
    directory_row += "Directory café\0Directory\0".encode("cp1252") + struct.pack("<H", 4) + b"\0" + b"".join(recipient_extra("ignored@example.test"))
    requested_recipients = [(7, 1, smtp_recipient("alice@example.test", "Alice 📨", recipient_extra("alice@example.test"))),
                            (42, 2, directory_row), (90, 3, smtp_recipient("hidden@example.test", "Hidden")),
                            (133, 1, smtp_recipient("MixedLocal@recipient.test", "Case"))]
    expected_recipients = [(7, 1, "alice@example.test", "Alice 📨"), (42, 2, fixture["email"], "Directory café"),
                           (90, 3, "hidden@example.test", "Hidden"), (133, 1, "MixedLocal@recipient.test", "Case")]
    assert modify_recipients(draft_handle, requested_recipients, recipient_columns)[1] == b"\x0e\0" + b"\0" * 4
    assert read_native_recipients(draft_handle) == expected_recipients
    assert modify_recipients(draft_handle, [(7, 1, smtp_recipient("wrong@example.test", "Wrong"))], maximum=19)[0] == 0x47d
    assert read_native_recipients(draft_handle) == expected_recipients, "short reply partially changed recipients"
    _, short_reload, _ = mail.rops(b"\x10\0\0\0\0", [draft_handle], maximum=30)
    assert struct.unpack_from("<I", short_reload, 2)[0] == 0x47d
    assert read_native_recipients(draft_handle) == expected_recipients, "failed reload changed the negotiated columns"
    _, cached_columns, cached_recipients = reload_message(draft_handle)
    assert [row[:4] for row in cached_recipients] == expected_recipients
    assert set(cached_columns) == set(recipient_columns + [0x30000003])
    assert cached_recipients[0][4][0x5ff70102] == recipient_binary
    assert cached_recipients[1][4][0x39fe001f] == fixture["email"] and cached_recipients[1][5:7] == (dn, "Directory")
    assert cached_recipients[2][4][0x39fe001f] == {"error": 0x8004010f}
    assert read_native_recipients(draft_handle, 42, cached_columns) == expected_recipients[1:]
    assert struct.unpack_from("<I", mail.rops(b"\x0f\0\0" + struct.pack("<IH", 8, 0), [draft_handle])[1], 2)[0] == 0x8004010f
    assert get_properties(draft_handle, [0x0e04001f, 0x0e03001f, 0x0e02001f])[0] == ["Alice 📨; Case", "Directory café", "Hidden"]

    _, changed, _ = set_properties(draft_handle, [unicode_property(0x0037, "Native unsaved draft"), unicode_property(0x1000, "Draft café 📨 body.")])
    assert changed == b"\x0a\0" + b"\0" * 6, changed
    assert get_properties(draft_handle, [0x0037001f, 0x1000001f])[0] == ["Native unsaved draft", "Draft café 📨 body."]
    assert set_properties(draft_handle, [unicode_property(0x0037, "Must not change")], maximum=30)[0] == 0x47d
    assert get_properties(draft_handle, [0x0037001f])[0] == ["Native unsaved draft"]
    stream, length = open_stream(draft_handle, 0x1000001f)
    assert all_stream(stream, length).decode("utf-16le") == "Draft café 📨 body."
    mail.rops(b"\1\0\0", [stream])
    assert jmap("Email/query", {"filter": {"subject": "Native unsaved draft"}})["ids"] == []
    assert struct.unpack_from("<I", open_message(mail, store, drafts_fid, draft_mid)[1], 2)[0] == 0x8004010f
    _, saved, _ = save_draft(draft_handle)
    assert saved == b"\x0c\0" + b"\0" * 4 + b"\1" + struct.pack("<Q", draft_mid), saved
    first_saved_id, = jmap("Email/query", {"filter": {"subject": "Native unsaved draft"}})["ids"]
    first_saved = jmap("Email/get", {"ids": [first_saved_id], "properties": ["keywords", "textBody", "bodyValues", "to", "cc", "bcc"], "fetchAllBodyValues": True})["list"][0]
    assert first_saved["keywords"]["$draft"] is True
    assert any(body["value"].rstrip("\r\n") == "Draft café 📨 body." for body in first_saved["bodyValues"].values())
    assert [row["email"] for row in first_saved["to"]] == ["alice@example.test", "MixedLocal@recipient.test"]
    assert first_saved["cc"][0]["email"] == fixture["email"] and first_saved["bcc"][0]["email"] == "hidden@example.test"
    assert read_native_recipients(draft_handle, columns=cached_columns) == expected_recipients
    # A malformed later recipient row must be rejected before an earlier
    # ModifyRecipients + Save pair can make a persistent change.
    malformed_recipient = Client(paths[0])
    assert malformed_recipient.call("Connect", connect)[0] == 0
    _, _, malformed_store = malformed_recipient.rops(logon, [0xffffffff])
    _, _, malformed_folder = malformed_recipient.rops(b"\2\0\0\1" + struct.pack("<Q", drafts_fid) + b"\0", [malformed_store[0], 0xffffffff])
    _, _, malformed_message = open_message(malformed_recipient, malformed_store[0], drafts_fid, draft_mid, mode=1)
    changed_row = smtp_recipient("wrong@example.test", "Must not persist")
    operations = b"\x0e\0\1" + struct.pack("<HHIBH", 0, 1, 7, 1, len(changed_row)) + changed_row
    operations += b"\x0c\0\0\1\2" + b"\x0e\0\1" + struct.pack("<HHIBH", 0, 1, 7, 1, 8) + b"\x5b\2"
    data = struct.pack("<H", len(operations) + 2) + operations + struct.pack("<II", malformed_folder[1], malformed_message[1])
    packet = struct.pack("<HHHH", 0, 4, len(data), len(data)) + data
    assert malformed_recipient.call("Execute", struct.pack("<II", 0, len(packet)) + packet + struct.pack("<II", 262144, 0))[0] == 12
    assert malformed_recipient.call("PING")[0] == 15
    assert jmap("Email/get", {"ids": [first_saved_id], "properties": ["id"]})["list"][0]["id"] == first_saved_id
    assert read_native_recipients(draft_handle, columns=cached_columns) == expected_recipients
    draft_ews_id = native_ews_id(first_saved_id)
    soap("UpdateItem", '<m:ItemChanges><t:ItemChange><t:ItemId Id=' + quoteattr(draft_ews_id) + '/><t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Subject"/><t:Message><t:Subject>Native unsaved draft</t:Subject></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges>', 'ConflictResolution="AlwaysOverwrite" MessageDisposition="SaveOnly"')
    assert jmap("Email/get", {"ids": [first_saved_id], "properties": ["id"]})["notFound"] == [first_saved_id]
    first_saved_id, = jmap("Email/query", {"filter": {"subject": "Native unsaved draft"}})["ids"]
    mail.rops(b"\1\0\0", [draft_handle])
    _, _, refreshed_draft = open_message(mail, store, drafts_fid, draft_mid, mode=1)
    draft_handle = refreshed_draft[1]
    _, _, preserved_recipients = reload_message(draft_handle)
    assert [row[:4] for row in preserved_recipients] == expected_recipients
    assert preserved_recipients[0][4][0x5ff70102] == recipient_binary, "EWS MIME replacement lost native recipient columns"
    copied = soap("CopyItem", '<m:ToFolderId><t:DistinguishedFolderId Id="drafts"/></m:ToFolderId><m:ItemIds><t:ItemId Id=' + quoteattr(draft_ews_id) + '/></m:ItemIds>')
    copied_ews_id = copied.find(".//t:Message/t:ItemId", namespaces).attrib["Id"]
    soap("UpdateItem", '<m:ItemChanges><t:ItemChange><t:ItemId Id=' + quoteattr(copied_ews_id) + '/><t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Subject"/><t:Message><t:Subject>Copied native recipients</t:Subject></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges>', 'ConflictResolution="AlwaysOverwrite" MessageDisposition="SaveOnly"')
    copied_mid = find_draft_mid("Copied native recipients")
    _, _, copied_handles = open_message(mail, store, drafts_fid, copied_mid)
    _, copied_columns, copied_rows = reload_message(copied_handles[1])
    assert copied_columns == cached_columns and copied_rows == preserved_recipients, "copying lost native recipient metadata"
    mail.rops(b"\1\0\0", [copied_handles[1]])
    copied_email, = jmap("Email/query", {"filter": {"subject": "Copied native recipients"}})["ids"]
    assert jmap("Email/set", {"destroy": [copied_email]})["destroyed"] == [copied_email]
    _, _, other_draft = open_message(mail, store, drafts_fid, draft_mid, mode=1)
    other_handle = other_draft[1]
    assert read_native_recipients(other_handle, columns=cached_columns) == expected_recipients, "saving/reopening renumbered recipients"
    assert modify_recipients(other_handle, [(7, 1, smtp_recipient("alice@example.test", "Force Alice", recipient_extra("alice@example.test"))), (42, 0, None)], recipient_columns)[1] == b"\x0e\0" + b"\0" * 4
    assert read_native_recipients(draft_handle, columns=cached_columns) == expected_recipients, "private recipient edit leaked between handles"
    assert set_properties(other_handle, [unicode_property(0x0037, "Native forced draft")])[1] == b"\x0a\0" + b"\0" * 6
    assert get_properties(other_handle, [0x0037001f])[0] == ["Native forced draft"]
    assert get_properties(draft_handle, [0x0037001f])[0] == ["Native unsaved draft"], "uncommitted change leaked between handles"

    # Unsaved HTML properties retain their declared charset; saved MIME uses
    # the native UTF-8 body representation. Empty attachment/recipient tables
    # are available even before the first save.
    _, html_created, html_drafts = mail.rops(create_request, [store, 0xffffffff])
    html_draft = html_drafts[1]
    assert mail.rops(b"\x52\0\0", [html_draft])[1] == b"\x52\0" + b"\0" * 6
    assert struct.unpack_from("<I", mail.rops(b"\x0f\0\0" + struct.pack("<IH", 0, 0), [html_draft])[1], 2)[0] == 0x8004010f
    _, empty_result, empty_handles = mail.rops(b"\x21\0\0\1\x40", [html_draft, 0xffffffff])
    assert empty_result == b"\x21\1" + b"\0" * 4
    empty_table = empty_handles[1]
    mail.rops(b"\x12\0\0\0" + struct.pack("<HI", 1, 0x0e210003), [empty_table])
    _, empty_rows, _ = mail.rops(b"\x15\0\0\0\1\1\0", [empty_table])
    assert empty_rows[:6] == b"\x15\0" + b"\0" * 4 and len(empty_rows) == 9 and empty_rows[7:] == b"\0\0"
    mail.rops(b"\1\0\0", [empty_table])
    html_pending = '<html><body><p>HTML café body.</p></body></html>'.encode('cp1252')
    subject8 = "Native café HTML draft".encode('cp1252') + b"\0"
    _, property_problems, _ = set_properties(html_draft, [(0x0037001e, subject8), (0x0fff0102, struct.pack("<H", 1) + b"x"),
                                                        (0x3fde0003, struct.pack("<I", 1252)), (0x10130102, struct.pack("<H", len(html_pending)) + html_pending)])
    assert property_problems == b"\x0a\0" + b"\0" * 4 + struct.pack("<HHII", 1, 1, 0x0fff0102, 0x80070005)
    assert get_properties(html_draft, [0x0037001f, 0x10160003])[0] == ["Native café HTML draft", 3]
    assert "HTML café body." in get_properties(html_draft, [0x1000001f])[0][0]
    stream, length = open_stream(html_draft, 0x10130102)
    assert all_stream(stream, length) == html_pending
    mail.rops(b"\1\0\0", [stream])
    assert modify_recipients(html_draft, [(17, 1, smtp_recipient("alice@example.test", "Alice"))])[1] == b"\x0e\0" + b"\0" * 4
    assert save_draft(html_draft, 2)[1][:6] == b"\x0c\0" + b"\0" * 4
    assert get_properties(html_draft, [0x3fde0003])[0] == [65001]
    stream, length = open_stream(html_draft, 0x10130102)
    assert "HTML café body." in all_stream(stream, length).decode('utf-8')
    mail.rops(b"\1\0\0", [stream])
    html_mid = struct.unpack_from("<Q", html_created, 7)[0]
    _, _, html_readonly = open_message(mail, store, drafts_fid, html_mid)
    assert mail.rops(b"\x0d\0\0" + struct.pack("<I", 0xdeadbeef), [html_draft])[1] == b"\x0d\0" + b"\0" * 4
    assert get_properties(html_draft, [0x0e04001f])[0] == [""] and get_properties(html_readonly[1], [0x0e04001f])[0] == ["Alice"]
    assert struct.unpack_from("<I", mail.rops(b"\x0f\0\0" + struct.pack("<IH", 0, 0), [html_draft])[1], 2)[0] == 0x8004010f
    assert save_draft(html_draft, 1)[1][:6] == b"\x0c\0" + b"\0" * 4
    assert get_properties(html_readonly[1], [0x0e04001f])[0] == [""]
    assert struct.unpack_from("<I", mail.rops(b"\x0d\0\0" + b"\0" * 4, [html_readonly[1]])[1], 2)[0] == 0x80070005
    mail.rops(b"\1\0\0", [html_readonly[1]])
    html_draft_id, = jmap("Email/query", {"filter": {"subject": "Native café HTML draft"}})["ids"]
    assert jmap("Email/set", {"destroy": [html_draft_id]})["destroyed"] == [html_draft_id]
    mail.rops(b"\1\0\0", [html_draft])

    # A message exposed through its original EWS identity can subsequently be
    # replaced by MAPI even when no EWS mapping existed before that edit.
    _, _, unmapped_handles = mail.rops(create_request, [store, 0xffffffff])
    unmapped_handle = unmapped_handles[1]
    assert set_properties(unmapped_handle, [unicode_property(0x0037, "Unmapped native draft")])[1] == b"\x0a\0" + b"\0" * 6
    save_draft(unmapped_handle)
    unmapped_email, = jmap("Email/query", {"filter": {"subject": "Unmapped native draft"}})["ids"]
    old_ews_id = native_ews_id(unmapped_email)
    soap("GetItem", '<m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape><m:ItemIds><t:ItemId Id=' + quoteattr(old_ews_id) + '/></m:ItemIds>')
    set_properties(unmapped_handle, [unicode_property(0x0037, "Mapped native draft")])
    save_draft(unmapped_handle, 1)
    checked = soap("GetItem", '<m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape><m:ItemIds><t:ItemId Id=' + quoteattr(old_ews_id) + '/></m:ItemIds>')
    assert checked.find(".//t:Subject", namespaces).text == "Mapped native draft"
    unmapped_email, = jmap("Email/query", {"filter": {"subject": "Mapped native draft"}})["ids"]
    assert jmap("Email/set", {"destroy": [unmapped_email]})["destroyed"] == [unmapped_email]
    mail.rops(b"\1\0\0", [unmapped_handle])

    _, _, large_recipients = mail.rops(create_request, [store, 0xffffffff])
    large_recipient_handle = large_recipients[1]
    rows = [(index, 1, smtp_recipient(f"r{index}@example.test", "A")) for index in range(1000)]
    assert modify_recipients(large_recipient_handle, rows)[1] == b"\x0e\0" + b"\0" * 4
    _, over_recipient_limit, _ = modify_recipients(large_recipient_handle, [(1000, 1, smtp_recipient("excess@example.test", "Excess"))])
    assert struct.unpack_from("<I", over_recipient_limit, 2)[0] == 0x8004060c
    received_recipients = []
    while len(received_recipients) < 1000:
        received_recipients.extend(read_native_recipients(large_recipient_handle, len(received_recipients)))
    assert [row[0] for row in received_recipients] == list(range(1000))
    assert set_properties(large_recipient_handle, [unicode_property(0x0037, "Thousand native recipients")])[1] == b"\x0a\0" + b"\0" * 6
    save_draft(large_recipient_handle)
    assert len(read_native_recipients(large_recipient_handle)) == 255
    large_recipient_email, = jmap("Email/query", {"filter": {"subject": "Thousand native recipients"}})["ids"]
    assert len(jmap("Email/get", {"ids": [large_recipient_email], "properties": ["to"]})["list"][0]["to"]) == 1000
    assert jmap("Email/set", {"destroy": [large_recipient_email]})["destroyed"] == [large_recipient_email]
    mail.rops(b"\1\0\0", [large_recipient_handle])

    assert modify_recipients(draft_handle, [(90, 3, smtp_recipient("hidden@example.test", "Second Hidden")), (200, 2, smtp_recipient("new@example.test", "Fresh Cc"))])[1] == b"\x0e\0" + b"\0" * 4
    assert set_properties(draft_handle, [unicode_property(0x0037, "Native saved draft"), unicode_property(0x1000, "Second draft body.")])[1] == b"\x0a\0" + b"\0" * 6
    stream, length = open_stream(draft_handle, 0x1000001f)
    assert all_stream(stream, length).decode("utf-16le") == "Second draft body.", "stream ignored pending edits"
    mail.rops(b"\1\0\0", [stream])
    assert save_draft(draft_handle)[1] == saved
    assert jmap("Email/get", {"ids": [first_saved_id], "properties": ["id"]})["notFound"] == [first_saved_id]
    _, conflict, _ = save_draft(other_handle)
    assert struct.unpack_from("<I", conflict, 2)[0] == 0x80040109, conflict
    assert save_draft(other_handle, 4)[1] == saved
    final_saved_id, = jmap("Email/query", {"filter": {"subject": "Native forced draft"}})["ids"]
    final_saved = jmap("Email/get", {"ids": [final_saved_id], "properties": ["textBody", "bodyValues", "to", "cc", "bcc"], "fetchAllBodyValues": True})["list"][0]
    assert any(body["value"].rstrip("\r\n") == "Second draft body." for body in final_saved["bodyValues"].values()), "force save lost an unrelated edit"
    assert [row["name"] for row in final_saved["to"]] == ["Force Alice", "Case"]
    assert [row["email"] for row in final_saved["cc"]] == ["new@example.test"] and final_saved["bcc"][0]["name"] == "Second Hidden", "force save lost unrelated recipient edits"
    assert [row[0] for row in read_native_recipients(other_handle, columns=cached_columns)] == [7, 90, 133, 200]
    commit_tags = [0x67090040, 0x30080040, 0x65e20102]
    before_commit = get_properties(other_handle, commit_tags)[0]
    assert save_draft(other_handle, 1)[1] == saved
    after_commit = get_properties(other_handle, commit_tags)[0]
    assert after_commit[0] > before_commit[0] and after_commit[1:] == before_commit[1:], "no-op save did not separate commit and content timestamps"
    assert get_properties(other_handle, [0x0ff70003])[0] == [0]
    _, denied, _ = set_properties(other_handle, [unicode_property(0x0037, "Must not be saved")])
    assert struct.unpack_from("<I", denied, 2)[0] == 0x80070005
    mail.rops(b"\1\0\0", [other_handle])
    assert jmap("Email/set", {"destroy": [final_saved_id]})["destroyed"] == [final_saved_id]

    # Writable property files remain private until the parent message is saved.
    # Exercise raw split code units, large bodies and aliases independently of
    # the Rust codec and without going through SetProperties' small-value path.
    def write_stream(handle, value, extended=False, maximum=262144, commit=False):
        opcode = 0x90 if commit else 0xa3 if extended else 0x2d
        return mail.rops(bytes([opcode, 0, 0]) + struct.pack("<H", len(value)) + value, [handle], maximum)

    def resize_stream(handle, length):
        return mail.rops(b"\x2f\0\0" + struct.pack("<Q", length), [handle])

    def body_value(email_id, html=False):
        result = jmap("Email/get", {"ids": [email_id], "properties": ["htmlBody" if html else "textBody", "bodyValues"], "fetchAllBodyValues": True})["list"][0]
        return result["bodyValues"][result["htmlBody" if html else "textBody"][0]["partId"]]["value"]

    def copy_stream(source, target, count, maximum=262144):
        return mail.rops(b"\x3a\0\0\1" + struct.pack("<Q", count), [source, target], maximum)

    _, _, copy_handles = mail.rops(create_request, [store, 0xffffffff])
    copy_draft = copy_handles[1]
    copy_source, _ = open_stream(copy_draft, 0x10130102, mode=2)
    original = bytes((index * 37) & 255 for index in range(100007))
    for offset in range(0, len(original), 32749):
        write_stream(copy_source, original[offset:offset + 32749])
    _, _, copy_clones = mail.rops(b"\x3b\0\0\1", [copy_source, 0xffffffff])
    copy_target = copy_clones[1]
    seek_stream(copy_source, 0, 0)
    seek_stream(copy_target, 0, 17)
    _, short_copy, same_handles = copy_stream(copy_source, copy_target, 100003, maximum=43)
    assert short_copy[:1] == b"\xff" and same_handles == [copy_source, copy_target]
    assert seek_stream(copy_source, 1, 0) == 0 and seek_stream(copy_target, 1, 0) == 17
    assert copy_stream(copy_source, copy_target, 100003)[1] == b"\x3a\0" + b"\0" * 4 + struct.pack("<QQ", 100003, 100003)
    assert seek_stream(copy_source, 1, 0) == 100003 and seek_stream(copy_target, 1, 0) == 100020
    expected_copy = bytearray(original)
    expected_copy.extend(b"\0" * (100020 - len(expected_copy)))
    expected_copy[17:100020] = original[:100003]
    seek_stream(copy_source, 0, 0)
    assert all_stream(copy_source, len(expected_copy)) == expected_copy
    seek_stream(copy_source, 0, 17)
    seek_stream(copy_target, 0, 0)
    copy_stream(copy_source, copy_target, 100003)
    expected_copy[:100003] = expected_copy[17:100020]
    seek_stream(copy_source, 0, 0)
    assert all_stream(copy_source, len(expected_copy)) == expected_copy
    seek_stream(copy_target, 0, 7)
    assert copy_stream(copy_source, copy_target, 0xffffffffffffffff)[1] == b"\x3a\0" + b"\0" * 20
    assert seek_stream(copy_source, 1, 0) == len(expected_copy) and seek_stream(copy_target, 1, 0) == 7
    seek_stream(copy_source, 0, 0)
    assert mail.rops(b"\x3a\0\0\0" + struct.pack("<Q", 10), [copy_source])[1] == b"\x3a\0" + b"\0" * 4 + struct.pack("<QQ", 10, 10)
    assert seek_stream(copy_source, 1, 0) == 10, "copying a stream to itself advanced its cursor twice"
    _, missing_target, _ = copy_stream(copy_source, 0xffffffff, 7)
    assert missing_target == b"\x3a\0" + struct.pack("<IIQQ", 0x503, 1, 0, 0)
    native_source, native_length = open_stream(message_handle, 0x1000001f)
    resize_stream(copy_target, 0)
    seek_stream(copy_target, 0, 0)
    assert copy_stream(native_source, copy_target, 0xffffffffffffffff)[1] == b"\x3a\0" + b"\0" * 4 + struct.pack("<QQ", native_length, native_length)
    assert seek_stream(native_source, 1, 0) == native_length
    seek_stream(copy_target, 0, 0)
    assert all_stream(copy_target, native_length) == decoded_body
    _, readonly_copy, _ = copy_stream(copy_target, native_source, 7)
    assert readonly_copy == b"\x3a\0" + struct.pack("<IQQ", 0x80030005, 0, 0)
    for handle in [copy_source, copy_target, native_source, copy_draft]:
        mail.rops(b"\1\0\0", [handle])

    # Validate the copy's second handle index before executing any earlier save.
    malformed_copy = Client(paths[0])
    assert malformed_copy.call("Connect", connect)[0] == 0
    _, _, malformed_store = malformed_copy.rops(logon, [0xffffffff])
    _, _, malformed_folder = malformed_copy.rops(b"\2\0\0\1" + struct.pack("<Q", drafts_fid) + b"\0", [malformed_store[0], 0xffffffff])
    _, _, malformed_draft = malformed_copy.rops(create_request, [malformed_store[0], 0xffffffff])
    bad_subject = "Malformed copy must not commit"
    encoded = struct.pack("<HI", 1, 0x0037001f) + (bad_subject + "\0").encode("utf-16le")
    assert malformed_copy.rops(b"\x0a\0\0" + struct.pack("<H", len(encoded)) + encoded, [malformed_draft[1]])[1] == b"\x0a\0" + b"\0" * 6
    operations = b"\x0c\0\0\1\2\x3a\0\1\2" + struct.pack("<Q", 1)
    data = struct.pack("<H", len(operations) + 2) + operations + struct.pack("<II", malformed_folder[1], malformed_draft[1])
    packet = struct.pack("<HHHH", 0, 4, len(data), len(data)) + data
    assert malformed_copy.call("Execute", struct.pack("<II", 0, len(packet)) + packet + struct.pack("<II", 262144, 0))[0] == 12
    assert malformed_copy.call("PING")[0] == 15
    assert not jmap("Email/query", {"filter": {"subject": bad_subject}})["ids"], "invalid copy handle committed an earlier save"

    # Merely opening a read/write stream must preserve an earlier inline edit.
    # Switching an unsaved stream's wire encoding must preserve its dirty state.
    _, _, inline_handles = mail.rops(create_request, [store, 0xffffffff])
    inline_draft = inline_handles[1]
    inline_text = "Unsaved inline café."
    set_properties(inline_draft, [unicode_property(0x0037, "Native inline stream draft"), unicode_property(0x1000, inline_text)])
    inline_writer, length = open_stream(inline_draft, 0x1000001f, mode=1)
    assert get_properties(inline_draft, [0x1000001f])[0] == [inline_text]
    assert all_stream(inline_writer, length).decode("utf-16le") == inline_text
    inline_saved = save_draft(inline_draft)[1]
    inline_email, = jmap("Email/query", {"filter": {"subject": "Native inline stream draft"}})["ids"]
    assert body_value(inline_email).rstrip("\r\n") == inline_text
    inline_text = "Reopened unsaved café."
    set_properties(inline_draft, [unicode_property(0x1000, inline_text)])
    unicode_writer, _ = open_stream(inline_draft, 0x1000001f, mode=1)
    ansi_writer, length = open_stream(inline_draft, 0x1000001e, mode=1)
    assert all_stream(ansi_writer, length) == inline_text.encode("cp1252")
    assert get_properties(inline_draft, [0x1000001f])[0] == [inline_text]
    assert save_draft(inline_draft)[1] == inline_saved
    inline_email, = jmap("Email/query", {"filter": {"subject": "Native inline stream draft"}})["ids"]
    assert body_value(inline_email).rstrip("\r\n") == inline_text
    for handle in [inline_writer, unicode_writer, ansi_writer, inline_draft]:
        mail.rops(b"\1\0\0", [handle])
    jmap("Email/set", {"destroy": [inline_email]})

    _, _, stream_draft_handles = mail.rops(create_request, [store, 0xffffffff])
    stream_draft = stream_draft_handles[1]
    set_properties(stream_draft, [unicode_property(0x0037, "Native streaming draft")])
    writer, length = open_stream(stream_draft, 0x1000001f, mode=1)
    assert length == 0
    assert write_stream(writer, b"A")[1] == b"\x2d\0" + b"\0" * 4 + b"\1\0"
    assert get_properties(stream_draft, [0x1000001f])[0] == [{"error": 0x8004011b}]
    assert struct.unpack_from("<I", save_draft(stream_draft)[1], 2)[0] == 0x8004011b
    assert not jmap("Email/query", {"filter": {"subject": "Native streaming draft"}})["ids"]
    assert resize_stream(writer, 0)[1] == b"\x2f\0" + b"\0" * 4
    assert seek_stream(writer, 1, 0) == 1, "truncating a stream moved its cursor"
    assert seek_stream(writer, 0, 0) == 0
    assert write_stream(writer, b"wrong", maximum=21)[0] == 0x47d
    assert seek_stream(writer, 1, 0) == 0, "short reply admission allowed a write"
    text = "Stream café 📨.\r\n" * 9000
    raw_text = text.encode("utf-16le")
    for offset in range(0, len(raw_text), 32749):
        chunk = raw_text[offset:offset + 32749]
        extended = offset % 2 == 1
        response = write_stream(writer, chunk, extended)[1]
        assert response == bytes([0xa3 if extended else 0x2d, 0]) + b"\0" * 4 + struct.pack("<I" if extended else "<H", len(chunk))
    assert get_properties(stream_draft, [0x1000001f])[0] == [{"error": 0x8007000e}]
    _, cloned, clone_handles = mail.rops(b"\x3b\0\0\1", [writer, 0xffffffff])
    assert cloned == b"\x3b\1" + b"\0" * 4
    clone = clone_handles[1]
    assert seek_stream(clone, 1, 0) == len(raw_text)
    assert seek_stream(clone, 0, 0) == 0 and read_stream(clone, 7) == raw_text[:7]
    assert seek_stream(writer, 1, 0) == len(raw_text), "a clone shared its seek pointer"
    alias, length = open_stream(stream_draft, 0x1000001f)
    assert length == len(raw_text) and all_stream(alias, length) == raw_text
    assert struct.unpack_from("<I", write_stream(alias, b"bad")[1], 2)[0] == 0x80030005
    # Read/write errors retain their count field, including in a mixed batch.
    # A parser must reach the following ROP without mistaking it for that count.
    for opcode, count_format in [(0x2d, "<H"), (0xa3, "<I"), (0x90, "<H")]:
        request = bytes([opcode, 0, 0]) + struct.pack("<H", 3) + b"bad" + b"\x5e\0\0"
        _, response, _ = mail.rops(request, [alias])
        assert response == bytes([opcode, 0]) + struct.pack("<I", 0x80030005) + struct.pack(count_format, 0) + b"\x5e\0" + b"\0" * 4 + struct.pack("<I", len(raw_text))
    _, response, _ = mail.rops(b"\x2c\0\0\1\0\x5e\0\1", [body_stream, alias])
    assert response == b"\x2c\0" + struct.pack("<I", 0x80040108) + b"\0\0\x5e\1" + b"\0" * 4 + struct.pack("<I", len(raw_text))
    assert mail.rops(b"\x5d\0\0", [writer])[1] == b"\x5d\0" + b"\0" * 4
    assert not jmap("Email/query", {"filter": {"subject": "Native streaming draft"}})["ids"], "CommitStream persisted its parent"
    saved_stream = save_draft(stream_draft)[1]
    assert saved_stream[:7] == b"\x0c\0" + b"\0" * 4 + b"\1"
    stream_email, = jmap("Email/query", {"filter": {"subject": "Native streaming draft"}})["ids"]
    assert body_value(stream_email).replace("\r\n", "\n").rstrip("\n") == text.replace("\r\n", "\n").rstrip("\n")
    suffix = "After save.\r\n"
    seek_stream(clone, 2, 0)
    assert write_stream(clone, suffix.encode("utf-16le"), commit=True)[1] == b"\x90\0" + b"\0" * 4 + struct.pack("<H", len(suffix.encode("utf-16le")))
    assert read_stream(writer) == suffix.encode("utf-16le"), "a clone did not share written bytes"
    assert save_draft(stream_draft)[1] == saved_stream
    next_email, = jmap("Email/query", {"filter": {"subject": "Native streaming draft"}})["ids"]
    assert next_email != stream_email and jmap("Email/get", {"ids": [stream_email]})["notFound"] == [stream_email]
    assert body_value(next_email).replace("\r\n", "\n").rstrip("\n") == (text + suffix).replace("\r\n", "\n").rstrip("\n")
    scalar_body = "Scalar body after a stream"
    assert set_properties(stream_draft, [unicode_property(0x1000, scalar_body)])[1] == b"\x0a\0" + b"\0" * 6
    assert struct.unpack_from("<I", write_stream(writer, b"bad")[1], 2)[0] == 0x80040109
    assert get_properties(stream_draft, [0x1000001f])[0] == [scalar_body]
    assert save_draft(stream_draft)[1] == saved_stream
    scalar_email, = jmap("Email/query", {"filter": {"subject": "Native streaming draft"}})["ids"]
    clean_writer, length = open_stream(stream_draft, 0x1000001f, mode=1)
    assert all_stream(clean_writer, length).decode("utf-16le").rstrip("\r\n") == scalar_body
    before_clean = get_properties(stream_draft, [0x65e20102])[0]
    assert save_draft(stream_draft)[1] == saved_stream
    assert jmap("Email/query", {"filter": {"subject": "Native streaming draft"}})["ids"] == [scalar_email]
    assert get_properties(stream_draft, [0x65e20102])[0] == before_clean
    assert struct.unpack_from("<I", resize_stream(clean_writer, 0x80000001)[1], 2)[0] == 0x80040305
    _, bad_seek, _ = mail.rops(b"\x2e\0\0" + struct.pack("<Bq", 0, -1), [clean_writer])
    assert struct.unpack_from("<I", bad_seek, 2)[0] == 0x80030019
    assert seek_stream(clean_writer, 2, 4) == length + 4
    assert seek_stream(clean_writer, 0, length) == length and read_stream(clean_writer) == b"\0" * 4
    resize_stream(clean_writer, length)
    # Restore a valid body after the zero-fill test, then revoke all write aliases.
    seek_stream(clean_writer, 0, 0)
    write_stream(clean_writer, (scalar_body + "\r\n").encode("utf-16le"))
    assert save_draft(stream_draft, 1)[1] == saved_stream
    assert get_properties(stream_draft, [0x0ff40003, 0x0ff70003])[0] == [2, 0]
    for denied in [write_stream(clean_writer, b"bad")[1], resize_stream(clean_writer, 0)[1], mail.rops(b"\x5d\0\0", [clean_writer])[1]]:
        assert struct.unpack_from("<I", denied, 2)[0] == 0x80030005
    _, denied_open, _ = mail.rops(b"\x2b\0\0\1" + struct.pack("<IB", 0x1000001f, 1), [stream_draft, 0xffffffff])
    assert struct.unpack_from("<I", denied_open, 2)[0] == 0x80030005
    for handle in [writer, clone, alias, clean_writer, stream_draft]:
        mail.rops(b"\1\0\0", [handle])
    stream_email, = jmap("Email/query", {"filter": {"subject": "Native streaming draft"}})["ids"]
    jmap("Email/set", {"destroy": [stream_email]})

    _, _, html_stream_handles = mail.rops(create_request, [store, 0xffffffff])
    html_stream_draft = html_stream_handles[1]
    set_properties(html_stream_draft, [unicode_property(0x0037, "Native HTML streaming draft"), (0x3fde0003, struct.pack("<I", 1252))])
    html_writer, length = open_stream(html_stream_draft, 0x10130102, mode=2)
    assert length == 0
    html_text = "<p>HTML café body.</p>\r\n" * 3000
    raw_html = html_text.encode("cp1252")
    for offset in range(0, len(raw_html), 32749):
        assert write_stream(html_writer, raw_html[offset:offset + 32749])[0] == 0
    assert get_properties(html_stream_draft, [0x1000001f])[0] == [{"error": 0x8007000e}]
    html_alias, length = open_stream(html_stream_draft, 0x10130102)
    assert all_stream(html_alias, length) == raw_html
    plain_alias, length = open_stream(html_stream_draft, 0x1000001f)
    assert all_stream(plain_alias, length).decode("utf-16le").count("HTML café body.") == 3000
    assert save_draft(html_stream_draft)[1][:7] == b"\x0c\0" + b"\0" * 4 + b"\1"
    assert get_properties(html_stream_draft, [0x3fde0003])[0] == [65001]
    html_email, = jmap("Email/query", {"filter": {"subject": "Native HTML streaming draft"}})["ids"]
    assert body_value(html_email, html=True).count("HTML café body.") == 3000
    # The file keeps its original encoding across native MIME normalization.
    write_stream(html_writer, "<p>Append café.</p>\r\n".encode("cp1252"))
    assert get_properties(html_stream_draft, [0x3fde0003])[0] == [1252]
    save_draft(html_stream_draft)
    html_email, = jmap("Email/query", {"filter": {"subject": "Native HTML streaming draft"}})["ids"]
    assert "Append café." in body_value(html_email, html=True)
    set_properties(html_stream_draft, [unicode_property(0x1000, "Switch to plain text.")])
    save_draft(html_stream_draft)
    assert get_properties(html_stream_draft, [0x10160003, 0x10130102])[0] == [1, {"error": 0x8004010f}]
    html_email, = jmap("Email/query", {"filter": {"subject": "Native HTML streaming draft"}})["ids"]
    assert body_value(html_email).rstrip("\r\n") == "Switch to plain text."
    resize_stream(html_writer, 0)
    seek_stream(html_writer, 0, 0)
    write_stream(html_writer, "<p>Switch back to café HTML.</p>".encode("cp1252"))
    save_draft(html_stream_draft)
    html_email, = jmap("Email/query", {"filter": {"subject": "Native HTML streaming draft"}})["ids"]
    assert get_properties(html_stream_draft, [0x10160003])[0] == [3]
    body_alias, length = open_stream(html_stream_draft, 0x1000001f)
    assert "Switch back to café HTML." in all_stream(body_alias, length).decode("utf-16le")
    mail.rops(b"\1\0\0", [body_alias])
    assert "Switch back to café HTML." in body_value(html_email, html=True)
    for handle in [html_writer, html_alias, plain_alias, html_stream_draft]:
        mail.rops(b"\1\0\0", [handle])
    jmap("Email/set", {"destroy": [html_email]})

    # Native attachment changes require both save levels. An immutable child
    # snapshot must survive further writes until the next attachment save.
    def create_attachment(parent):
        _, response, handles = mail.rops(b"\x23\0\0\1", [parent, 0xffffffff])
        assert response[:6] == b"\x23\1" + b"\0" * 4 and len(response) == 10, response
        return handles[1], struct.unpack_from("<I", response, 6)[0]

    def save_attachment(parent, attachment, flags=2):
        return mail.rops(b"\x25\0\0\1" + bytes([flags]), [parent, attachment])

    def attachment_list(parent, number=None):
        _, response, _ = mail.rops(b"\x52\0\0", [parent])
        assert response[:6] == b"\x52\0" + b"\0" * 4, response
        count = struct.unpack_from("<H", response, 6)[0]
        assert len(response) == 8 + count * 4
        return list(struct.unpack_from("<" + "I" * count, response, 8))

    def native_attachment_bytes(email_id):
        parts = jmap("Email/get", {"ids": [email_id], "properties": ["attachments"]})["list"][0]["attachments"]
        payloads = []
        for part in parts:
            connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
            connection.request("GET", f'/jmap/download/{fixture["owner"]}/{part["blobId"]}/attachment', headers={"Authorization": authorization})
            response = connection.getresponse()
            value = response.read()
            assert response.status == 200, (response.status, value[:100])
            payloads.append(value)
            connection.close()
        return parts, payloads

    _, _, attach_drafts = mail.rops(create_request, [store, 0xffffffff])
    attach_draft = attach_drafts[1]
    set_properties(attach_draft, [unicode_property(0x0037, "Native attachment draft")])
    _, _, attach_tables = mail.rops(b"\x21\0\0\1\x40", [attach_draft, 0xffffffff])
    attach_table = attach_tables[1]
    live_columns = [0x0e210003, 0x3707001f, 0x0e200003, 0x370b0003]
    mail.rops(b"\x12\0\0\0" + struct.pack("<H4I", len(live_columns), *live_columns), [attach_table])

    def live_attachments():
        mail.rops(b"\x1a\0\0" + struct.pack("<II", 0, 1), [attach_table])
        _, response, _ = mail.rops(b"\x15\0\0\0\1" + struct.pack("<H", 128), [attach_table])
        assert response[:6] == b"\x15\0" + b"\0" * 4, response
        reader = PropertyReader(response[6:])
        reader.integer(1)
        rows = [reader.row(live_columns) for _ in range(reader.integer(2))]
        assert reader.offset == len(reader.value)
        return rows

    assert live_attachments() == []
    child, child_number = create_attachment(attach_draft)
    assert child_number == 0 and attachment_list(attach_draft) == [0]
    initial = get_properties(child, [0x0ff70003, 0x0e200003, 0x370b0003, 0x30070040, 0x30080040])[0]
    assert initial[:3] == [1, 64, 0xffffffff] and initial[3] == initial[4]
    child_record, = get_properties(child, [0x0ff90102])[0]
    assert get_properties(attach_draft, [0x0e1b000b, 0x0e070003])[0] == [True, 24]
    filename = "New café 📨.bin"
    assert set_properties(child, [unicode_property(0x3707, filename), (0x370b0003, struct.pack("<I", 7))])[1] == b"\x0a\0" + b"\0" * 6
    short_name, extension = get_properties(child, [0x3704001f, 0x3703001f])[0]
    assert len(short_name.split(".")[0]) <= 8 and short_name.isascii() and extension == ".bin"
    child_writer, length = open_stream(child, 0x37010102, mode=2)
    assert length == 0
    payload = bytes(range(256)) * 400
    for offset in range(0, len(payload), 32749):
        assert write_stream(child_writer, payload[offset:offset + 32749])[0] == 0
    assert live_attachments() == [[0, "attachment", 64, 0xffffffff]], "unsaved child properties leaked into its parent"
    assert mail.rops(b"\x25\0\0\1\2", [attach_draft, child], maximum=16)[0] == 0x47d
    assert save_draft(attach_draft)[1][:6] == b"\x0c\0" + b"\0" * 4
    attachment_email, = jmap("Email/query", {"filter": {"subject": "Native attachment draft"}})["ids"]
    assert native_attachment_bytes(attachment_email) == ([], [])
    assert struct.unpack_from("<I", save_attachment(attach_draft, child, flags=3)[1], 2)[0] == 0x80040102
    assert save_attachment(attach_draft, child, flags=0x0a)[1] == b"\x25\0" + b"\0" * 4
    assert live_attachments() == [[0, filename, len(payload), 7]]
    assert native_attachment_bytes(attachment_email) == ([], []), "attachment save persisted its containing message"
    suffix = b"after-child-save"
    write_stream(child_writer, suffix)
    save_draft(attach_draft)
    attachment_email, = jmap("Email/query", {"filter": {"subject": "Native attachment draft"}})["ids"]
    parts, contents = native_attachment_bytes(attachment_email)
    assert contents == [payload] and parts[0]["name"] == filename
    assert get_properties(child, [0x0ff90102])[0] == [child_record], "saving changed an attachment record key"
    assert get_properties(child, [0x0e200003])[0] == [len(payload) + len(suffix)]
    assert save_attachment(attach_draft, child)[1] == b"\x25\0" + b"\0" * 4
    save_draft(attach_draft)
    attachment_email, = jmap("Email/query", {"filter": {"subject": "Native attachment draft"}})["ids"]
    assert native_attachment_bytes(attachment_email)[1] == [payload + suffix]
    attach_mid = find_draft_mid("Native attachment draft")
    _, _, read_attach_message = open_message(mail, store, drafts_fid, attach_mid)
    persisted_child = open_attachment(read_attach_message[1], 0, flags=0)
    assert get_properties(persisted_child, [0x370b0003, 0x30070040, 0x0ff90102])[0] == [7, initial[3], child_record], "native attachment metadata did not survive reopening"
    mail.rops(b"\1\0\0", [persisted_child])
    mail.rops(b"\1\0\0", [read_attach_message[1]])
    text_child, text_number = create_attachment(attach_draft)
    assert text_number == 1
    text_record, = get_properties(text_child, [0x0ff90102])[0]
    text_payload = b"caf\xe9\0attached\r\n"
    assert set_properties(text_child, [unicode_property(0x3707, "Second.txt"), unicode_property(0x370e, "text/plain"), unicode_property(0x371b, "windows-1252"),
                                      (0x37010102, struct.pack("<H", len(text_payload)) + text_payload)])[1] == b"\x0a\0" + b"\0" * 6
    text_writer, length = open_stream(text_child, 0x37010102, mode=1)
    assert all_stream(text_writer, length) == text_payload, "opening a stream discarded the inline binary property"
    mail.rops(b"\1\0\0", [text_writer])
    assert save_attachment(attach_draft, text_child)[1] == b"\x25\0" + b"\0" * 4
    save_draft(attach_draft)
    attachment_email, = jmap("Email/query", {"filter": {"subject": "Native attachment draft"}})["ids"]
    assert native_attachment_bytes(attachment_email)[1] == [payload + suffix, text_payload]
    other_text = open_attachment(attach_draft, text_number, flags=1)
    set_properties(text_child, [unicode_property(0x3707, "Renamed café.txt")])
    save_attachment(attach_draft, text_child)
    set_properties(other_text, [(0x370b0003, struct.pack("<I", 99))])
    assert struct.unpack_from("<I", save_attachment(attach_draft, other_text)[1], 2)[0] == 0x80040109
    assert save_attachment(attach_draft, other_text, flags=4)[1] == b"\x25\0" + b"\0" * 4
    assert get_properties(other_text, [0x3707001f, 0x370b0003])[0] == ["Renamed café.txt", 99], "force saving lost an unrelated attachment edit"
    save_draft(attach_draft)
    assert [row[0] for row in live_attachments()] == [0, 1]
    mail.rops(b"\x1a\0\0" + struct.pack("<II", 0, 1), [attach_table])
    _, first_row, _ = mail.rops(b"\x15\0\0\0\1\1\0", [attach_table])
    assert struct.unpack_from("<H", first_row, 7)[0] == 1
    assert mail.rops(b"\x24\0\0" + struct.pack("<I", child_number), [attach_draft])[1] == b"\x24\0" + b"\0" * 4
    _, after_delete, _ = mail.rops(b"\x15\0\0\0\1\1\0", [attach_table])
    reader = PropertyReader(after_delete[6:])
    reader.integer(1)
    assert reader.integer(2) == 1 and reader.row(live_columns)[:2] == [1, "Renamed café.txt"], "deleting before the table cursor skipped the next attachment"
    assert attachment_list(attach_draft) == [1]
    save_draft(attach_draft)
    attachment_email, = jmap("Email/query", {"filter": {"subject": "Native attachment draft"}})["ids"]
    assert native_attachment_bytes(attachment_email)[1] == [text_payload]
    remaining = open_attachment(attach_draft, text_number, flags=0)
    stream, length = open_stream(remaining, 0x37010102)
    assert all_stream(stream, length) == text_payload, "saving renumbered an attachment in an open table"
    mail.rops(b"\1\0\0", [stream])
    mail.rops(b"\1\0\0", [remaining])
    existing_editor = open_attachment(attach_draft, text_number, flags=1)
    existing_writer, length = open_stream(existing_editor, 0x37010102, mode=1)
    assert all_stream(existing_writer, length) == text_payload
    unchanged_email = attachment_email
    save_draft(attach_draft)
    assert jmap("Email/query", {"filter": {"subject": "Native attachment draft"}})["ids"] == [unchanged_email], "opening an existing file rewrote its message"
    seek_stream(existing_writer, 0, 0)
    assert write_stream(existing_writer, b"MOD")[0] == 0
    assert native_attachment_bytes(attachment_email)[1] == [text_payload]
    save_attachment(attach_draft, existing_editor)
    save_draft(attach_draft)
    attachment_email, = jmap("Email/query", {"filter": {"subject": "Native attachment draft"}})["ids"]
    assert native_attachment_bytes(attachment_email)[1] == [b"MOD" + text_payload[3:]]
    # A header edit through EWS changes the immutable MIME version. An
    # explicit overwrite merges the pending attachment with that new version.
    set_properties(existing_editor, [(0x370b0003, struct.pack("<I", 42))])
    save_attachment(attach_draft, existing_editor)
    attachment_items = soap("FindItem", '<m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape><m:ParentFolderIds><t:DistinguishedFolderId Id="drafts"/></m:ParentFolderIds>', 'Traversal="Shallow"')
    attachment_item = next(item.find("t:ItemId", namespaces) for item in attachment_items.findall(".//t:Message", namespaces) if item.find("t:Subject", namespaces).text == "Native attachment draft")
    soap("UpdateItem", '<m:ItemChanges><t:ItemChange><t:ItemId Id=' + quoteattr(attachment_item.attrib["Id"]) + '/><t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Subject"/><t:Message><t:Subject>Native attachment rebased</t:Subject></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges>', 'ConflictResolution="AlwaysOverwrite" MessageDisposition="SaveOnly"')
    assert struct.unpack_from("<I", save_draft(attach_draft)[1], 2)[0] == 0x80040109
    assert save_draft(attach_draft, 4)[1][:6] == b"\x0c\0" + b"\0" * 4
    attachment_email, = jmap("Email/query", {"filter": {"subject": "Native attachment rebased"}})["ids"]
    assert native_attachment_bytes(attachment_email)[1] == [b"MOD" + text_payload[3:]]
    assert get_properties(existing_editor, [0x370b0003, 0x3707001f, 0x0ff90102])[0] == [42, "Renamed café.txt", text_record]
    attachment_copy = soap("CopyItem", '<m:ToFolderId><t:DistinguishedFolderId Id="drafts"/></m:ToFolderId><m:ItemIds><t:ItemId Id=' + quoteattr(attachment_item.attrib["Id"]) + '/></m:ItemIds>')
    attachment_copy_id = attachment_copy.find(".//t:Message/t:ItemId", namespaces).attrib["Id"]
    soap("UpdateItem", '<m:ItemChanges><t:ItemChange><t:ItemId Id=' + quoteattr(attachment_copy_id) + '/><t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Subject"/><t:Message><t:Subject>Copied native attachment</t:Subject></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges>', 'ConflictResolution="AlwaysOverwrite" MessageDisposition="SaveOnly"')
    _, _, attachment_copy_handles = open_message(mail, store, drafts_fid, find_draft_mid("Copied native attachment"))
    copied_child = open_attachment(attachment_copy_handles[1], 0, flags=0)
    assert get_properties(copied_child, [0x370b0003, 0x3707001f])[0] == [42, "Renamed café.txt"]
    assert get_properties(copied_child, [0x0ff90102])[0] != [text_record], "copying reused the source attachment's identity"
    mail.rops(b"\1\0\0", [copied_child])
    mail.rops(b"\1\0\0", [attachment_copy_handles[1]])
    attachment_copy_email, = jmap("Email/query", {"filter": {"subject": "Copied native attachment"}})["ids"]
    assert native_attachment_bytes(attachment_copy_email)[1] == [b"MOD" + text_payload[3:]]
    assert jmap("Email/set", {"destroy": [attachment_copy_email]})["destroyed"] == [attachment_copy_email]
    assert save_draft(attach_draft, 1)[1][:6] == b"\x0c\0" + b"\0" * 4
    assert struct.unpack_from("<I", write_stream(existing_writer, b"denied")[1], 2)[0] == 0x80030005
    _, removed_file, _ = mail.rops(b"\x22\0\0\1" + struct.pack("<BI", 0, child_number), [attach_draft, 0xffffffff])
    assert struct.unpack_from("<I", removed_file, 2)[0] == 0x8004010f, "a deleted attachment number retargeted the remaining file"
    still_open_child = open_attachment(attach_draft, text_number, flags=3)
    assert get_properties(still_open_child, [0x0ff70003])[0] == [0]
    for handle in [existing_writer, existing_editor, still_open_child, other_text, text_child, child_writer, child, attach_table, attach_draft]:
        mail.rops(b"\1\0\0", [handle])
    assert jmap("Email/set", {"destroy": [attachment_email]})["destroyed"] == [attachment_email]

    # A second handle keeps an unsaved attachment alive after its creator is
    # released. Replacing binary data invalidates existing writable streams.
    _, _, alias_drafts = mail.rops(create_request, [store, 0xffffffff])
    alias_draft = alias_drafts[1]
    set_properties(alias_draft, [unicode_property(0x0037, "Attachment alias lifetime")])
    alias_creator, alias_number = create_attachment(alias_draft)
    alias_child = open_attachment(alias_draft, alias_number, flags=1)
    mail.rops(b"\1\0\0", [alias_creator])
    assert attachment_list(alias_draft) == [alias_number]
    _, _, wrong_parent_handles = mail.rops(create_request, [store, 0xffffffff])
    assert struct.unpack_from("<I", save_attachment(wrong_parent_handles[1], alias_child)[1], 2)[0] == 0x80070057
    mail.rops(b"\1\0\0", [wrong_parent_handles[1]])
    set_properties(alias_child, [unicode_property(0x3707, r"C:\mail\Alias.bin")])
    assert get_properties(alias_child, [0x3707001f, 0x3704001f, 0x3703001f])[0] == ["Alias.bin", "Alias.bin", ".bin"]
    alias_writer, _ = open_stream(alias_child, 0x37010102, mode=2)
    write_stream(alias_writer, b"old bytes")
    set_properties(alias_child, [(0x37010102, b"\0\0")])
    assert get_properties(alias_child, [0x0e200003, 0x37010102])[0] == [0, b""], "empty binary replacement retained its previous size"
    replacement = b"replacement\0\xff"
    set_properties(alias_child, [(0x37010102, struct.pack("<H", len(replacement)) + replacement)])
    assert struct.unpack_from("<I", write_stream(alias_writer, b"denied")[1], 2)[0] == 0x80040109
    assert save_attachment(alias_draft, alias_child)[1] == b"\x25\0" + b"\0" * 4
    save_draft(alias_draft)
    alias_email, = jmap("Email/query", {"filter": {"subject": "Attachment alias lifetime"}})["ids"]
    assert native_attachment_bytes(alias_email)[1] == [replacement]
    readonly_writer, _ = open_stream(alias_child, 0x37010102, mode=1)
    assert save_attachment(alias_draft, alias_child, flags=0)[1] == b"\x25\0" + b"\0" * 4
    assert struct.unpack_from("<I", write_stream(readonly_writer, b"denied")[1], 2)[0] == 0x80030005
    assert mail.rops(b"\x24\0\0" + struct.pack("<I", alias_number), [alias_draft])[1] == b"\x24\0" + b"\0" * 4
    assert get_properties(alias_draft, [0x0e1b000b, 0x0e070003])[0] == [False, 8]
    save_draft(alias_draft)
    alias_email, = jmap("Email/query", {"filter": {"subject": "Attachment alias lifetime"}})["ids"]
    assert native_attachment_bytes(alias_email) == ([], [])
    for handle in [readonly_writer, alias_writer, alias_child, alias_draft]:
        mail.rops(b"\1\0\0", [handle])
    assert jmap("Email/set", {"destroy": [alias_email]})["destroyed"] == [alias_email]

    # Native submission implicitly saves private changes, then uses the shared
    # sender checks, DKIM and transactional delivery. Default disposition keeps
    # the source; an explicit Sent destination + delete flag moves the result.
    _, address_types, _ = mail.rops(b"\x49\0\0", [store])
    assert address_types == b"\x49\0" + b"\0" * 4 + struct.pack("<HH", 2, 8) + b"SMTP\0EX\0"
    assert mail.rops(b"\x6d\0\0", [store])[1] == b"\x6d\0" + b"\0" * 4 + struct.pack("<Q", folders[5])
    def native_submit(handle, flags=0, transport=False, maximum=262144):
        return mail.rops(b"\x4a\0\0" if transport else b"\x32\0\0" + bytes([flags]), [handle], maximum=maximum)

    def send_draft(subject, sender=None):
        _, response, handles = mail.rops(create_request, [store, 0xffffffff])
        handle, mid = handles[1], struct.unpack_from("<Q", response, 7)[0]
        properties = [unicode_property(0x0037, subject), unicode_property(0x1000, "Native delivery body.\r\n")]
        if sender:
            properties.append(unicode_property(0x5d02, sender))
        assert set_properties(handle, properties)[1] == b"\x0a\0" + b"\0" * 6
        modify_recipients(handle, [(0, 1, smtp_recipient(fixture["email"], "Native self"))])
        return handle, mid

    def management(method, path, value=None):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request(method, path, json.dumps(value).encode() if value is not None else None,
                           {"Authorization": "Bearer " + fixture["management_token"], "Content-Type": "application/json"})
        response = connection.getresponse()
        result = response.read()
        assert response.status in (200, 204), (method, path, response.status, result[:100])
        connection.close()
        return json.loads(result) if result else None

    def native_mime(email_id):
        blob = jmap("Email/get", {"ids": [email_id], "properties": ["blobId"]})["list"][0]["blobId"]
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request("GET", f'/jmap/download/{fixture["owner"]}/{blob}/message.eml', headers={"Authorization": authorization})
        response = connection.getresponse()
        result = response.read()
        assert response.status == 200
        connection.close()
        return BytesParser(policy=SMTP).parsebytes(result)

    def binary_property(identifier, value):
        return identifier << 16 | 0x102, struct.pack("<H", len(value)) + value

    def one_off_sender(name, email):
        # Microsoft MAPIDefS.h: 16-bit Intel-order Unicode=8000, no TNEF=1.
        return b"\0" * 4 + bytes.fromhex("812b1fa4bea310199d6e00dd010f5402") + struct.pack("<HH", 0, 0x8001) + (name + "\0SMTP\0" + email + "\0").encode("utf-16le")

    identity_handle, identity_mid = send_draft("Native directory sender identity")
    assert set_properties(identity_handle, [binary_property(0x0041, directory["owner_entry"]),
        binary_property(0x003b, b"EX:" + dn.upper().encode("ascii") + b"\0"),
        unicode_property(0x0042, "Represented primary name"), unicode_property(0x0064, "EX"), unicode_property(0x0065, dn),
        binary_property(0x0c19, directory["alice_entry"]), unicode_property(0x0c1a, "Forged actual name"),
        unicode_property(0x0c1e, "SMTP"), unicode_property(0x0c1f, "alice@example.test"), unicode_property(0x5d01, "alice@example.test")])[1] == b"\x0a\0" + b"\0" * 6
    sender_tags = [0x00410102, 0x003b0102, 0x0042001f, 0x0064001f, 0x0065001f, 0x5d02001f,
                   0x0c190102, 0x0c1a001f, 0x0c1e001f, 0x0c1f001f, 0x5d01001f]
    expected_sender = [directory["owner_entry"], b"EX:" + dn.upper().encode("ascii") + b"\0", "Represented primary name", "EX", dn, fixture["email"],
                       directory["owner_entry"], "Administrator", "EX", dn, fixture["email"]]
    assert get_properties(identity_handle, sender_tags)[0] == expected_sender, "unsaved sender identities were inconsistent or accepted forged actual-sender fields"
    save_draft(identity_handle)
    assert get_properties(identity_handle, sender_tags)[0] == expected_sender
    mail.rops(b"\1\0\0", [identity_handle])
    _, _, identity_reopened = open_message(mail, store, drafts_fid, identity_mid, mode=1)
    identity_handle = identity_reopened[1]
    assert get_properties(identity_handle, sender_tags)[0] == expected_sender, "native directory links were lost after reopening"
    assert native_submit(identity_handle)[1] == b"\x32\0" + b"\0" * 4
    identity_ids = jmap("Email/query", {"filter": {"subject": "Native directory sender identity"}})["ids"]
    assert len(identity_ids) == 2
    for identity_email in identity_ids:
        mime = native_mime(identity_email)
        assert getaddresses(mime.get_all("From")) == [("Represented primary name", fixture["email"])]
        assert getaddresses(mime.get_all("Sender")) == [("Administrator", fixture["email"])]
    assert get_properties(identity_handle, sender_tags)[0] == expected_sender
    mail.rops(b"\1\0\0", [identity_handle])
    jmap("Email/set", {"destroy": identity_ids})

    foreign_identity, _ = send_draft("Native foreign directory sender")
    set_properties(foreign_identity, [binary_property(0x0041, directory["alice_entry"]), unicode_property(0x5d02, fixture["email"])])
    assert struct.unpack_from("<I", native_submit(foreign_identity)[1], 2)[0] == 0x80070057
    assert jmap("Email/query", {"filter": {"subject": "Native foreign directory sender"}})["ids"] == [], "conflicting sender identities committed a new draft"
    set_properties(foreign_identity, [unicode_property(0x5d02, "alice@example.test")])
    assert struct.unpack_from("<I", native_submit(foreign_identity)[1], 2)[0] == 0x80070005
    assert len(jmap("Email/query", {"filter": {"subject": "Native foreign directory sender"}})["ids"]) == 1
    set_properties(foreign_identity, [binary_property(0x0041, directory["owner_entry"])])
    assert native_submit(foreign_identity)[1] == b"\x32\0" + b"\0" * 4
    foreign_ids = jmap("Email/query", {"filter": {"subject": "Native foreign directory sender"}})["ids"]
    assert len(foreign_ids) == 2
    mail.rops(b"\1\0\0", [foreign_identity])
    jmap("Email/set", {"destroy": foreign_ids})

    ephemeral_handle, _ = send_draft("Native ephemeral sender")
    ephemeral_entry = b"\x87\0\0\0" + book_guid.bytes_le + struct.pack("<III", 1, 0, directory["owner_mid"])
    forged_ephemeral = ephemeral_entry[:4] + uuid.uuid4().bytes_le + ephemeral_entry[20:]
    set_properties(ephemeral_handle, [binary_property(0x0041, forged_ephemeral)])
    assert struct.unpack_from("<I", native_submit(ephemeral_handle)[1], 2)[0] == 0x8004010f
    assert jmap("Email/query", {"filter": {"subject": "Native ephemeral sender"}})["ids"] == [], "foreign server identity committed a new draft"
    set_properties(ephemeral_handle, [binary_property(0x0041, ephemeral_entry)])
    assert get_properties(ephemeral_handle, [0x00410102, 0x5d02001f])[0] == [directory["owner_entry"], fixture["email"]]
    assert native_submit(ephemeral_handle)[1] == b"\x32\0" + b"\0" * 4
    ephemeral_ids = jmap("Email/query", {"filter": {"subject": "Native ephemeral sender"}})["ids"]
    assert len(ephemeral_ids) == 2
    mail.rops(b"\1\0\0", [ephemeral_handle])
    jmap("Email/set", {"destroy": ephemeral_ids})

    send_handle, send_mid = send_draft("Native submitted mail")
    send_child, _ = create_attachment(send_handle)
    send_payload = b"native delivery\0\xff\xfeattachment"
    set_properties(send_child, [unicode_property(0x3707, "native.bin"), (0x37010102, struct.pack("<H", len(send_payload)) + send_payload)])
    save_attachment(send_handle, send_child)
    mail.rops(b"\1\0\0", [send_child])
    assert native_submit(send_handle, flags=2)[1] == b"\x32\0" + struct.pack("<I", 0x80040102)
    assert jmap("Email/query", {"filter": {"subject": "Native submitted mail"}})["ids"] == [], "unsupported spooler submission committed a private message"
    assert native_submit(send_handle, maximum=16)[0] == 0x47d
    assert jmap("Email/query", {"filter": {"subject": "Native submitted mail"}})["ids"] == []
    assert native_submit(send_handle)[1] == b"\x32\0" + b"\0" * 4
    submitted_ids = jmap("Email/query", {"filter": {"subject": "Native submitted mail"}})["ids"]
    assert len(submitted_ids) == 2, "native delivery did not retain the default source and one recipient copy"
    for email_id in submitted_ids:
        assert native_attachment_bytes(email_id)[1] == [send_payload]
    assert get_properties(send_handle, [0x0ff70003, 0x0e070003])[0] == [0, 16]
    assert get_properties(send_handle, [0x00390040])[0][0] > 0
    assert struct.unpack_from("<I", native_submit(send_handle)[1], 2)[0] == 0x80070005
    _, _, replay_handles = open_message(mail, store, drafts_fid, send_mid, mode=1)
    assert struct.unpack_from("<I", native_submit(replay_handles[1])[1], 2)[0] == 0x80040102
    assert set(jmap("Email/query", {"filter": {"subject": "Native submitted mail"}})["ids"]) == set(submitted_ids), "a repeated native submission delivered twice"
    set_properties(replay_handles[1], [unicode_property(0x1000, "A later content edit.\r\n")])
    assert struct.unpack_from("<I", native_submit(replay_handles[1])[1], 2)[0] == 0x80040102
    submitted_ids = jmap("Email/query", {"filter": {"subject": "Native submitted mail"}})["ids"]
    assert len(submitted_ids) == 2, "replacing submitted MIME cleared its duplicate-delivery protection"
    mail.rops(b"\1\0\0", [replay_handles[1]])
    mail.rops(b"\1\0\0", [send_handle])
    assert set(jmap("Email/set", {"destroy": submitted_ids})["destroyed"]) == set(submitted_ids)

    transport_handle, _ = send_draft("Native transport mail")
    sent_server = b"\1" + struct.pack("<QQI", folders[6], 0, 0)
    assert set_properties(transport_handle, [(0x0e01000b, b"\1"), (0x674000fb, struct.pack("<H", len(sent_server)) + sent_server)])[1] == b"\x0a\0" + b"\0" * 6
    save_draft(transport_handle)
    transport_email, = jmap("Email/query", {"filter": {"subject": "Native transport mail"}})["ids"]
    mail.rops(b"\1\0\0", [transport_handle])
    _, _, transport_reopened = open_message(mail, store, drafts_fid, find_draft_mid("Native transport mail"), mode=1)
    transport_handle = transport_reopened[1]
    assert get_properties(transport_handle, [0x0e01000b, 0x674000fb])[0] == [True, sent_server], "submission options did not survive reopening"
    assert native_submit(transport_handle, transport=True)[1] == b"\x4a\0" + b"\0" * 4 + b"\1"
    assert jmap("Email/get", {"ids": [transport_email], "properties": ["id"]})["notFound"] == [transport_email]
    transport_ids = jmap("Email/query", {"filter": {"subject": "Native transport mail"}})["ids"]
    assert len(transport_ids) == 2
    boxes = jmap("Email/get", {"ids": transport_ids, "properties": ["mailboxIds", "keywords"]})["list"]
    sent_box = next(box["id"] for box in jmap("Mailbox/get", {})["list"] if box.get("role") == "sent")
    assert sum(sent_box in item["mailboxIds"] for item in boxes) == 1 and all(not item["keywords"].get("$draft") for item in boxes)
    mail.rops(b"\1\0\0", [transport_handle])
    jmap("Email/set", {"destroy": transport_ids})

    # An authorized alias is the represented sender. The real submitting
    # account stays the actual Sender, and Bcc is private to the sender's copy.
    alias_handle, _ = send_draft("Native alias Bcc mail", sender="native-alias@example.test")
    alias_eid = one_off_sender("Alias 📨", "native-alias@example.test")
    assert set_properties(alias_handle, [binary_property(0x0041, alias_eid),
        binary_property(0x003b, b"SMTP:NATIVE-ALIAS@EXAMPLE.TEST\0")])[1] == b"\x0a\0" + b"\0" * 6
    assert get_properties(alias_handle, [0x00410102, 0x0064001f, 0x0042001f])[0] == [alias_eid, "SMTP", "Alias 📨"]
    modify_recipients(alias_handle, [(0, 1, smtp_recipient(fixture["email"], "Native self")),
                                    (1, 3, smtp_recipient("native-alias@example.test", "Hidden alias"))])
    sent_entry, = get_properties(store, [0x35e40102])[0]
    foreign_entry = bytearray(sent_entry)
    foreign_entry[4:20] = foreign_entry[22:38] = uuid.uuid4().bytes_le
    _, problem, _ = set_properties(alias_handle, [(0x0e0a0102, struct.pack("<H", len(foreign_entry)) + foreign_entry)])
    assert problem == b"\x0a\0" + b"\0" * 4 + struct.pack("<HHII", 1, 0, 0x0e0a0102, 0x80070005)
    assert set_properties(alias_handle, [(0x0e0a0102, struct.pack("<H", len(sent_entry)) + sent_entry)])[1] == b"\x0a\0" + b"\0" * 6
    assert native_submit(alias_handle)[1] == b"\x32\0" + b"\0" * 4
    alias_ids = jmap("Email/query", {"filter": {"subject": "Native alias Bcc mail"}})["ids"]
    alias_messages = jmap("Email/get", {"ids": alias_ids, "properties": ["id", "mailboxIds"]})["list"]
    assert len(alias_messages) == 3, "two addresses for the same recipient account produced duplicate deliveries"
    for alias_item in alias_messages:
        mime = native_mime(alias_item["id"])
        assert getaddresses(mime.get_all("From"))[0][1] == "native-alias@example.test"
        assert getaddresses(mime.get_all("Sender"))[0][1] == fixture["email"]
        if inbox_id in alias_item["mailboxIds"]:
            assert mime["Bcc"] is None and mime["DKIM-Signature"], "recipient MIME leaked Bcc or was unsigned"
        else:
            assert getaddresses(mime.get_all("Bcc"))[0][1] == "native-alias@example.test"
    assert get_properties(alias_handle, [0x5d01001f, 0x5d02001f])[0] == [fixture["email"], "native-alias@example.test"], "actual and represented native sender properties were conflated"
    mail.rops(b"\1\0\0", [alias_handle])
    jmap("Email/set", {"destroy": alias_ids})

    denied_handle, _ = send_draft("Native sender denied", sender="alice@example.test")
    assert struct.unpack_from("<I", native_submit(denied_handle)[1], 2)[0] == 0x80070005
    denied_ids = jmap("Email/query", {"filter": {"subject": "Native sender denied"}})["ids"]
    assert len(denied_ids) == 1
    assert native_submit(denied_handle, transport=True)[1] == b"\x4a\0" + struct.pack("<I", 0x80040102), "unhandled transport submission did not return the documented fallback"
    set_properties(denied_handle, [unicode_property(0x5d02, fixture["email"])])
    assert native_submit(denied_handle)[1] == b"\x32\0" + b"\0" * 4
    denied_ids = jmap("Email/query", {"filter": {"subject": "Native sender denied"}})["ids"]
    assert len(denied_ids) == 2
    mail.rops(b"\1\0\0", [denied_handle])
    jmap("Email/set", {"destroy": denied_ids})

    unknown_handle, _ = send_draft("Native unknown hosted recipient")
    modify_recipients(unknown_handle, [(1, 1, smtp_recipient("missing@example.test", "Missing")),
                                      (2, 3, smtp_recipient("unknown-rollback@external.test", "Remote"))])
    assert struct.unpack_from("<I", native_submit(unknown_handle)[1], 2)[0] == 0x8004010f
    unknown_ids = jmap("Email/query", {"filter": {"subject": "Native unknown hosted recipient"}})["ids"]
    assert len(unknown_ids) == 1, "recipient rejection partially delivered to a local recipient"
    assert all(item["recipient"] != "unknown-rollback@external.test" for item in management("GET", "/api/admin/queue")), "recipient rejection queued a partial remote delivery"
    mail.rops(b"\1\0\0", [unknown_handle])
    jmap("Email/set", {"destroy": unknown_ids})

    # A full recipient mailbox rejects the entire operation, including already
    # visited local recipients, a remote job, Sent archival and source deletion.
    alice = next(user for user in management("GET", "/api/admin/users") if user["email"] == "alice@example.test")
    alice_update = {key: alice[key] for key in ("display_name", "role", "active", "quota_bytes")}
    management("PUT", "/api/admin/users/" + alice["id"], dict(alice_update, quota_bytes=1))
    rollback_handle, _ = send_draft("Native quota rollback")
    modify_recipients(rollback_handle, [(1, 1, smtp_recipient("alice@example.test", "Full mailbox")),
                                       (2, 3, smtp_recipient("quota-rollback@external.test", "Remote"))])
    set_properties(rollback_handle, [(0x0e01000b, b"\1"), (0x0e0a0102, struct.pack("<H", len(sent_entry)) + sent_entry)])
    assert struct.unpack_from("<I", native_submit(rollback_handle)[1], 2)[0] == 0x4d9
    rollback_ids = jmap("Email/query", {"filter": {"subject": "Native quota rollback"}})["ids"]
    assert len(rollback_ids) == 1, "quota rejection partially delivered, archived Sent or deleted its source"
    assert jmap("Email/get", {"ids": rollback_ids, "properties": ["keywords"]})["list"][0]["keywords"].get("$draft")
    assert all(item["recipient"] != "quota-rollback@external.test" for item in management("GET", "/api/admin/queue")), "quota rejection left an outbound queue job"
    management("PUT", "/api/admin/users/" + alice["id"], alice_update)
    mail.rops(b"\1\0\0", [rollback_handle])
    jmap("Email/set", {"destroy": rollback_ids})

    remote_handle, _ = send_draft("Native remote pending")
    modify_recipients(remote_handle, [(0, 1, smtp_recipient("native-pending@external.test", "Remote"))])
    before_queue = {item["id"] for item in management("GET", "/api/admin/queue")}
    assert native_submit(remote_handle)[1] == b"\x32\0" + b"\0" * 4
    new_jobs = [item for item in management("GET", "/api/admin/queue") if item["id"] not in before_queue]
    assert len(new_jobs) == 1 and new_jobs[0]["recipient"] == "native-pending@external.test" and new_jobs[0]["status"] == "pending"
    assert get_properties(remote_handle, [0x0e070003])[0] == [4], "native source did not expose actual pending submission state"
    mail.rops(b"\1\0\0", [remote_handle])
    remote_ids = jmap("Email/query", {"filter": {"subject": "Native remote pending"}})["ids"]
    jmap("Email/set", {"destroy": remote_ids})

    limit_handle, _ = send_draft("Native recipient limit")
    modify_recipients(limit_handle, [(i, 1, smtp_recipient(f"recipient{i}@external.test", "Native recipient")) for i in range(101)])
    assert struct.unpack_from("<I", native_submit(limit_handle)[1], 2)[0] == 0x505
    limit_ids = jmap("Email/query", {"filter": {"subject": "Native recipient limit"}})["ids"]
    assert len(limit_ids) == 1
    mail.rops(b"\1\0\0", [limit_handle])
    jmap("Email/set", {"destroy": limit_ids})

    # Editing admission is per account across contexts, not reset by reconnect.
    held_editors = []
    for _ in range(16):
        _, created, retained = mail.rops(create_request, [store, 0xffffffff])
        assert created[:7] == b"\6\1" + b"\0" * 4 + b"\1", created
        held_editors.append(retained[1])
    editor_client = Client(paths[0])
    assert editor_client.call("Connect", connect)[0] == 0
    _, _, editor_store = editor_client.rops(logon, [0xffffffff])
    _, busy, _ = editor_client.rops(create_request, [editor_store[0], 0xffffffff])
    assert struct.unpack_from("<I", busy, 2)[0] == 0x8004010b
    mail.rops(b"\1\0\0", [held_editors.pop()])
    _, recovered, recovered_handles = editor_client.rops(create_request, [editor_store[0], 0xffffffff])
    assert recovered[:7] == b"\6\1" + b"\0" * 4 + b"\1", recovered
    editor_client.rops(b"\1\0\0", [recovered_handles[1]])
    assert editor_client.call("Disconnect", b"\0" * 4)[0] == 0
    for handle in held_editors:
        mail.rops(b"\1\0\0", [handle])
    mail.rops(b"\1\0\0", [draft_handle])
    _, _, quota_handles = mail.rops(create_request, [store, 0xffffffff])
    quota_handle = quota_handles[1]
    wide_text = "漢" * 22000
    assert set_properties(quota_handle, [unicode_property(0x0037, wide_text)])[1] == b"\x0a\0" + b"\0" * 6
    _, oversized, _ = set_properties(quota_handle, [unicode_property(0x1000, wide_text)])
    assert struct.unpack_from("<I", oversized, 2)[0] == 0x8004060c
    assert get_properties(quota_handle, [0x1000001f])[0] == [""], "failed property write partially mutated the draft"
    stream, length = open_stream(quota_handle, 0x0037001f)
    assert all_stream(stream, length).decode("utf-16le") == wide_text
    mail.rops(b"\1\0\0", [stream])
    mail.rops(b"\1\0\0", [quota_handle])

    # The same immutable-replacement path retains an existing EWS identity and
    # attachment bytes when a MAPI handle edits an already mapped draft.
    _, _, writable_message = open_message(mail, store, folders[4], mid, mode=1)
    assert set_properties(writable_message[1], [unicode_property(0x0037, "MAPI native header edit")])[1] == b"\x0a\0" + b"\0" * 6
    _, edited, _ = mail.rops(b"\x0c\0\0\1\1", [inbox_handle, writable_message[1]])
    assert edited == b"\x0c\0" + b"\0" * 4 + b"\1" + struct.pack("<Q", mid)
    native_ids[0], = jmap("Email/query", {"filter": {"subject": "MAPI native header edit"}})["ids"]
    checked = soap("GetItem", '<m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape><m:ItemIds><t:ItemId Id=' + quoteattr(item.attrib["Id"]) + '/></m:ItemIds>')
    assert checked.find(".//t:Subject", namespaces).text == "MAPI native header edit"
    _, _, refreshed = open_message(mail, store, folders[4], mid)
    message_handle = refreshed[1]
    fresh_embedded_attachment = open_attachment(message_handle, 2)
    fresh_embedded, fresh_embedded_mid = open_embedded(fresh_embedded_attachment, "Re: Embedded café 📨", (0, 1, "reader@example.test", "Nested Reader"))
    preserved_attachment = open_attachment(message_handle, 0)
    assert get_properties(preserved_attachment, [0x0ff90102])[0] == [unmodified_record], "header-only edits changed an existing attachment's identity"
    stream, length = open_stream(preserved_attachment, 0x37010102)
    assert all_stream(stream, length) == binary_attachment
    mail.rops(b"\1\0\0", [stream])
    mail.rops(b"\1\0\0", [drafts_handle])

    # Valid short RFC 2047 words can expand a 253-KiB Latin-1 header to a
    # 300-KiB Unicode subject. Reopening its bounded metadata cell as a stream
    # must recover the full native value rather than a table-sized prefix.
    word = b"=?latin1?b?" + base64.b64encode(b"\xff" * 45) + b"?="
    tail = b"=?latin1?b?" + base64.b64encode(b"\xff" * 15) + b"?="
    legacy_raw = (b"From: admin@example.test\r\nTo: admin@example.test\r\nSubject:\r\n " +
                  b"\r\n ".join([word] * 3333 + [tail]) + b"\r\nContent-Type: text/plain\r\n\r\nLegacy body.\r\n")
    upload = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
    upload.request("POST", f'/jmap/upload/{fixture["owner"]}', legacy_raw,
                   {"Authorization": authorization, "Content-Type": "message/rfc822"})
    response = upload.getresponse()
    uploaded = json.loads(response.read())
    assert response.status == 201, uploaded
    upload.close()
    imported = jmap("Email/import", {"emails": {"legacy": {"blobId": uploaded["blobId"], "mailboxIds": {inbox_id: True}}}})
    legacy_id = imported["created"]["legacy"]["id"]
    native_ids.append(legacy_id)
    native_subject = jmap("Email/get", {"ids": [legacy_id], "properties": ["subject"]})["list"][0]["subject"]
    assert native_subject == "ÿ" * 150000 and len(native_subject.encode()) > 262144
    _, _, fresh_contents = mail.rops(b"\5\0\0\1\x50", [inbox_handle, 0xffffffff])
    fresh_table = fresh_contents[1]
    mail.rops(b"\x12\0\0\0" + struct.pack("<HI", 1, 0x674a0014), [fresh_table])
    _, fresh_rows, _ = mail.rops(b"\x15\0\0\0\1" + struct.pack("<H", 16), [fresh_table])
    reader = PropertyReader(fresh_rows[6:])
    reader.integer(1)
    ids = {reader.row([0x674a0014])[0] for _ in range(reader.integer(2))}
    legacy_mid, = ids - {row[0] for row in messages}
    _, _, legacy_message = open_message(mail, store, folders[4], legacy_mid)
    assert get_properties(legacy_message[1], [0x0037001f])[0] == [streamed]
    stream, length = open_stream(legacy_message[1], 0x0037001f)
    assert all_stream(stream, length).decode("utf-16le") == native_subject
    mail.rops(b"\1\0\0", [stream])
    mail.rops(b"\1\0\0", [fresh_table])

    # Retention is bounded across all contexts belonging to an account. A
    # second connection cannot reset its owner's file budget via a new cookie.
    second_client = Client(paths[0])
    assert second_client.call("Connect", connect)[0] == 0
    _, _, second_store = second_client.rops(logon, [0xffffffff])
    _, _, second_message = open_message(second_client, second_store[0], folders[4], large_mid)
    _, _, second_main = open_message(second_client, second_store[0], folders[4], mid)
    second_embedded_attachment = open_attachment(second_main[1], 2, client=second_client)
    _, second_embedded_mid = open_embedded(second_embedded_attachment, "Re: Embedded café 📨", (0, 1, "reader@example.test", "Nested Reader"), client=second_client)
    assert second_embedded_mid == fresh_embedded_mid, "embedded identity changed across MAPI contexts"
    held_streams = [open_stream(large_handles[1], 0x0037001f)[0] for _ in range(32)]
    _, busy, _ = second_client.rops(b"\x2b\0\0\1" + struct.pack("<IB", 0x0037001f, 0), [second_message[1], 0xffffffff])
    assert struct.unpack_from("<I", busy, 2)[0] == 0x8004010b
    mail.rops(b"\1\0\0", [held_streams.pop()])
    recovered, _ = open_stream(second_message[1], 0x0037001f, client=second_client)
    assert recovered != 0xffffffff
    for stream in held_streams:
        mail.rops(b"\1\0\0", [stream])
    assert second_client.call("Disconnect", b"\0" * 4)[0] == 0
    retained_stream, _ = open_stream(message_handle, 0x1000001f)
    assert native_ids[0] in jmap("Email/set", {"update": {native_ids[0]: {"keywords/$seen": True}}})["updated"]
    assert get_properties(message_handle, [0x0e070003, 0x0e69000b])[0] == [25, True]
    assert open_message(mail, store, folders[6], mid)[1][2:6] == struct.pack("<I", 0x8004010f), "MID opened in a different folder"
    assert mail.rops(b"\x1a\0\0" + struct.pack("<II", 0, 1), [table])[1] == b"\x1a\0" + b"\0" * 4
    assert jmap("Email/set", {"destroy": [native_ids[1]]})["destroyed"] == [native_ids[1]]
    origin, remaining = table_rows(count=100)
    assert origin == 2 and len(remaining) == 3 and {row[0] for row in remaining} == {mid, large_mid, legacy_mid}, "an open contents table did not incorporate later arrivals"
    # A release for an unrelated LogonId must not invalidate this mailbox.
    mail.rops(b"\1\1\0", [store])
    _, state, _ = mail.rops(b"\x7b\0\0", [store])
    assert state == b"\x7b\0" + b"\0" * 8
    # Account-scoped physical IDs must not open another user's folder.
    discovery = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
    alice_auth = "Basic " + base64.b64encode(b"alice@example.test:correct alice password").decode()
    discovery.request("POST", "/autodiscover/autodiscover.xml", body=f'<Autodiscover xmlns="{ns}"><Request><EMailAddress>alice@example.test</EMailAddress><AcceptableResponseSchema>{result_ns}</AcceptableResponseSchema></Request></Autodiscover>'.encode(), headers={"Authorization": alice_auth, "Content-Type": "text/xml"})
    response = discovery.getresponse()
    alice_dn = ET.fromstring(response.read()).find(f".//{{{result_ns}}}LegacyDN").text
    assert response.status == 200
    discovery.close()
    alice_client = Client("/mapi/emsmdb/", "alice@example.test", "correct alice password")
    assert alice_client.call("Connect", alice_dn.encode() + b"\0" + struct.pack("<5I", 0, 1252, 1033, 1033, 0))[0] == 0
    alice_logon = b"\xfe\0\0\1" + struct.pack("<IIH", 0, 0, len(alice_dn) + 1) + alice_dn.encode() + b"\0"
    _, _, alice_handles = alice_client.rops(alice_logon, [0xffffffff])
    _, foreign, _ = alice_client.rops(b"\2\0\0\1" + struct.pack("<Q", folders[4]) + b"\0", [alice_handles[0], 0xffffffff])
    assert struct.unpack_from("<I", foreign, 2)[0] == 0x8004010f
    _, foreign, _ = open_message(alice_client, alice_handles[0], folders[4], mid)
    assert struct.unpack_from("<I", foreign, 2)[0] == 0x8004010f, "cross-account MID opened"
    _, foreign, _ = alice_client.rops(b"\x2c\0\0\1\0", [retained_stream])
    assert struct.unpack_from("<I", foreign, 2)[0] == 0x80040108, "a stream crossed account contexts"
    assert alice_client.call("Disconnect", b"\0" * 4)[0] == 0
    assert native_ids[0] in jmap("Email/set", {"update": {native_ids[0]: {"mailboxIds": {parent: True}}}})["updated"]
    _, vanished, _ = mail.rops(b"\7\0\0" + struct.pack("<HHHI", 0, 1, 1, 0x0037001f), [message_handle])
    assert vanished == b"\7\0" + struct.pack("<I", 0x8004010f), "deleted folder view remained readable"
    _, vanished, _ = mail.rops(b"\x2c\0\0\1\0", [retained_stream])
    assert struct.unpack_from("<I", vanished, 2)[0] == 0x8004010f, "stream bypassed a removed folder view"
    assert set(jmap("Email/set", {"destroy": [native_ids[0], native_ids[2], native_ids[3]]})["destroyed"]) == {native_ids[0], native_ids[2], native_ids[3]}
    assert jmap("Mailbox/set", {"destroy": [parent]})["destroyed"] == [parent]
    mail.rops(b"\1\0\0", [store])
    _, closed, _ = mail.rops(b"\x7b\0\0", [store])
    assert struct.unpack_from("<I", closed, 2)[0] == 0x80040108
    assert mail.call("NotACommand")[0] == 5
    assert mail.call("Disconnect", b"\0" * 4)[0] == 0
    assert mail.call("PING")[0] == 10
    assert mail.call("Connect", b"\xff")[0] == 12
    import mapi_notifications
    mapi_notifications.run(port, fixture, tls, Client, paths[0], connect, logon)
    print("Independent MAPI/HTTP discovery, binary context lifecycle, isolation, credential binding and framing checks passed.")

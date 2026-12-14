"""Independent clients retain real protocol state across a PostgreSQL restore."""
import base64
import http.client
import json
import ssl
import struct
import sys
import uuid
import xml.etree.ElementTree as ET
from urllib.parse import quote
from xml.sax.saxutils import escape, quoteattr

port, mode = int(sys.argv[1]), sys.argv[2]
assert sys.argv[3] in ("standard", "exchange")
exchange = sys.argv[3] == "exchange"
if exchange:
    from pyactivesync._wbxml import WBXMLReader, WBXMLWriter, find, text_of, wtag
fixture = json.load(sys.stdin)
old = fixture.get("state", {})
tls = ssl._create_unverified_context()  # Ephemeral, local-only test certificate.
auth = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()
M = "http://schemas.microsoft.com/exchange/services/2006/messages"
T = "http://schemas.microsoft.com/exchange/services/2006/types"
S = "http://schemas.xmlsoap.org/soap/envelope/"
NS = {"m": M, "t": T}


def request(method, path, body=b"", headers=None):
    connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=20)
    fields = {"Authorization": auth, **(headers or {})}
    connection.request(method, path, body, fields)
    response = connection.getresponse()
    status, data, fields = response.status, response.read(), {name.lower(): value for name, value in response.getheaders()}
    connection.close()
    return status, data, fields


def jmap(method, args):
    arguments = {"accountId": fixture["owner"], **args}
    body = json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                       "methodCalls": [[method, arguments, "r"]]}).encode()
    status, data, _ = request("POST", "/jmap", body, {"Content-Type": "application/json"})
    assert status == 200, (status, data[:300])
    return json.loads(data)["methodResponses"][0][:2]


def ews(operation, content, expected="NoError", attributes=""):
    body = (f'<s:Envelope xmlns:s="{S}" xmlns:m="{M}" xmlns:t="{T}"><s:Body>'
            f'<m:{operation} {attributes}>{content}</m:{operation}></s:Body></s:Envelope>').encode()
    status, data, _ = request("POST", "/EWS/Exchange.asmx", body, {"Content-Type": "text/xml"})
    assert status == 200, (status, data[:300])
    document = ET.fromstring(data)
    codes = [node.text for node in document.findall(".//m:ResponseCode", NS)]
    assert codes == [expected], (operation, codes, data[:400])
    return document


def folder_sync(key):
    writer = WBXMLWriter()
    writer.tag("FolderHierarchy", "FolderSync", children=[wtag("FolderHierarchy", "SyncKey", text=key)])
    path = ("/Microsoft-Server-ActiveSync?Cmd=FolderSync&DeviceId=RecoveryFixture"
            "&DeviceType=solidMailerTest&User=" + quote(fixture["email"]))
    status, data, _ = request("POST", path, writer.render(),
                              {"Content-Type": "application/vnd.ms-sync.wbxml", "MS-ASProtocolVersion": "14.1"})
    assert status == 200, (status, data[:300])
    document = WBXMLReader(data).parse()
    return text_of(find(document, "FolderHierarchy.Status")), text_of(find(document, "FolderHierarchy.SyncKey"))


class Mapi:
    def __init__(self, path):
        self.path, self.cookie, self.client, self.counter = path, None, uuid.uuid4(), 0

    def call(self, kind, body):
        self.counter += 1
        headers = {"Content-Type": "application/mapi-http", "X-RequestType": kind,
                   "X-RequestId": str(self.client) + ":" + str(self.counter),
                   "X-ClientInfo": str(self.client), "X-ClientApplication": "solidMailer recovery test/1.0"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        status, data, returned = request("POST", self.path, body, headers)
        assert status == 200, (kind, status, data[:200])
        metadata, data = data.split(b"\r\n\r\n", 1)
        assert b"DONE" in metadata
        assert int(returned["x-responsecode"]) == 0, (kind, metadata, data[:200])
        if "set-cookie" in returned:
            self.cookie = returned["set-cookie"].split(";", 1)[0]
        return data

    def rops(self, operations, handles):
        data = struct.pack("<H", len(operations) + 2) + operations + struct.pack("<" + "I" * len(handles), *handles)
        packet = struct.pack("<4H", 0, 4, len(data), len(data)) + data
        result = self.call("Execute", struct.pack("<II", 0, len(packet)) + packet + struct.pack("<II", 262144, 0))
        status, error, flags, length = struct.unpack_from("<4I", result)
        assert status == error == flags == 0 and len(result) == 20 + length
        version, flags, size, actual = struct.unpack_from("<4H", result, 16)
        assert version == 0 and flags == 4 and size == actual == length - 8
        data = result[24:24 + size]
        end, = struct.unpack_from("<H", data)
        return data[2:end], list(struct.unpack("<" + "I" * ((size - end) // 4), data[end:]))

    def binaries(self, handle, tags):
        operations = b"\7\0\0" + struct.pack("<3H", 0, 1, len(tags)) + struct.pack("<" + "I" * len(tags), *tags)
        result, _ = self.rops(operations, [handle])
        assert result[:7] == b"\7" + b"\0" * 6, result[:12].hex()
        position, values = 7, []
        for _ in tags:
            length, = struct.unpack_from("<H", result, position)
            position += 2
            values.append(result[position:position + length])
            position += length
        assert position == len(result)
        return values


name, email = jmap("Email/get", {"ids": []})
assert name == "Email/get" and email["accountId"] == fixture["owner"]
path = f'/dav/{fixture["owner"]}/calendars/default/'
propfind = b'<d:propfind xmlns:d="DAV:"><d:prop><d:sync-token/></d:prop></d:propfind>'
status, data, _ = request("PROPFIND", path, propfind, {"Depth": "0", "Content-Type": "application/xml"})
assert status == 207, (status, data[:300])
dav = ET.fromstring(data).find(".//{DAV:}sync-token").text
if mode == "verify":
    assert jmap("Email/changes", {"sinceState": old["jmap"]}) == ["error", {"type": "cannotCalculateChanges"}]
    assert jmap("Email/set", {"ifInState": old["jmap"], "update": {}}) == ["error", {"type": "stateMismatch"}]
    assert jmap("Email/changes", {"sinceState": email["state"]})[0] == "Email/changes"
    report = ('<d:sync-collection xmlns:d="DAV:"><d:sync-token>' + escape(old["dav"]) +
              '</d:sync-token><d:sync-level>1</d:sync-level><d:prop><d:getetag/></d:prop></d:sync-collection>')
    status, data, _ = request("REPORT", path, report.encode(), {"Content-Type": "application/xml"})
    assert status == 403 and ET.fromstring(data).find("{DAV:}valid-sync-token") is not None, (status, data[:400])
if not exchange:
    print(json.dumps({"verified": True} if mode == "verify" else {"jmap": email["state"], "dav": dav}))
    sys.exit(0)
folder = '<m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape><m:FolderIds><t:DistinguishedFolderId Id="inbox"/></m:FolderIds>'
folder_id = ews("GetFolder", folder).find(".//t:FolderId", NS).attrib
sync_request = ('<m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>'
                '<m:SyncFolderId><t:DistinguishedFolderId Id="inbox"/></m:SyncFolderId>')
sync = ews("SyncFolderItems", sync_request + "<m:MaxChangesReturned>512</m:MaxChangesReturned>")
ews_state = sync.find(".//m:SyncState", NS).text
item_id = sync.find(".//t:ItemId", NS).attrib
eas_status, eas_key = folder_sync("0")
assert eas_status == "1" and eas_key
legacy = "/o=solidMailer/ou=Servers/cn=Recipients/cn=" + uuid.UUID(fixture["owner"]).hex
mail = Mapi("/mapi/emsmdb/")
mail.call("Connect", legacy.encode() + b"\0" + struct.pack("<5I", 0, 1252, 1033, 1033, 0))
logon = b"\xfe\0\0\1" + struct.pack("<IIH", 0, 0, len(legacy) + 1) + legacy.encode() + b"\0"
logged, handles = mail.rops(logon, [0xffffffff])
assert len(logged) == 166 and logged[:7] == b"\xfe\0\0\0\0\0\1", logged[:16].hex()
assert uuid.UUID(bytes_le=logged[112:128]) == uuid.UUID(fixture["owner"])
replica = uuid.UUID(bytes_le=logged[130:146])
assert replica == uuid.UUID(fixture["replica"])
defaults = struct.unpack_from("<13Q", logged, 7)
store = handles[0]
assert mail.binaries(store, [0x66380102]) == [b"\1\0" + replica.bytes_le]
opened, handles = mail.rops(b"\2\0\0\1" + struct.pack("<Q", defaults[4]) + b"\0", [store, 0xffffffff])
assert opened[:6] == b"\2\1\0\0\0\0"
folder_keys = mail.binaries(handles[1], [0x0fff0102, 0x65e00102, 0x65e20102, 0x65e30102])
entry = folder_keys[0]
assert entry[4:20] == uuid.UUID(fixture["owner"]).bytes_le and entry[22:38] == replica.bytes_le
for value in folder_keys[1:3]:
    assert len(value) == 22 and value[:16] == replica.bytes_le
assert folder_keys[3][0] == 22 and folder_keys[3][1:17] == replica.bytes_le
mid = int.from_bytes(b"\1\0" + int(fixture["mid"]).to_bytes(6, "big"), "little")
opened, handles = mail.rops(b"\3\0\0\1" + struct.pack("<HQBQ", 0x0fff, defaults[4], 0, mid), [store, 0xffffffff])
assert opened[:6] == b"\3\1\0\0\0\0", opened[:6].hex()
message_keys = mail.binaries(handles[1], [0x0fff0102, 0x65e00102, 0x65e20102, 0x65e30102])
assert message_keys[0][4:20] == uuid.UUID(fixture["owner"]).bytes_le
assert message_keys[0][22:38] == message_keys[0][46:62] == replica.bytes_le
assert message_keys[1][:16] == message_keys[2][:16] == replica.bytes_le
book = Mapi("/mapi/nspi/")
bound = book.call("Bind", struct.pack("<IBI", 0, 0, 0))
book_guid = str(uuid.UUID(bytes_le=bound[8:24]))
book.call("Unbind", b"\0" * 8)
mail.call("Disconnect", b"\0" * 4)
if mode == "verify":
    assert replica != uuid.UUID(old["replica"]) and book_guid != old["book_guid"]
    assert entry.hex() != old["entry"] and message_keys[0].hex() != old["message_entry"]
    assert folder_id["Id"] == old["folder"]["Id"] and folder_id["ChangeKey"] != old["folder"]["ChangeKey"]
    assert item_id["Id"] == old["item"]["Id"] and item_id["ChangeKey"] != old["item"]["ChangeKey"]
    ews("SyncFolderItems", sync_request + '<m:SyncState>' + old["ews"] + '</m:SyncState>', "ErrorInvalidSyncStateData")
    def identifier(value, tag):
        return f'<t:{tag} Id={quoteattr(value["Id"])} ChangeKey={quoteattr(value["ChangeKey"])}/>'
    ews("UpdateItem", '<m:ItemChanges><t:ItemChange>' + identifier(old["item"], "ItemId") +
        '<t:Updates><t:SetItemField><t:FieldURI FieldURI="message:IsRead"/><t:Message><t:IsRead>true</t:IsRead>'
        '</t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges>',
        "ErrorIrresolvableConflict", 'ConflictResolution="NeverOverwrite" MessageDisposition="SaveOnly"')
    assert folder_sync(old["eas"])[0] == "9"
    print(json.dumps({"verified": True}))
else:
    print(json.dumps({"jmap": email["state"], "dav": dav, "ews": ews_state, "folder": folder_id,
                      "item": item_id, "eas": eas_key, "replica": str(replica), "book_guid": book_guid,
                      "entry": entry.hex(), "message_entry": message_keys[0].hex()}))

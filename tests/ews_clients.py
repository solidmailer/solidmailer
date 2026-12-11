"""EWS SOAP and JMAP cross-protocol checks over a real TLS connection."""
import base64
from email.message import EmailMessage
from email.policy import SMTP
import http.client
import json
from xml.sax.saxutils import escape, quoteattr
import xml.etree.ElementTree as ET

S = "http://schemas.xmlsoap.org/soap/envelope/"
M = "http://schemas.microsoft.com/exchange/services/2006/messages"
T = "http://schemas.microsoft.com/exchange/services/2006/types"
NS = {"s": S, "m": M, "t": T}


def run(port, fixture, tls):
    connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
    authorization = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()
    alice = "Basic " + base64.b64encode(b"alice@example.test:correct alice password").decode()

    def request(method, path, body, auth=authorization, content_type="text/xml"):
        connection.request(method, path, body, {"Authorization": auth, "Content-Type": content_type})
        response = connection.getresponse()
        status, data = response.status, response.read()
        assert status == 200, (status, data[:500])
        return data

    def soap(op, content, attributes="", auth=authorization, error=None):
        body = f'<s:Envelope xmlns:s="{S}" xmlns:m="{M}" xmlns:t="{T}"><s:Body><m:{op} {attributes}>{content}</m:{op}></s:Body></s:Envelope>'.encode()
        root = ET.fromstring(request("POST", "/EWS/Exchange.asmx", body, auth))
        codes = [node.text for node in root.findall(".//m:ResponseCode", NS)]
        assert codes == [error or "NoError"], (op, codes, ET.tostring(root)[:500])
        return root

    def identifier(node):
        return f'<t:ItemId Id={quoteattr(node.attrib["Id"])} ChangeKey={quoteattr(node.attrib["ChangeKey"])}/>'

    def jmap(name, args, auth=authorization):
        args["accountId"] = fixture["owner"]
        body = json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [[name, args, "c"]]}).encode()
        value = json.loads(request("POST", "/jmap", body, auth, "application/json"))["methodResponses"][0]
        assert value[0] == name, value
        return value[1]

    shape = '<m:ItemShape><t:BaseShape>AllProperties</t:BaseShape><t:IncludeMimeContent>true</t:IncludeMimeContent><t:AdditionalProperties><t:FieldURI FieldURI="item:Attachments"/><t:FieldURI FieldURI="item:MimeContent"/></t:AdditionalProperties></m:ItemShape>'
    folder_shape = '<m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape>'
    def synchronize(folder, state=None, maximum=512):
        content = '<m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape><m:SyncFolderId>' + folder + '</m:SyncFolderId>'
        if state is not None:
            content += '<m:SyncState>' + escape(state) + '</m:SyncState>'
        content += f'<m:MaxChangesReturned>{maximum}</m:MaxChangesReturned>'
        result = soap("SyncFolderItems", content)
        return result, result.find(".//m:SyncState", NS).text

    drafts = '<t:DistinguishedFolderId Id="drafts"/>'
    _, draft_state = synchronize(drafts)
    hierarchy = soap("SyncFolderHierarchy", folder_shape)
    hierarchy_state = hierarchy.find(".//m:SyncState", NS).text
    assert hierarchy.find(".//t:CalendarFolder", NS) is not None
    assert hierarchy.find(".//t:ContactsFolder", NS) is not None
    shallow = soap("FindFolder", folder_shape + '<m:ParentFolderIds><t:DistinguishedFolderId Id="msgfolderroot"/></m:ParentFolderIds>')
    assert shallow.find(".//t:CalendarFolder", NS) is not None
    assert shallow.find(".//t:ContactsFolder", NS) is not None
    result = soap("GetFolder", folder_shape + '<m:FolderIds><t:DistinguishedFolderId Id="inbox"/></m:FolderIds>')
    assert result.find(".//t:DisplayName", NS).text == "INBOX"
    inbox_id = result.find(".//t:FolderId", NS).attrib["Id"]
    result = soap("CreateFolder", '<m:ParentFolderId><t:DistinguishedFolderId Id="inbox"/></m:ParentFolderId><m:Folders><t:Folder><t:DisplayName>EWS &amp; folder</t:DisplayName></t:Folder></m:Folders>')
    folder_id = result.find(".//t:FolderId", NS)
    old_key = folder_id.attrib["ChangeKey"]
    update = '<m:FolderChanges><t:FolderChange><t:FolderId Id=' + quoteattr(folder_id.attrib["Id"]) + ' ChangeKey=' + quoteattr(old_key) + '/><t:Updates><t:SetFolderField><t:FieldURI FieldURI="folder:DisplayName"/><t:Folder><t:DisplayName>Renamed</t:DisplayName></t:Folder></t:SetFolderField></t:Updates></t:FolderChange></m:FolderChanges>'
    result = soap("UpdateFolder", update)
    folder_id = result.find(".//t:FolderId", NS)
    soap("UpdateFolder", update, error="ErrorIrresolvableConflict")
    result = soap("FindFolder", folder_shape + '<m:ParentFolderIds><t:DistinguishedFolderId Id="msgfolderroot"/></m:ParentFolderIds>', 'Traversal="Deep"')
    assert "Renamed" in [node.text for node in result.findall(".//t:DisplayName", NS)]
    hierarchy = soap("SyncFolderHierarchy", folder_shape + '<m:SyncState>' + escape(hierarchy_state) + '</m:SyncState>')
    assert hierarchy.find(".//t:Create/t:Folder/t:FolderId", NS).attrib["Id"] == folder_id.attrib["Id"]

    attachment = b"binary\x00\xff\r\n.payload\r\n"
    message = EmailMessage(policy=SMTP)
    message["From"], message["To"], message["Bcc"] = fixture["email"], "alice@example.test", fixture["email"]
    message["Subject"], message["Message-ID"] = "EWS original", "<ews-one@example.test>"
    message.set_content("Original plain body.")
    message.add_attachment(attachment, maintype="application", subtype="octet-stream", filename="evidence.bin")
    content = '<m:Items><t:Message><t:MimeContent CharacterSet="UTF-8">' + base64.b64encode(message.as_bytes()).decode() + '</t:MimeContent></t:Message></m:Items>'
    result = soap("CreateItem", content, 'MessageDisposition="SaveOnly"')
    item = result.find(".//t:ItemId", NS)
    public_id, old_change = item.attrib["Id"], item.attrib["ChangeKey"]
    synchronized, draft_state = synchronize(drafts, draft_state)
    assert synchronized.find(".//t:Create/t:Message/t:ItemId", NS).attrib["Id"] == public_id
    wrong_scope = '<m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape><m:SyncFolderId><t:DistinguishedFolderId Id="inbox"/></m:SyncFolderId><m:SyncState>' + escape(draft_state) + '</m:SyncState><m:MaxChangesReturned>10</m:MaxChangesReturned>'
    soap("SyncFolderItems", wrong_scope, error="ErrorInvalidSyncStateData")
    before = jmap("Email/query", {})["ids"]
    assert len(before) == 1
    result = soap("GetItem", shape + '<m:ItemIds>' + identifier(item) + '</m:ItemIds>')
    assert result.find(".//t:Subject", NS).text == "EWS original"
    assert "Original plain body." in result.find(".//t:Body", NS).text
    attachment_id = result.find(".//t:AttachmentId", NS).attrib["Id"]
    result = soap("GetAttachment", '<m:AttachmentIds><t:AttachmentId Id=' + quoteattr(attachment_id) + '/></m:AttachmentIds>')
    assert base64.b64decode(result.find(".//t:Content", NS).text) == attachment
    soap("GetItem", shape + '<m:ItemIds>' + identifier(item) + '</m:ItemIds>', auth=alice, error="ErrorItemNotFound")
    soap("GetAttachment", '<m:AttachmentIds><t:AttachmentId Id=' + quoteattr(attachment_id) + '/></m:AttachmentIds>', auth=alice, error="ErrorItemNotFound")
    change = '<m:ItemChanges><t:ItemChange>' + identifier(item) + '<t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Subject"/><t:Message><t:Subject>EWS changed &amp; saved</t:Subject></t:Message></t:SetItemField><t:SetItemField><t:FieldURI FieldURI="item:Body"/><t:Message><t:Body BodyType="Text">Updated body.</t:Body></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges>'
    result = soap("UpdateItem", change, 'ConflictResolution="AutoResolve" MessageDisposition="SaveOnly"')
    item = result.find(".//t:ItemId", NS)
    assert item.attrib["Id"] == public_id and item.attrib["ChangeKey"] != old_change
    synchronized, draft_state = synchronize(drafts, draft_state)
    assert synchronized.find(".//t:Update/t:Message/t:ItemId", NS).attrib["Id"] == public_id
    soap("UpdateItem", change, 'ConflictResolution="AutoResolve"', error="ErrorIrresolvableConflict")
    after = jmap("Email/query", {})["ids"]
    assert len(after) == 1 and after != before, "native immutable Email must be replaced on MIME edit"
    value = jmap("Email/get", {"ids": after, "properties": ["subject", "attachments", "bodyValues", "textBody"], "fetchAllBodyValues": True})["list"][0]
    assert value["subject"] == "EWS changed & saved"
    assert len(value["attachments"]) == 1
    result = soap("GetItem", shape + '<m:ItemIds>' + identifier(item) + '</m:ItemIds>')
    attachment_id = result.find(".//t:AttachmentId", NS).attrib["Id"]
    result = soap("GetAttachment", '<m:AttachmentIds><t:AttachmentId Id=' + quoteattr(attachment_id) + '/></m:AttachmentIds>')
    assert base64.b64decode(result.find(".//t:Content", NS).text) == attachment
    # Sending consumes the draft and delivers an independently owned MIME blob.
    soap("SendItem", '<m:ItemIds>' + identifier(item) + '</m:ItemIds>', 'SaveItemToFolder="true"')
    synchronized, draft_state = synchronize(drafts, draft_state)
    assert synchronized.find(".//t:Delete/t:ItemId", NS).attrib["Id"] == public_id
    soap("GetItem", shape + '<m:ItemIds>' + identifier(item) + '</m:ItemIds>', error="ErrorItemNotFound")
    received = soap("FindItem", '<m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape><m:ParentFolderIds><t:DistinguishedFolderId Id="inbox"/></m:ParentFolderIds>', auth=alice)
    delivered = received.find(".//t:ItemId", NS)
    received = soap("GetItem", shape + '<m:ItemIds>' + identifier(delivered) + '</m:ItemIds>', auth=alice)
    raw = base64.b64decode(received.find(".//t:MimeContent", NS).text)
    assert b"DKIM-Signature:" in raw and b"\r\nBcc:" not in raw
    assert "Updated body." in received.find(".//t:Body", NS).text
    read = '<m:ItemChanges><t:ItemChange>' + identifier(delivered) + '<t:Updates><t:SetItemField><t:FieldURI FieldURI="message:IsRead"/><t:Message><t:IsRead>true</t:IsRead></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges>'
    result = soap("UpdateItem", read, 'ConflictResolution="AutoResolve"', auth=alice)
    delivered = result.find(".//t:ItemId", NS)
    result = soap("GetItem", shape + '<m:ItemIds>' + identifier(delivered) + '</m:ItemIds>', auth=alice)
    assert result.find(".//t:IsRead", NS).text == "true"
    completed = '<m:ItemChanges><t:ItemChange>' + identifier(delivered) + '<t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Flag"/><t:Message><t:Flag><t:FlagStatus>Complete</t:FlagStatus></t:Flag></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges>'
    result = soap("UpdateItem", completed, 'ConflictResolution="AutoResolve"', auth=alice)
    delivered = result.find(".//t:ItemId", NS)
    result = soap("GetItem", shape + '<m:ItemIds>' + identifier(delivered) + '</m:ItemIds>', auth=alice)
    assert result.find(".//t:FlagStatus", NS).text == "Complete"
    soap("DeleteItem", '<m:ItemIds>' + identifier(delivered) + '</m:ItemIds>', 'DeleteType="SoftDelete"', auth=alice, error="ErrorInvalidRequest")
    soap("GetItem", shape + '<m:ItemIds>' + identifier(delivered) + '</m:ItemIds>', auth=alice)
    # Copy/move remain owned and preserve binary attachments.
    result = soap("CopyItem", '<m:ToFolderId><t:FolderId Id=' + quoteattr(folder_id.attrib["Id"]) + '/></m:ToFolderId><m:ItemIds>' + identifier(jmap_item(soap, shape)) + '</m:ItemIds>')
    copied = result.find(".//t:ItemId", NS)
    copied_source_id = copied.attrib["Id"]
    native_folders = jmap("Mailbox/get", {})["list"]
    native_source_folder = next(row["id"] for row in native_folders if row["name"] == "Renamed")
    all_mail = jmap("Email/get", {"ids": jmap("Email/query", {})["ids"], "properties": ["mailboxIds"]})["list"]
    native_copy = next(row["id"] for row in all_mail if native_source_folder in row["mailboxIds"])
    native_label = jmap("Mailbox/set", {"create": {"retained": {"name": "Retained EWS label"}}})["created"]["retained"]["id"]
    assert native_copy in jmap("Email/set", {"update": {native_copy: {"mailboxIds/" + native_label: True}}})["updated"]
    copied = soap("GetItem", shape + '<m:ItemIds>' + identifier(copied) + '</m:ItemIds>').find(".//t:ItemId", NS)
    hierarchy = soap("FindFolder", folder_shape + '<m:ParentFolderIds><t:DistinguishedFolderId Id="msgfolderroot"/></m:ParentFolderIds>', 'Traversal="Deep"')
    retained_folder = next(row.find("t:FolderId", NS).attrib["Id"] for row in hierarchy.findall(".//t:Folder", NS) if row.find("t:DisplayName", NS).text == "Retained EWS label")
    other_view = soap("FindItem", '<m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape><m:ParentFolderIds><t:FolderId Id=' + quoteattr(retained_folder) + '/></m:ParentFolderIds>')
    assert other_view.find(".//t:ParentFolderId", NS).attrib["Id"] == retained_folder
    other_view = other_view.find(".//t:ItemId", NS)
    assert other_view.attrib["Id"] != copied_source_id
    _, moved_from = synchronize('<t:FolderId Id=' + quoteattr(folder_id.attrib["Id"]) + '/>')
    result = soap("MoveItem", '<m:ToFolderId><t:DistinguishedFolderId Id="archive"/></m:ToFolderId><m:ItemIds>' + identifier(copied) + '</m:ItemIds>')
    copied = result.find(".//t:ItemId", NS)
    assert copied.attrib["Id"] != copied_source_id, "EWS ids must identify a folder view"
    removed, moved_from = synchronize('<t:FolderId Id=' + quoteattr(folder_id.attrib["Id"]) + '/>', moved_from)
    assert removed.find(".//t:Delete/t:ItemId", NS).attrib["Id"] == copied_source_id
    soap("GetItem", shape + '<m:ItemIds><t:ItemId Id=' + quoteattr(copied_source_id) + '/></m:ItemIds>', error="ErrorItemNotFound")
    retained = soap("GetItem", shape + '<m:ItemIds>' + identifier(other_view) + '</m:ItemIds>')
    assert retained.find(".//t:ParentFolderId", NS).attrib["Id"] == retained_folder
    soap("DeleteItem", '<m:ItemIds>' + identifier(copied) + '</m:ItemIds>', 'DeleteType="HardDelete"')
    soap("GetItem", shape + '<m:ItemIds>' + identifier(copied) + '</m:ItemIds>', error="ErrorItemNotFound")
    retained = soap("GetItem", shape + '<m:ItemIds>' + identifier(other_view) + '</m:ItemIds>')
    assert retained.find(".//t:ParentFolderId", NS).attrib["Id"] == retained_folder
    assert jmap("Email/get", {"ids": [native_copy], "properties": ["mailboxIds"]})["list"][0]["mailboxIds"] == {native_label: True}
    other_view = retained.find(".//t:ItemId", NS)
    soap("DeleteItem", '<m:ItemIds>' + identifier(other_view) + '</m:ItemIds>', 'DeleteType="HardDelete"')
    soap("DeleteFolder", '<m:FolderIds><t:FolderId Id=' + quoteattr(retained_folder) + '/></m:FolderIds>', 'DeleteType="HardDelete"')
    soap("DeleteFolder", '<m:FolderIds><t:FolderId Id=' + quoteattr(folder_id.attrib["Id"]) + '/></m:FolderIds>', 'DeleteType="HardDelete"')
    soap("GetFolder", folder_shape + '<m:FolderIds><t:FolderId Id=' + quoteattr(inbox_id) + '/></m:FolderIds>', auth=alice, error="ErrorItemNotFound")
    connection.close()
    print("Independent EWS SOAP folder, draft replacement, native JMAP parity, attachment, isolation, send, move and copy checks passed.")


def jmap_item(soap, shape):
    result = soap("FindItem", '<m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape><m:ParentFolderIds><t:DistinguishedFolderId Id="sentitems"/></m:ParentFolderIds>')
    return result.find(".//t:ItemId", NS)

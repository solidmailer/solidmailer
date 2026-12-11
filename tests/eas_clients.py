"""Independent pyactivesync checks against the native HTTPS endpoint."""
import base64
from email.message import EmailMessage
from email import message_from_bytes
import http.client
import json
import uuid
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

import pyactivesync
import pyactivesync._http
from pyactivesync import BodyType, Client, EmailChange, FolderType, StatusError
from pyactivesync._wbxml import WBXMLReader, WBXMLWriter, find, text_of, wtag
import urllib3


def run(port, fixture, tls):
    # This upstream client's transport fixes its header to 16.1. Select the
    # server's advertised 14.1 dialect; its independent codec and commands remain.
    pyactivesync._http._EAS_PROTOCOL_VERSION = "14.1"
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    server = f"127.0.0.1:{port}"
    subject = "EAS native café " + uuid.uuid4().hex

    def api(email, password, path, value=None):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        auth = "Basic " + base64.b64encode((email + ":" + password).encode()).decode()
        connection.request("POST" if value is not None else "GET", path,
                           None if value is None else json.dumps(value).encode(),
                           {"Authorization": auth, "Content-Type": "application/json"})
        response = connection.getresponse()
        data, status = response.read(), response.status
        connection.close()
        assert status == 200, (status, data[:300])
        return data

    def jmap(email, password, name, args):
        session = json.loads(api(email, password, "/jmap/session"))
        account = session["primaryAccounts"]["urn:ietf:params:jmap:mail"]
        args["accountId"] = account
        value = json.loads(api(email, password, "/jmap", {"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [[name, args, "c"]]}))["methodResponses"][0]
        assert value[0] == name, value
        return account, value[1]

    def collect(client, folder, key):
        added = []
        for _ in range(100):
            result = client.sync_folder(folder, key, window_size=1)
            key = result.sync_key
            added.extend(result.added)
            if not result.more_available:
                return key, added
        raise AssertionError("Sync did not finish paging")

    with Client(server, fixture["email"], fixture["password"], device_id="solidmailerclientone", verify_ssl=False) as admin:
        folders = admin.list_folders()
        inbox = next(folder.id for folder in folders if folder.type == FolderType.INBOX)
        sent = next(folder.id for folder in folders if folder.type == FolderType.SENT_ITEMS)
        assert any(folder.type == FolderType.CALENDAR for folder in folders)
        assert any(folder.type == FolderType.CONTACTS for folder in folders)
        bootstrap = admin.sync_folder(inbox)
        assert bootstrap.sync_key != "0" and not bootstrap.added
        assert admin.get_item_estimate(inbox, bootstrap.sync_key) >= 0
        key, _ = collect(admin, inbox, bootstrap.sync_key)
        assert len(key) <= 64
        message = EmailMessage()
        message["From"], message["To"], message["Bcc"] = "forged@unowned.test", "alice@example.test", fixture["email"]
        message["Sender"] = "other@unowned.test"
        message["Subject"], message["Message-ID"] = subject, f"<{uuid.uuid4().hex}@example.test>"
        message.set_content("Durable ActiveSync body café.")
        message.add_attachment(b"attachment\x00\xff\r\n", maintype="application", subtype="octet-stream", filename="eas.bin")
        client_id = uuid.uuid4().hex
        admin.send_mail(message, client_id=client_id)
        admin.send_mail(message, client_id=client_id)
        key, added = collect(admin, inbox, key)
        ours = [item for item in added if item.fields.get("Email.Subject") == subject]
        assert len(ours) == 1, [(item.server_id, item.fields) for item in added]
        assert "Durable ActiveSync body café." in str(ours[0].fields)
        fetched = admin.fetch_item(inbox, ours[0].server_id, body_type=BodyType.MIME)
        assert b"DKIM-Signature:" in fetched.bodies[0].data
        sent_mime = message_from_bytes(fetched.bodies[0].data)
        assert sent_mime["From"] == fixture["email"] and sent_mime["Sender"] is None
        assert len(fetched.attachments) == 1
        assert admin.fetch_attachment(fetched.attachments[0].file_reference) == b"attachment\x00\xff\r\n"
        # AllOrNone must suppress a body that exceeds its requested limit.
        writer = WBXMLWriter()
        writer.tag("ItemOperations", "ItemOperations", children=[wtag("ItemOperations", "Fetch", children=[
            wtag("ItemOperations", "Store", text="Mailbox"),
            wtag("AirSync", "CollectionId", text=inbox),
            wtag("AirSync", "ServerId", text=ours[0].server_id),
            wtag("ItemOperations", "Options", children=[wtag("AirSyncBase", "BodyPreference", children=[
                wtag("AirSyncBase", "Type", text="4"),
                wtag("AirSyncBase", "TruncationSize", text="10"),
                wtag("AirSyncBase", "AllOrNone", text="1")])])])])
        truncated = WBXMLReader(admin._post("ItemOperations", writer.render(), idempotent=True)).parse()
        assert text_of(find(truncated, "AirSyncBase.Truncated")) == "1"
        assert not text_of(find(truncated, "AirSyncBase.Data"))
        _, native = jmap(fixture["email"], fixture["password"], "Email/query", {"filter": {"subject": subject}})
        assert len(native["ids"]) == 2, "one Inbox delivery and one Sent copy; retry must not duplicate either"
        # A move removes only the source membership; deleting its new folder
        # must preserve the same Email under an independently assigned label.
        _, boxes = jmap(fixture["email"], fixture["password"], "Mailbox/get", {})
        native_inbox = next(box["id"] for box in boxes["list"] if box.get("role") == "inbox")
        _, mail = jmap(fixture["email"], fixture["password"], "Email/get", {"ids": native["ids"], "properties": ["mailboxIds"]})
        original = next(item["id"] for item in mail["list"] if native_inbox in item["mailboxIds"])
        _, label = jmap(fixture["email"], fixture["password"], "Mailbox/set", {"create": {"label": {"name": "Retained EAS label"}}})
        label = label["created"]["label"]["id"]
        _, updated = jmap(fixture["email"], fixture["password"], "Email/set", {"update": {original: {"mailboxIds/" + label: True}}})
        assert original in updated["updated"], updated
        # The independent library's enum has incorrect user-folder numbers;
        # supply Microsoft's actual user mail-folder type (12) explicitly.
        parent = admin.create_folder("ActiveSync folder operations", type=12)
        child = admin.create_folder("Child", parent_id=parent.id, type=12)
        moved_id = admin.move_item(ours[0].server_id, inbox, child.id)
        assert moved_id
        _, after_move = jmap(fixture["email"], fixture["password"], "Email/get", {"ids": [original], "properties": ["mailboxIds"]})
        memberships = after_move["list"][0]["mailboxIds"]
        assert native_inbox not in memberships and label in memberships and len(memberships) == 2
        admin.update_folder(parent.id, "Renamed ActiveSync parent")
        admin.delete_folder(parent.id)
        _, retained = jmap(fixture["email"], fixture["password"], "Email/get", {"ids": [original], "properties": ["mailboxIds"]})
        assert retained["list"][0]["mailboxIds"] == {label: True}
        try:
            admin.delete_folder(inbox)
            raise AssertionError("ActiveSync deleted a default folder")
        except StatusError as error:
            assert error.code == "3", error
        retry = EmailMessage()
        retry["To"], retry["Bcc"] = "alice@example.test", fixture["email"]
        retry["Subject"] = "Concurrent ActiveSync retry " + uuid.uuid4().hex
        retry["Message-ID"] = f"<{uuid.uuid4().hex}@example.test>"
        retry.set_content("Send this one time when requests arrive together.")
        retry_id = uuid.uuid4().hex
        with ExitStack() as retries:
            clients = [retries.enter_context(Client(server, fixture["email"], fixture["password"], device_id="solidmailerconcurrentretry", verify_ssl=False)) for _ in range(2)]
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(client.send_mail, retry, client_id=retry_id) for client in clients]
                for future in futures:
                    future.result(timeout=30)
            _, once = jmap(fixture["email"], fixture["password"], "Email/query", {"filter": {"subject": retry["Subject"]}})
            assert len(once["ids"]) == 2, "concurrent retries created duplicate delivery or Sent copies"
            retry.replace_header("Subject", "Changed payload for a reused ClientId")
            try:
                clients[0].send_mail(retry, client_id=retry_id)
                raise AssertionError("SendMail accepted a reused ClientId with different content")
            except StatusError as error:
                assert error.code == "120", error
        with Client(server, fixture["email"], fixture["password"], device_id="solidmailerclienttwo", verify_ssl=False) as second:
            try:
                second.sync_folder(inbox, key)
                raise AssertionError("another device accepted a foreign SyncKey")
            except StatusError as error:
                assert error.code == "3", error
        try:
            admin.sync_folder(sent, key)
            raise AssertionError("another folder accepted a foreign SyncKey")
        except StatusError as error:
            assert error.code == "3", error
        # Waiting push requests must release the HTTP request concurrency slots.
        with ExitStack() as stack:
            watchers = [stack.enter_context(Client(server, fixture["email"], fixture["password"], device_id=f"solidmailerwatch{index}", verify_ssl=False)) for index in range(8)]
            for watcher in watchers:
                watcher.list_folders()
                collect(watcher, inbox, watcher.sync_folder(inbox).sync_key)
            with ThreadPoolExecutor(max_workers=8) as pool:
                pending = []
                for watcher in watchers:
                    pending.append(pool.submit(watcher.ping, [inbox], heartbeat=5, timeout=9))
                    time.sleep(0.1)
                time.sleep(0.3)
                started = time.monotonic()
                api(fixture["email"], fixture["password"], "/api/status")
                assert time.monotonic() - started < 2, "waiting Ping requests blocked management traffic"
                for future in pending:
                    result = future.result(timeout=10)
                    assert result.status == "1", result
            with ThreadPoolExecutor(max_workers=1) as pool:
                pushed = pool.submit(watchers[0].ping, [inbox], heartbeat=10, timeout=15)
                time.sleep(0.2)
                with Client(server, fixture["email"], fixture["password"], device_id="solidmailerpushsender", verify_ssl=False) as sender:
                    push = EmailMessage()
                    # SendMail supplies From when the client omits it.
                    push["To"], push["Subject"] = fixture["email"], "ActiveSync push wake"
                    push.set_content("Wake the waiting device.")
                    sender.send_mail(push)
                result = pushed.result(timeout=10)
                assert result.status == "2" and inbox in result.changed_folder_ids, result
    with Client(server, "alice@example.test", "correct alice password", device_id="solidmailerrecipient", verify_ssl=False) as alice:
        inbox = next(folder.id for folder in alice.list_folders() if folder.type == FolderType.INBOX)
        key, items = collect(alice, inbox, alice.sync_folder(inbox).sync_key)
        item = next(item for item in items if item.fields.get("Email.Subject") == subject)
        changed = alice.apply_email_changes(inbox, key, [EmailChange(item.server_id, read=True, flagged=True)])
        assert changed.statuses[item.server_id] == "1", changed.statuses
        key = changed.sync_key
        followed = alice.fetch_item(inbox, item.server_id)
        assert followed.fields["Email.FlagType"] == "Flag for follow up"
        assert followed.fields["Tasks.UtcStartDate"] and followed.fields["Tasks.UtcDueDate"]
        # EWS must expose the same follow-up dates, rather than losing metadata
        # when one native client updates a flag set by another protocol.
        types = "http://schemas.microsoft.com/exchange/services/2006/types"
        messages = "http://schemas.microsoft.com/exchange/services/2006/messages"
        request = (f'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="{types}" xmlns:m="{messages}">'
                   '<s:Body><m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape><t:AdditionalProperties>'
                   '<t:FieldURI FieldURI="item:Flag"/></t:AdditionalProperties></m:ItemShape><m:ItemIds>'
                   f'<t:ItemId Id="{item.server_id}"/></m:ItemIds></m:GetItem></s:Body></s:Envelope>')
        exchange = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        exchange.request("POST", "/EWS/Exchange.asmx", request.encode(), {
            "Authorization": "Basic " + base64.b64encode(b"alice@example.test:correct alice password").decode(),
            "Content-Type": "text/xml"})
        response = exchange.getresponse()
        document = ET.fromstring(response.read())
        assert response.status == 200 and document.find(f".//{{{messages}}}ResponseCode").text == "NoError"
        assert document.find(f".//{{{types}}}Flag/{{{types}}}DueDate").text == followed.fields["Tasks.UtcDueDate"]
        exchange.close()
        key, _ = collect(alice, inbox, key)
        dates = '<t:Flag><t:FlagStatus>Flagged</t:FlagStatus><t:StartDate>2027-01-02T10:00:00Z</t:StartDate><t:DueDate>2027-01-03T10:00:00Z</t:DueDate></t:Flag>'
        request = (f'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="{types}" xmlns:m="{messages}">'
                   '<s:Body><m:UpdateItem ConflictResolution="AlwaysOverwrite"><m:ItemChanges><t:ItemChange>'
                   f'<t:ItemId Id="{item.server_id}"/><t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Flag"/>'
                   f'<t:Message>{dates}</t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges></m:UpdateItem></s:Body></s:Envelope>')
        exchange = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        exchange.request("POST", "/EWS/Exchange.asmx", request.encode(), {
            "Authorization": "Basic " + base64.b64encode(b"alice@example.test:correct alice password").decode(),
            "Content-Type": "text/xml"})
        response = exchange.getresponse()
        document = ET.fromstring(response.read())
        assert response.status == 200 and document.find(f".//{{{messages}}}ResponseCode").text == "NoError"
        exchange.close()
        metadata_delta = alice.sync_folder(inbox, key)
        assert any(change.server_id == item.server_id and change.fields.get("Tasks.UtcDueDate") == "2027-01-03T10:00:00Z" for change in metadata_delta.changed), "a date-only follow-up update was absent from the shared journal"
        account, queried = jmap("alice@example.test", "correct alice password", "Email/query", {"filter": {"subject": subject}})
        assert len(queried["ids"]) == 1
        _, message = jmap("alice@example.test", "correct alice password", "Email/get", {"ids": queried["ids"], "properties": ["keywords", "blobId"]})
        message = message["list"][0]
        assert message["keywords"]["$seen"] and message["keywords"]["$flagged"]
        raw = api("alice@example.test", "correct alice password", f'/jmap/download/{account}/{message["blobId"]}/eas.eml')
        assert b"DKIM-Signature:" in raw and b"\r\nBcc:" not in raw
    print("Independent pyactivesync provision, folder discovery, paging, send retry, shared JMAP flags, DKIM/Bcc and device-bound cursor checks passed.")

"""Independent JMAP HTTPS client; credentials arrive over stdin, never argv."""
import base64
import concurrent.futures
from email.policy import default as mail_policy
from email.parser import BytesParser
import http.client
import json
import re
import ssl
import sys
import urllib.parse
import uuid

fixture = json.load(sys.stdin)
port = int(sys.argv[1])
owner = fixture["owner"]
CORE = "urn:ietf:params:jmap:core"
MAIL = "urn:ietf:params:jmap:mail"
SUBMISSION = "urn:ietf:params:jmap:submission"
authorization = "Basic " + base64.b64encode(
    ("admin@example.test:" + fixture["password"]).encode()
).decode()
tls = ssl._create_unverified_context()  # Ephemeral test certificate only.


def request(method, path, body=b"", content_type="application/json", authenticated=True):
    client = http.client.HTTPSConnection("127.0.0.1", port, timeout=30, context=tls)
    headers = {"Content-Type": content_type}
    if authenticated:
        headers["Authorization"] = authorization
    client.request(method, path, body, headers)
    response = client.getresponse()
    result = response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
    client.close()
    return result


def api(calls, using=None, **extra):
    status, _, data = request("POST", "/jmap", json.dumps({
        "using": [CORE, MAIL] if using is None else using,
        "methodCalls": calls, **extra,
    }).encode())
    assert status == 200, (status, data)
    return json.loads(data)


def call(name, arguments, using=None):
    response = api([[name, {"accountId": owner, **arguments}, "one"]], using)["methodResponses"]
    assert len(response) == 1 and response[0][0] == name, response
    return response[0][1]


assert request("GET", "/.well-known/jmap", authenticated=False)[0] == 401
status, _, session = request("GET", "/.well-known/jmap")
session = json.loads(session)
assert status == 200 and owner in session["accounts"]
assert session["capabilities"][CORE]["maxObjectsInGet"] >= 16
assert MAIL in session["capabilities"] and SUBMISSION in session["capabilities"]
assert session["primaryAccounts"][MAIL] == owner
assert session["accounts"][owner]["accountCapabilities"][SUBMISSION]["maxDelayedSend"] == 0
assert "{blobId}" in session["downloadUrl"]
assert request("POST", "/jmap", b"{")[0] == 400
assert request("POST", "/jmap", b"[]")[0] == 400
dense = b'{"using":["' + CORE.encode() + b'"],"methodCalls":[["Core/echo",{"dense":[' + b'0,' * 999999 + b'0]},"dense"]]}'
status, _, limited = request("POST", "/jmap", dense)
assert status == 400 and json.loads(limited)["type"].endswith(":limit"), (status, limited[:200])
assert request("GET", "/healthz")[0] == 200
unsupported = request("POST", "/jmap", json.dumps({"using": [CORE, "urn:unsupported"], "methodCalls": []}).encode())
assert unsupported[0] == 400 and json.loads(unsupported[2])["type"].endswith(":unknownCapability")
assert api([["Mailbox/get", {"accountId": owner}, "x"]], [CORE])["methodResponses"][0][1]["type"] == "unknownMethod"
echo = api([
    ["Core/echo", {"items": [{"value": [1, 2]}, {"value": [3]}]}, "a"],
    ["Core/echo", {"#values": {"resultOf": "a", "name": "Core/echo", "path": "/items/*/value"}}, "b"],
    ["Core/echo", {"#values": {"resultOf": "a", "name": "Wrong/method", "path": "/items"}}, "c"],
], [CORE], createdIds={"existing": fixture["message"]})
assert echo["methodResponses"][1][1] == {"values": [1, 2, 3]}
assert echo["methodResponses"][2][1]["type"] == "invalidResultReference"
assert echo["createdIds"] == {"existing": fixture["message"]}
amplified = api([
    ["Core/echo", {"value": "x" * (1024 * 1024)}, "source"],
    ["Core/echo", {"#v" + str(index): {"resultOf": "source", "name": "Core/echo", "path": "/value"} for index in range(32)}, "amplified"],
], [CORE])
assert amplified["methodResponses"][1][0] == "error" and amplified["methodResponses"][1][1]["type"] == "requestTooLarge"

boxes = call("Mailbox/get", {})
inbox = next(box for box in boxes["list"] if box["role"] == "inbox")
assert inbox["totalEmails"] == 2 and inbox["unreadEmails"] == 1, inbox
assert inbox["totalThreads"] == 1 and inbox["unreadThreads"] == 1
assert call("Mailbox/get", {"ids": [inbox["id"]], "properties": ["name"]})["list"] == [{"id": inbox["id"], "name": "INBOX"}]
assert call("Mailbox/get", {"ids": [fixture["foreign_box"]]})["notFound"] == [fixture["foreign_box"]]
assert api([["Mailbox/get", {"accountId": fixture["foreign_owner"]}, "x"]])["methodResponses"][0][1]["type"] == "accountNotFound"

message = call("Email/get", {
    "ids": [fixture["message"], fixture["foreign_message"]],
    "properties": ["blobId", "mailboxIds", "keywords", "subject", "bodyStructure", "bodyValues", "attachments", "textBody", "header:X-Test:all", "header:Subject:asText"],
    "fetchTextBodyValues": True,
})
assert message["notFound"] == [fixture["foreign_message"]]
email = message["list"][0]
assert email["subject"] == "Second subject" and email["header:Subject:asText"] == "Second subject", email
assert email["header:X-Test:all"] == [" first", " second"]
assert email["mailboxIds"] == {inbox["id"]: True} and email["keywords"] == {"$seen": True}
assert len(email["textBody"]) == 1
text_part = email["textBody"][0]
assert re.fullmatch(r"[A-Za-z0-9_-]{1,255}", text_part["blobId"])
assert email["bodyValues"][text_part["partId"]]["value"] == "Hello JMAP.\n"
attachment = email["attachments"][0]
assert attachment["name"] == "tiny.bin" and attachment["size"] == 4
path = f'/jmap/download/{owner}/{attachment["blobId"]}/tiny.bin?type=application%2Foctet-stream'
status, fields, data = request("GET", path)
assert status == 200 and data == b"\x00\x01\x02\xff", (status, data)
assert "sandbox" in fields["content-security-policy"] and "attachment" in fields["content-disposition"]
assert request("GET", f'/jmap/download/{owner}/{fixture["foreign_blob"]}/stolen.eml')[0] == 404
assert request("GET", f'/jmap/download/{fixture["foreign_owner"]}/{email["blobId"]}/stolen.eml')[0] == 404
assert request("GET", f'/jmap/download/{owner}/p_invalid/file')[0] == 404

raw = b"From: test@example.test\r\nTo: admin@example.test\r\nSubject: Uploaded mail\r\n\r\nA temporary message.\r\n"
status, _, uploaded = request("POST", f"/jmap/upload/{owner}", raw, "message/rfc822")
uploaded = json.loads(uploaded)
assert status == 201 and uploaded["size"] == len(raw)
parsed = call("Email/parse", {"blobIds": [uploaded["blobId"], fixture["foreign_blob"]], "properties": ["subject", "blobId"]})
assert parsed["parsed"][uploaded["blobId"]]["subject"] == "Uploaded mail"
assert parsed["notFound"] == [fixture["foreign_blob"]]
copied = call("Blob/copy", {"fromAccountId": owner, "blobIds": [attachment["blobId"], fixture["foreign_blob"]]}, [CORE])
assert copied["notCopied"][fixture["foreign_blob"]]["type"] == "blobNotFound"
assert request("GET", f'/jmap/download/{owner}/{copied["copied"][attachment["blobId"]]}/copy.bin')[2] == b"\x00\x01\x02\xff"

# Paging must report creation before an update of the same object on a later page.
state = f"s1-Email-{owner}-0"
known = set()
pages = 0
while True:
    changed = call("Email/changes", {"sinceState": state, "maxChanges": 1})
    assert not (set(changed["updated"]) - known), changed
    known.update(changed["created"])
    known.difference_update(changed["destroyed"])
    state = changed["newState"]
    pages += 1
    assert pages <= 8
    if not changed["hasMoreChanges"]:
        break
assert known == {fixture["message"], fixture["reply"]}
assert state == message["state"]
threads = call("Thread/get", {})
assert len(threads["list"]) == 1 and threads["list"][0]["emailIds"] == [fixture["message"], fixture["reply"]]
query = call("Email/query", {"filter": {"inMailbox": inbox["id"]}, "calculateTotal": True, "limit": 1})
assert query["total"] == 2 and query["ids"] == [fixture["reply"]] and query["position"] == 0
assert query["canCalculateChanges"] is False
assert call("Email/query", {"filter": {"hasKeyword": "$seen"}})["ids"] == [fixture["message"]]
assert call("Email/query", {"filter": {"notKeyword": "$seen"}})["ids"] == [fixture["reply"]]
assert call("Email/query", {"filter": {"allInThreadHaveKeyword": "$seen"}})["ids"] == []
assert call("Email/query", {"filter": {"someInThreadHaveKeyword": "$seen"}, "collapseThreads": True})["ids"] == [fixture["reply"]]
assert call("Email/query", {"filter": {"noneInThreadHaveKeyword": "$flagged"}, "calculateTotal": True})["total"] == 2
assert call("Email/query", {"filter": {"operator": "AND", "conditions": [{"hasAttachment": True}, {"body": '"hello jmap"'}, {"subject": "second"}]}})["ids"] == [fixture["message"]]
assert call("Email/query", {"filter": {"header": ["X-Test", "second"]}})["ids"] == [fixture["message"]]
assert call("Email/query", {"filter": {"header": ["X-Missing"]}})["ids"] == []
assert call("Email/query", {"filter": {"inMailboxOtherThan": [inbox["id"]]}})["ids"] == []
assert call("Email/query", {"filter": {"inMailbox": fixture["foreign_box"]}})["ids"] == []
assert call("Email/query", {"position": -1})["ids"] == [fixture["message"]]
assert call("Email/query", {"anchor": fixture["message"], "anchorOffset": -1})["ids"] == [fixture["reply"], fixture["message"]]
for collation in ["i;unicode-casemap", "i;ascii-casemap", "i;octet"]:
    assert len(call("Email/query", {"sort": [{"property": "subject", "collation": collation}]})["ids"]) == 2
assert call("Email/query", {"sort": [{"property": "hasKeyword", "keyword": "$seen", "isAscending": False}]})["ids"] == [fixture["message"], fixture["reply"]]
snippet = call("SearchSnippet/get", {"filter": {"text": "jmap"}, "emailIds": [fixture["message"], fixture["foreign_message"]]})
assert snippet["notFound"] == [fixture["foreign_message"]]
assert "<mark>JMAP</mark>" in snippet["list"][0]["preview"] and len(snippet["list"][0]["preview"].encode()) <= 255
assert call("SearchSnippet/get", {"filter": {"subject": "second"}, "emailIds": [fixture["message"]]})["list"][0]["subject"] == "<mark>Second</mark> subject"
assert api([["Email/query", {"accountId": owner, "filter": {"unknown": True}}, "x"]])["methodResponses"][0][1]["type"] == "unsupportedFilter"
assert api([["Email/query", {"accountId": owner, "sort": [{"property": "unknown"}]}, "x"]])["methodResponses"][0][1]["type"] == "unsupportedSort"
assert api([["Email/query", {"accountId": owner, "anchor": fixture["foreign_message"]}, "x"]])["methodResponses"][0][1]["type"] == "anchorNotFound"

# Folder batches permit final-state swaps and reject each invalid object atomically.
made = call("Mailbox/set", {"create": {
    "child": {"name": "Child", "parentId": "#parent"},
    "parent": {"name": "Projects", "sortOrder": 7},
    "other": {"name": "Reports", "isSubscribed": False},
    "invalid": {"name": "unsafe/name"},
}})
assert set(made["created"]) == {"parent", "child", "other"}, made
assert made["notCreated"]["invalid"]["type"] == "invalidProperties"
parent, child, other = (made["created"][key]["id"] for key in ["parent", "child", "other"])
assert call("Mailbox/get", {"ids": [child]})["list"][0]["parentId"] == parent
assert call("Mailbox/query", {"filter": {"parentId": parent}})["ids"] == [child]
assert call("Mailbox/query", {"filter": {"name": "child"}, "filterAsTree": True})["ids"] == []
assert call("Mailbox/query", {"filter": {"hasAnyRole": False}, "sortAsTree": True})["ids"].index(parent) < call("Mailbox/query", {"filter": {"hasAnyRole": False}, "sortAsTree": True})["ids"].index(child)
swapped = call("Mailbox/set", {"ifInState": made["newState"], "update": {parent: {"name": "Reports"}, other: {"name": "Projects"}}})
assert set(swapped["updated"]) == {parent, other} and swapped["notUpdated"] is None, swapped
assert call("Mailbox/get", {"ids": [child]})["list"][0]["parentId"] == parent
old_state = made["newState"]
assert api([["Mailbox/set", {"accountId": owner, "ifInState": old_state, "update": {parent: {"name": "Lost"}}}, "x"]])["methodResponses"][0][1]["type"] == "stateMismatch"
assert call("Mailbox/get", {"ids": [parent]})["list"][0]["name"] == "Reports"
rejected = call("Mailbox/set", {"update": {parent: {"name": "Should roll back", "parentId": child}, other: {"sortOrder": 9}}})
assert rejected["notUpdated"][parent]["type"] == "invalidProperties" and other in rejected["updated"], rejected
assert call("Mailbox/get", {"ids": [parent]})["list"][0]["name"] == "Reports"
assert call("Mailbox/set", {"destroy": [parent]})["notDestroyed"][parent]["type"] == "mailboxHasChild"
assert call("Mailbox/set", {"destroy": [inbox["id"]], "onDestroyRemoveEmails": True})["notDestroyed"][inbox["id"]]["type"] == "forbidden"
assert call("Mailbox/set", {"update": {fixture["foreign_box"]: {"name": "Stolen"}}})["notUpdated"][fixture["foreign_box"]]["type"] == "notFound"
erased = call("Mailbox/set", {"destroy": [parent, child, other]})
assert set(erased["destroyed"]) == {parent, child, other} and erased["notDestroyed"] is None, erased
assert set(call("Mailbox/get", {"ids": [parent, child, other]})["notFound"]) == {parent, child, other}
assert api([["Email/changes", {"accountId": owner, "sinceState": f's1-Email-{fixture["foreign_owner"]}-0'}, "x"]])["methodResponses"][0][1]["type"] == "cannotCalculateChanges"
status, headers, event = request("GET", "/jmap/events?types=Email,Mailbox&closeafter=state")
assert status == 200 and headers["content-type"].startswith("text/event-stream")
event_data = next(line[5:].strip() for line in event.decode().splitlines() if line.startswith("data:"))
changed = json.loads(event_data)
assert changed["@type"] == "StateChange" and changed["changed"][owner]["Email"] == state

parsed = call("Email/parse", {"blobIds": [uploaded["blobId"]], "properties": ["id", "threadId", "mailboxIds", "keywords", "receivedAt"]})
assert parsed["parsed"][uploaded["blobId"]] == {key: None for key in ["id", "threadId", "mailboxIds", "keywords", "receivedAt"]}
archive = next(box for box in boxes["list"] if box["role"] == "archive")["id"]
drafts = next(box for box in boxes["list"] if box["role"] == "drafts")["id"]
imported = call("Email/import", {"emails": {
    "good": {"blobId": uploaded["blobId"], "mailboxIds": {inbox["id"]: True, archive: True}, "keywords": {"$draft": True}, "receivedAt": "2026-01-02T03:04:05Z"},
    "denied": {"blobId": fixture["foreign_blob"], "mailboxIds": {inbox["id"]: True}},
    "foreignFolder": {"blobId": uploaded["blobId"], "mailboxIds": {fixture["foreign_box"]: True}},
}})
assert set(imported["created"]) == {"good"}, imported
assert imported["notCreated"]["denied"]["type"] == "invalidProperties"
assert imported["notCreated"]["foreignFolder"]["type"] == "invalidProperties"
imported_id = imported["created"]["good"]["id"]
restored = call("Email/get", {"ids": [imported_id], "properties": ["receivedAt", "mailboxIds", "keywords"]})["list"][0]
assert restored["receivedAt"] == "2026-01-02T03:04:05Z" and restored["mailboxIds"] == {inbox["id"]: True, archive: True}

missing_blob = str(uuid.uuid4())
created = call("Email/set", {"create": {
    "draft": {
        "mailboxIds": {drafts: True}, "keywords": {"$draft": True},
        "from": [{"name": "Admin 🦀", "email": "admin@example.test"}],
        "to": [{"name": "Recipient", "email": "bob@example.test"}],
        "subject": "A café draft", "header:X-Custom": " exact raw value",
        "textBody": [{"partId": "text", "type": "text/plain"}],
        "bodyValues": {"text": {"value": "Hello <script> and café.\n"}},
        "attachments": [{"blobId": attachment["blobId"], "type": "application/octet-stream", "name": "tiny.bin"}],
    },
    "injection": {"mailboxIds": {drafts: True}, "header:X-Evil": "safe\r\nBcc: attacker@example.test"},
    "ambiguous": {"mailboxIds": {drafts: True}, "subject": "one", "header:Subject:asText": "two"},
    "foreignAttachment": {"mailboxIds": {drafts: True}, "attachments": [
        {"blobId": fixture["foreign_blob"], "type": "message/rfc822"},
        {"blobId": missing_blob, "type": "application/octet-stream"},
    ]},
    "privateAttachment": {"mailboxIds": {drafts: True}, "attachments": [
        {"blobId": "mapi_" + str(uuid.uuid4()), "type": "application/octet-stream"},
    ]},
}})
assert set(created["created"]) == {"draft"}, created
for key in ["injection", "ambiguous"]:
    assert created["notCreated"][key]["type"] == "invalidProperties", created
assert created["notCreated"]["foreignAttachment"]["type"] == "blobNotFound"
assert created["notCreated"]["privateAttachment"]["type"] == "blobNotFound"
assert set(created["notCreated"]["foreignAttachment"]["notFound"]) == {fixture["foreign_blob"], missing_blob}
draft = created["created"]["draft"]
status, _, wire = request("GET", f'/jmap/download/{owner}/{draft["blobId"]}/draft.eml')
assert status == 200 and len(wire) == draft["size"]
mime_message = BytesParser(policy=mail_policy).parsebytes(wire)
assert str(mime_message["subject"]) == "A café draft" and "Admin 🦀" in str(mime_message["from"])
assert mime_message["Message-ID"] and mime_message["Date"]
assert mime_message.get_body(preferencelist=("plain",)).get_content().replace("\r\n", "\n") == "Hello <script> and café.\n"
assert next(mime_message.iter_attachments()).get_payload(decode=True) == b"\x00\x01\x02\xff"
safe_snippet = call("SearchSnippet/get", {"filter": {"body": "<script> café"}, "emailIds": [draft["id"]]})["list"][0]["preview"]
assert "<mark>&lt;script&gt;</mark>" in safe_snippet and "<mark>café</mark>" in safe_snippet and "<script>" not in safe_snippet
assert call("Email/get", {"ids": [draft["id"]], "properties": ["header:X-Custom"]})["list"][0]["header:X-Custom"] == " exact raw value"
draft_box = call("Mailbox/get", {"ids": [drafts]})["list"][0]
assert draft_box["totalEmails"] == 1 and draft_box["unreadEmails"] == 0, draft_box
failed_update = call("Email/set", {"update": {draft["id"]: {"subject": "Modified immutable subject", "keywords/$flagged": True}}})
assert failed_update["notUpdated"][draft["id"]]["type"] == "invalidProperties", failed_update
assert call("Email/get", {"ids": [draft["id"]], "properties": ["keywords", "subject"]})["list"][0]["keywords"] == {"$draft": True}
changed_draft = call("Email/set", {"update": {draft["id"]: {"mailboxIds": {inbox["id"]: True, archive: True}, "keywords/$draft": None, "keywords/$seen": True}}})
assert draft["id"] in changed_draft["updated"], changed_draft
mutated = call("Email/get", {"ids": [draft["id"]], "properties": ["mailboxIds", "keywords", "blobId"]})["list"][0]
assert mutated["mailboxIds"] == {inbox["id"]: True, archive: True} and mutated["keywords"] == {"$seen": True} and mutated["blobId"] == draft["blobId"]
assert call("Mailbox/get", {"ids": [drafts]})["list"][0]["totalEmails"] == 0
assert call("Email/set", {"update": {draft["id"]: {"mailboxIds": {fixture["foreign_box"]: True}, "keywords/$flagged": True}}})["notUpdated"][draft["id"]]["type"] == "invalidProperties"
assert call("Email/get", {"ids": [draft["id"]], "properties": ["keywords"]})["list"][0]["keywords"] == {"$seen": True}

race_state = call("Email/get", {"ids": []})["state"]
def race(keyword):
    return api([["Email/set", {"accountId": owner, "ifInState": race_state, "update": {draft["id"]: {"keywords/" + keyword: True}}}, "race"]])["methodResponses"][0]
with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
    race_results = list(executor.map(race, ["$flagged", "$answered"]))
assert sorted(row[0] for row in race_results) == ["Email/set", "error"], race_results
assert next(row[1] for row in race_results if row[0] == "error")["type"] == "stateMismatch"
assert call("Mailbox/set", {"destroy": [archive]})["notDestroyed"][archive]["type"] == "mailboxHasEmail"
assert call("Mailbox/set", {"destroy": [archive], "onDestroyRemoveEmails": True})["destroyed"] == [archive]
assert call("Email/get", {"ids": [imported_id], "properties": ["mailboxIds"]})["list"][0]["mailboxIds"] == {inbox["id"]: True}
erased = call("Email/set", {"destroy": [draft["id"], imported_id, fixture["foreign_message"]]})
assert set(erased["destroyed"]) == {draft["id"], imported_id}
assert erased["notDestroyed"][fixture["foreign_message"]]["type"] == "notFound"
assert call("Email/get", {"ids": [draft["id"], imported_id]})["list"] == []

identities = call("Identity/get", {}, [CORE, SUBMISSION])
assert {row["email"] for row in identities["list"]} == {"admin@example.test", "postmaster@example.test", "abuse@example.test"}
identity = next(row for row in identities["list"] if row["email"] == "admin@example.test")
assert identity["mayDelete"] is False
assert call("Identity/get", {"ids": [fixture["foreign_identity"]]}, [CORE, SUBMISSION])["notFound"] == [fixture["foreign_identity"]]
updated = call("Identity/set", {"ifInState": identities["state"], "update": {identity["id"]: {
    "name": "Admin 🦀", "textSignature": "Regards,\nAdministrator", "htmlSignature": "<p>Regards, Administrator</p>",
    "bcc": [{"name": None, "email": "CaseSensitive@Remote.EXAMPLE"}],
}}}, [CORE, SUBMISSION])
assert identity["id"] in updated["updated"], updated
preferences = call("Identity/get", {"ids": [identity["id"]]}, [CORE, SUBMISSION])["list"][0]
assert preferences["name"] == "Admin 🦀" and preferences["textSignature"] == "Regards,\nAdministrator"
assert preferences["bcc"] == [{"name": None, "email": "CaseSensitive@remote.example"}]
assert call("Identity/changes", {"sinceState": identities["state"]}, [CORE, SUBMISSION])["updated"] == [identity["id"]]
denied = call("Identity/set", {"update": {identity["id"]: {"email": "attacker@remote.example", "textSignature": "Must roll back"}}, "create": {"foreign": {"email": "attacker@remote.example"}}, "destroy": [identity["id"]]}, [CORE, SUBMISSION])
assert denied["notUpdated"][identity["id"]]["type"] == "invalidProperties"
assert denied["notCreated"]["foreign"]["type"] == "forbiddenFrom"
assert denied["notDestroyed"][identity["id"]]["type"] == "forbidden"
assert call("Identity/get", {"ids": [identity["id"]]}, [CORE, SUBMISSION])["list"][0]["textSignature"] == "Regards,\nAdministrator"
all_using = [CORE, MAIL, SUBMISSION]
def arrival_state():
    status, _, event = request("GET", "/jmap/events?types=EmailDelivery&closeafter=state")
    assert status == 200
    return json.loads(next(line[5:].strip() for line in event.decode().splitlines() if line.startswith("data:")))["changed"][owner]["EmailDelivery"]
arrival_before = arrival_state()
call("Email/set", {"update": {fixture["message"]: {"keywords/$flagged": True}}})
assert arrival_state() == arrival_before
sent_box = next(box for box in boxes["list"] if box["role"] == "sent")["id"]
submission_draft = call("Email/set", {"create": {"outgoing": {
    "mailboxIds": {drafts: True}, "keywords": {"$draft": True},
    "from": [{"email": "admin@example.test", "name": "Admin"}],
    "to": [{"email": "alice@example.test"}],
    "bcc": [{"email": "CaseSensitive@Remote.EXAMPLE"}],
    "subject": "Submission with a private recipient",
    "textBody": [{"partId": "text", "type": "text/plain"}],
    "bodyValues": {"text": {"value": "Atomic JMAP delivery.\n"}},
}}})["created"]["outgoing"]
assert arrival_state() != arrival_before
before_submission = call("EmailSubmission/get", {"ids": []}, all_using)["state"]
submission_result = api([["EmailSubmission/set", {
    "accountId": owner, "ifInState": before_submission,
    "create": {
        "send": {"emailId": submission_draft["id"], "identityId": identity["id"]},
        "foreign": {"emailId": fixture["foreign_message"], "identityId": identity["id"]},
        "foreignIdentity": {"emailId": submission_draft["id"], "identityId": fixture["foreign_identity"]},
        "spoof": {"emailId": submission_draft["id"], "identityId": identity["id"], "envelope": {
            "mailFrom": {"email": "attacker@remote.example"}, "rcptTo": [{"email": "alice@example.test"}],
        }},
        "badRecipient": {"emailId": submission_draft["id"], "identityId": identity["id"], "envelope": {
            "mailFrom": {"email": "admin@example.test"}, "rcptTo": [{"email": "missing@example.test"}],
        }},
        "none": {"emailId": submission_draft["id"], "identityId": identity["id"], "envelope": {
            "mailFrom": {"email": "admin@example.test"}, "rcptTo": [],
        }},
        "unsupportedParameter": {"emailId": submission_draft["id"], "identityId": identity["id"], "envelope": {
            "mailFrom": {"email": "admin@example.test", "parameters": {"HOLDFOR": "60"}},
            "rcptTo": [{"email": "alice@example.test"}],
        }},
    },
    "onSuccessUpdateEmail": {"#send": {"mailboxIds": {sent_box: True}, "keywords/$draft": None, "keywords/$seen": True}},
}, "submit"]], all_using, createdIds={})
responses = submission_result["methodResponses"]
assert [row[0] for row in responses] == ["EmailSubmission/set", "Email/set"], responses
assert [row[2] for row in responses] == ["submit", "submit"]
created_submission = responses[0][1]
assert set(created_submission["created"]) == {"send"}, created_submission
for key in ["foreign", "foreignIdentity"]:
    assert created_submission["notCreated"][key]["type"] == "invalidProperties", created_submission
for key, error_type in [("spoof", "forbiddenMailFrom"), ("badRecipient", "invalidRecipients"), ("none", "noRecipients"), ("unsupportedParameter", "invalidProperties")]:
    assert created_submission["notCreated"][key]["type"] == error_type, created_submission
assert created_submission["notCreated"]["badRecipient"]["invalidRecipients"] == ["missing@example.test"]
submission_id = created_submission["created"]["send"]["id"]
assert submission_result["createdIds"]["send"] == submission_id
assert submission_draft["id"] in responses[1][1]["updated"], responses
assert call("Email/get", {"ids": [submission_draft["id"]], "properties": ["mailboxIds", "keywords"]})["list"][0] == {
    "id": submission_draft["id"], "mailboxIds": {sent_box: True}, "keywords": {"$seen": True},
}
record = call("EmailSubmission/get", {"ids": [submission_id, fixture["foreign_message"]]}, all_using)
assert record["notFound"] == [fixture["foreign_message"]]
record = record["list"][0]
assert record["emailId"] == submission_draft["id"] and record["identityId"] == identity["id"] and record["undoStatus"] == "final"
assert record["deliveryStatus"]["alice@example.test"]["delivered"] == "yes"
assert record["deliveryStatus"]["CaseSensitive@remote.example"]["delivered"] == "queued"
assert record["dsnBlobIds"] == [] and record["mdnBlobIds"] == []
changed = call("EmailSubmission/changes", {"sinceState": before_submission}, all_using)
assert changed["created"] == [submission_id] and changed["newState"] == created_submission["newState"]
query = call("EmailSubmission/query", {"filter": {"identityIds": [identity["id"]], "emailIds": [submission_draft["id"]], "undoStatus": "final"}, "sort": [{"property": "sentAt"}], "calculateTotal": True}, all_using)
assert query["ids"] == [submission_id] and query["total"] == 1 and query["canCalculateChanges"] is False, query
assert call("EmailSubmission/query", {"filter": {"operator": "NOT", "conditions": [{"threadIds": [record["threadId"]]}]}}, all_using)["ids"] == []
assert call("EmailSubmission/query", {"anchor": submission_id, "position": 99}, all_using)["ids"] == [submission_id]
assert call("EmailSubmission/set", {"update": {submission_id: {"undoStatus": "canceled"}}}, all_using)["notUpdated"][submission_id]["type"] == "cannotUnsend"
assert api([["EmailSubmission/set", {"accountId": owner, "ifInState": before_submission, "create": {"stale": {"emailId": submission_draft["id"], "identityId": identity["id"]}}}, "stale"]], all_using)["methodResponses"][0][1]["type"] == "stateMismatch"
assert call("Email/set", {"destroy": [submission_draft["id"]]})["destroyed"] == [submission_draft["id"]]
assert call("EmailSubmission/get", {"ids": [submission_id]}, all_using)["list"][0]["emailId"] == submission_draft["id"]

# Removing the record must not retract its queued delivery.
assert call("EmailSubmission/set", {"destroy": [submission_id]}, all_using)["destroyed"] == [submission_id]
assert call("EmailSubmission/get", {"ids": [submission_id]}, all_using)["notFound"] == [submission_id]

retained_draft = call("Email/set", {"create": {"retained": {
    "mailboxIds": {drafts: True}, "from": [{"email": "admin@example.test"}],
    "to": [{"email": "Success@remote.example"}, {"email": "Failure@remote.example"}],
    "subject": "Worker status after original deletion",
    "textBody": [{"partId": "text", "type": "text/plain"}],
    "bodyValues": {"text": {"value": "Delivery outlives the source.\n"}},
}}})["created"]["retained"]
retained = api([["EmailSubmission/set", {"accountId": owner,
    "create": {"worker": {"emailId": retained_draft["id"], "identityId": identity["id"]}},
    "update": {"#worker": {"undoStatus": "final"}},
    "onSuccessDestroyEmail": ["#worker"],
}, "worker"]], all_using)["methodResponses"]
assert [row[0] for row in retained] == ["EmailSubmission/set", "Email/set"], retained
assert retained[1][1]["destroyed"] == [retained_draft["id"]]
worker_id = retained[0][1]["created"]["worker"]["id"]
assert call("EmailSubmission/get", {"ids": [worker_id]}, all_using)["list"][0]["emailId"] == retained_draft["id"]
print("Independent JMAP HTTPS, MIME, ACL, state, submission and SSE checks passed.")

"""MS-OXCNOTIF wire checks through real TLS and cross-protocol store writers."""
import base64
import http.client
import json
import socket
import struct
import uuid


def run(port, fixture, tls, Client, path, connect, logon):
    authorization = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()

    def jmap(name, arguments):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        arguments = {"accountId": fixture["owner"], **arguments}
        connection.request("POST", "/jmap", json.dumps({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
            "methodCalls": [[name, arguments, "c"]],
        }).encode(), {"Authorization": authorization, "Content-Type": "application/json"})
        response = connection.getresponse()
        result = json.loads(response.read())["methodResponses"][0]
        assert response.status == 200 and result[0] == name, result
        connection.close()
        return result[1]

    def new_client():
        client = Client(path)
        assert client.call("Connect", connect)[0] == 0
        _, response, handles = client.rops(logon, [0xffffffff])
        return client, handles[0], struct.unpack_from("<13Q", response, 7)

    def register(client, store, mask=0x3e, scope=None):
        request = b"\x29\0\0\1" + struct.pack("<H", mask)
        if mask & 0x400:
            request += b"\0"
        request += b"\1" if scope is None else b"\0" + struct.pack("<QQ", *scope)
        _, result, handles = client.rops(request, [store, 0xffffffff])
        assert result == b"\x29\1\0\0\0\0", result
        return handles[1]

    def start_wait(client, expected=0, suffix=b"", guid=None):
        client.counter += 1
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        headers = {"Content-Type": "application/mapi-http", "X-RequestType": "NotificationWait",
                   "X-RequestId": str(guid or client.guid) + ":" + str(client.counter),
                   "Cookie": client.cookie, "Authorization": authorization}
        connection.request("POST", client.path, b"\0" * 8 + suffix, headers)
        response = connection.getresponse()
        assert response.status == 200, response.status
        assert response.getheader("X-ResponseCode") == str(expected)
        assert response.read(12) == b"PROCESSING\r\n"
        return connection, response

    def finish_wait(connection, response, pending=True):
        remaining = response.read()
        metadata, body = remaining.split(b"\r\n\r\n", 1)
        assert b"DONE\r\nX-ResponseCode: 0\r\n" in metadata, metadata
        assert struct.unpack("<4I", body) == (0, 0, int(pending), 0)
        connection.close()

    def drain(client, maximum=262144):
        error, data, handles = client.rops(b"", [], maximum=maximum)
        assert error == 0 and handles == []
        return data

    def notifications(data):
        result = []
        while data:
            assert data[0] == 0x2a, data[:20]
            handle, logon_id, flags = struct.unpack_from("<IBH", data, 1)
            assert logon_id == 0
            data = data[8:]
            folder, = struct.unpack_from("<Q", data)
            data = data[8:]
            message = parent = old_folder = old_parent = None
            if flags & 0x8000:
                message, = struct.unpack_from("<Q", data)
                data = data[8:]
            elif flags in (4, 8, 0x20):
                parent, = struct.unpack_from("<Q", data)
                data = data[8:]
            event = flags & 0xfff
            if event == 0x20:
                old_folder, old_parent = struct.unpack_from("<QQ", data)
                data = data[16:]
            if event in (4, 0x10):
                assert data[:2] == b"\0\0"
                data = data[2:]
            if event == 2:
                message_flags, unicode = struct.unpack_from("<IB", data)
                assert message_flags == 0 and unicode == 0
                assert data[5:14] == b"IPM.Note\0"
                data = data[14:]
            result.append((handle, flags, folder, message, parent, old_folder, old_parent))
        return result

    client, store, folders = new_client()
    subscription = register(client, store)
    assert drain(client) == b"", "registration replayed old history"
    # Extended's reserved byte is parsed; trailing bytes fail before leasing a
    # wait or changing the ordinary session. A different client GUID is denied.
    assert client.call("NotificationWait", b"\0" * 9)[0] == 12
    rejected, response = start_wait(client, 4, guid=uuid.uuid4())
    response.read()
    rejected.close()
    assert client.call("PING")[0] == 0

    waiting, response = start_wait(client)
    duplicate, rejected = start_wait(client, 15)
    rejected.read()
    duplicate.close()
    assert client.rops(b"\x7b\0\0", [store])[1] == b"\x7b\0" + b"\0" * 8, "wait held the ordinary context lock"
    folder_id = jmap("Mailbox/set", {"create": {"n": {"name": "Notification parent"}}})["created"]["n"]["id"]
    finish_wait(waiting, response)
    created, = notifications(drain(client))
    assert created[:2] == (subscription, 4) and created[4] == folders[3]
    native_parent = created[2]

    scoped = register(client, store, mask=0x41c, scope=(native_parent, 0))
    child_id = jmap("Mailbox/set", {"create": {"n": {"name": "Child", "parentId": folder_id}}})["created"]["n"]["id"]
    child_events = notifications(drain(client))
    assert len(child_events) == 2 and {event[0] for event in child_events} == {subscription, scoped}
    native_child = child_events[0][2]
    assert all(event[1] == 4 and event[2] == native_child and event[4] == native_parent for event in child_events)
    jmap("Mailbox/set", {"update": {child_id: {"parentId": None}}})
    moved = notifications(drain(client))
    assert len(moved) == 1 and moved[0] == (subscription, 0x20, native_child, None, folders[3], native_child, native_parent)
    jmap("Mailbox/set", {"destroy": [child_id, folder_id]})
    deleted = notifications(drain(client))
    assert {(event[0], event[1], event[2], event[4]) for event in deleted} == {
        (subscription, 8, native_child, folders[3]), (subscription, 8, native_parent, folders[3]),
        (scoped, 8, native_parent, folders[3]),
    }
    client.rops(b"\1\0\0", [scoped])

    inbox_id, = [item["id"] for item in jmap("Mailbox/get", {"properties": ["id", "role"]})["list"] if item.get("role") == "inbox"]
    email_id = jmap("Email/set", {"create": {"n": {"mailboxIds": {inbox_id: True},
        "from": [{"email": fixture["email"]}], "to": [{"email": fixture["email"]}],
        "subject": "Native notification", "textBody": [{"partId": "text", "type": "text/plain"}],
        "bodyValues": {"text": {"value": "Notification test body"}}}}})["created"]["n"]["id"]
    created, = notifications(drain(client))
    assert created[:3] == (subscription, 0x8004, folders[4]) and created[3]
    mid = created[3]
    individual = register(client, store, mask=0x18, scope=(folders[4], mid))
    jmap("Email/set", {"update": {email_id: {"keywords/$seen": True}}})
    modified = notifications(drain(client))
    assert {event[:4] for event in modified} == {(subscription, 0x8010, folders[4], mid), (individual, 0x8010, folders[4], mid)}
    # SaveChanges replaces immutable MIME, but preserves the native view. Its
    # notification must contain the retained MID and report a modification.
    _, opened, opened_handles = client.rops(b"\3\0\0\1" + struct.pack("<HQBQ", 0x0fff, folders[4], 1, mid), [store, 0xffffffff])
    assert opened[:6] == b"\3\1" + b"\0" * 4
    _, _, parent_handles = client.rops(b"\2\0\0\1" + struct.pack("<Q", folders[4]) + b"\0", [store, 0xffffffff])
    value = struct.pack("<HI", 1, 0x0037001f) + "Native notification edited\0".encode("utf-16le")
    _, changed, _ = client.rops(b"\x0a\0\0" + struct.pack("<H", len(value)) + value, [opened_handles[1]])
    assert changed == b"\x0a\0" + b"\0" * 6
    _, saved, _ = client.rops(b"\x0c\0\0\1\2", [parent_handles[1], opened_handles[1]])
    assert saved[:15] == b"\x0c\0" + b"\0" * 4 + b"\1" + struct.pack("<Q", mid), saved[:15].hex()
    edited = notifications(saved[15:])
    assert {event[:4] for event in edited} == {(subscription, 0x8010, folders[4], mid), (individual, 0x8010, folders[4], mid)}
    assert len(edited) == 2
    email_id, = jmap("Email/query", {"filter": {"subject": "Native notification edited"}})["ids"]
    assert drain(client) == b""
    jmap("Email/set", {"destroy": [email_id]})
    removed = notifications(drain(client))
    assert {event[:4] for event in removed} == {(subscription, 0x8008, folders[4], mid), (individual, 0x8008, folders[4], mid)}, "deleted membership lost its MID"
    client.rops(b"\1\0\0", [individual])
    assert drain(client) == b""
    assert client.call("Execute", struct.pack("<4I", 0, 0, 262144, 0))[0] == 0

    # A newly created native message reserves its MID before it is saved; the
    # membership's temporary generated ID must never escape in a notification.
    _, draft, draft_handles = client.rops(b"\6\0\0\1" + struct.pack("<HQB", 0x0fff, folders[4], 0), [store, 0xffffffff])
    assert draft[:7] == b"\6\1" + b"\0" * 4 + b"\1"
    reserved_mid, = struct.unpack_from("<Q", draft, 7)
    value = struct.pack("<HI", 1, 0x0037001f) + "Native reserved notification ID\0".encode("utf-16le")
    assert client.rops(b"\x0a\0\0" + struct.pack("<H", len(value)) + value, [draft_handles[1]])[1] == b"\x0a\0" + b"\0" * 6
    _, saved, _ = client.rops(b"\x0c\0\0\1\1", [parent_handles[1], draft_handles[1]])
    assert saved[:15] == b"\x0c\0" + b"\0" * 4 + b"\1" + struct.pack("<Q", reserved_mid)
    created, = notifications(saved[15:])
    assert created[:4] == (subscription, 0x8004, folders[4], reserved_mid)
    native_id, = jmap("Email/query", {"filter": {"subject": "Native reserved notification ID"}})["ids"]
    jmap("Email/set", {"destroy": [native_id]})
    removed, = notifications(drain(client))
    assert removed[:4] == (subscription, 0x8008, folders[4], reserved_mid)

    # A too-small reply must retain details rather than silently acknowledge
    # them. Subsequent empty Execute calls drain all remaining records.
    created = jmap("Mailbox/set", {"create": {str(i): {"name": "Notification bounded " + str(i)} for i in range(3)}})["created"]
    assert drain(client, maximum=16) == b"\x6e\0\0"
    received = []
    while True:
        data = drain(client, maximum=41)
        pending = data.endswith(b"\x6e\0\0")
        received += notifications(data[:-3] if pending else data)
        if not pending:
            break
    assert len(received) == 3 and all(event[0] == subscription and event[1] == 4 for event in received)
    jmap("Mailbox/set", {"destroy": [entry["id"] for entry in created.values()]})
    assert len(notifications(drain(client))) == 3

    # Real delivery produces NewMail in addition to ObjectCreated. Split the
    # pair across replies to prove the second detail is not acknowledged early.
    drafts_id, = [item["id"] for item in jmap("Mailbox/get", {"properties": ["id", "role"]})["list"] if item.get("role") == "drafts"]
    source_id = jmap("Email/set", {"create": {"n": {"mailboxIds": {drafts_id: True}, "keywords": {"$draft": True},
        "from": [{"email": fixture["email"]}], "to": [{"email": fixture["email"]}],
        "subject": "Native transport notification", "textBody": [{"partId": "text", "type": "text/plain"}],
        "bodyValues": {"text": {"value": "Local delivery notification"}}}}})["created"]["n"]["id"]
    assert len(notifications(drain(client))) == 1
    identity = next(item["id"] for item in jmap("Identity/get", {})["list"] if item["email"] == fixture["email"])
    submitted = jmap("EmailSubmission/set", {"create": {"n": {"emailId": source_id, "identityId": identity}}})["created"]["n"]["id"]
    first = drain(client, maximum=51)
    assert first.endswith(b"\x6e\0\0")
    new_mail, = notifications(first[:-3])
    assert new_mail[:3] == (subscription, 0x8002, folders[4])
    created, = notifications(drain(client))
    assert created[:4] == (subscription, 0x8004, folders[4], new_mail[3])
    assert drain(client) == b""
    sent_ids = jmap("Email/query", {"filter": {"subject": "Native transport notification"}})["ids"]
    assert len(sent_ids) == 2
    jmap("Email/set", {"destroy": sent_ids})
    jmap("EmailSubmission/set", {"destroy": [submitted]})
    assert len(notifications(drain(client))) == 2

    # Filling the ordinary execution limit with notification waits must leave
    # Execute available, including with a single runtime database connection.
    waits = []
    for _ in range(8):
        waiting_client, waiting_store, _ = new_client()
        register(waiting_client, waiting_store, mask=4)
        connection, response = start_wait(waiting_client)
        waits.append((waiting_client, connection, response))
    assert client.rops(b"\x7b\0\0", [store])[1] == b"\x7b\0" + b"\0" * 8
    wake_id = jmap("Mailbox/set", {"create": {"n": {"name": "Wake eight notification contexts"}}})["created"]["n"]["id"]
    for waiting_client, connection, response in waits:
        finish_wait(connection, response)
        assert len(notifications(drain(waiting_client))) == 1
        assert waiting_client.call("Disconnect", b"\0" * 4)[0] == 0
    jmap("Mailbox/set", {"destroy": [wake_id]})
    assert len(notifications(drain(client))) == 2

    extra = [register(client, store, mask=4) for _ in range(31)]
    _, quota, _ = client.rops(b"\x29\0\0\1\4\0\1", [store, 0xffffffff])
    assert quota == b"\x29\1" + struct.pack("<I", 0x8004060c)
    for handle in extra:
        client.rops(b"\1\0\0", [handle])
    recovered = register(client, store, mask=4)
    client.rops(b"\1\0\0", [recovered])

    # Abandoning a notification response leaves the ordinary mailbox context
    # available. The response body's lease releases independently of Execute.
    waiting, response = start_wait(client)
    if waiting.sock:
        waiting.sock.shutdown(socket.SHUT_RDWR)
    response.close()
    waiting.close()
    assert client.call("PING")[0] == 0
    client.rops(b"\1\0\0", [subscription])
    assert drain(client) == b""
    assert client.call("Disconnect", b"\0" * 4)[0] == 0
    print("Native notifications: durable IDs, scope, waits, concurrent Execute, deletion, reply bounds and cancellation passed.")

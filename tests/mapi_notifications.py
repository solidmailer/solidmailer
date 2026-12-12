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
            if flags in (0x0100, 0x8100):
                assert data[:2] == b"\1\0", "expected the basic TableChanged event"
                data = data[2:]
                result.append((handle, flags, None, None, None, None, None))
                continue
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
    tables(client, store, folders, jmap, drain, notifications, start_wait, finish_wait)
    assert client.call("Disconnect", b"\0" * 4)[0] == 0
    print("Native notifications: durable IDs, scope, waits, concurrent Execute, deletion, reply bounds and cancellation passed.")


def tables(client, store, folders, jmap, drain, notifications, start_wait, finish_wait):
    def open_folder(fid):
        _, response, handles = client.rops(b"\2\0\0\1" + struct.pack("<Q", fid) + b"\0", [store, 0xffffffff])
        assert response == b"\2\1" + b"\0" * 6
        return handles[1]

    def open_table(folder, hierarchy=False, flags=0x40):
        tag = 4 if hierarchy else 5
        _, response, handles = client.rops(bytes([tag, 0, 0, 1, flags]), [folder, 0xffffffff])
        assert response[:6] == bytes([tag, 1]) + b"\0" * 4
        return handles[1]

    def columns(table, tags):
        _, response, _ = client.rops(b"\x12\0\0\0" + struct.pack("<H", len(tags)) + struct.pack("<" + "I" * len(tags), *tags), [table])
        assert response[:7] == b"\x12\0" + b"\0" * 5
        return notifications(response[7:])

    def rows(table, tags, count=64):
        _, response, _ = client.rops(b"\x15\0\0\0\1" + struct.pack("<H", count), [table])
        assert response[:6] == b"\x15\0" + b"\0" * 4, response[:6].hex()
        origin, count = struct.unpack_from("<BH", response, 6)
        offset, result = 9, []
        for _ in range(count):
            assert response[offset] == 0, "unexpected missing property"
            offset += 1
            row = []
            for tag in tags:
                kind = tag & 0xffff
                if kind in (3, 0x14):
                    size = 4 if kind == 3 else 8
                    row.append(int.from_bytes(response[offset:offset + size], "little"))
                    offset += size
                elif kind == 0x1f:
                    start = offset
                    while response[offset:offset + 2] != b"\0\0":
                        offset += 2
                    row.append(response[start:offset].decode("utf-16le"))
                    offset += 2
                else:
                    raise AssertionError(("unknown test column", tag))
            result.append(row)
        return origin, result, notifications(response[offset:])

    def seek(table):
        _, response, _ = client.rops(b"\x18\0\0\0" + struct.pack("<iB", 0, 0), [table])
        assert response[:11] == b"\x18\0" + b"\0" * 9
        return notifications(response[11:])

    def release(handle):
        assert client.rops(b"\1\0\0", [handle])[1] == b""

    def hints(data, handles):
        assert {event[:2] for event in notifications(data)} == set(handles), notifications(data)

    parent = jmap("Mailbox/set", {"create": {"n": {"name": "Live table parent"}}})["created"]["n"]["id"]
    ipm = open_folder(folders[3])
    hierarchy = open_table(ipm, hierarchy=True)
    hierarchy_tags = [0x3001001f, 0x67480014, 0x67490014]
    assert columns(hierarchy, hierarchy_tags) == []
    before_view = jmap("Mailbox/set", {"create": {"n": {"name": "Live table before view"}}})["created"]["n"]["id"]
    assert drain(client) == b"", "SetColumns incorrectly activated a table watch"
    _, initial, extra = rows(hierarchy, hierarchy_tags)
    assert not extra and "Live table before view" in {row[0] for row in initial}
    parent_fid, = [row[1] for row in initial if row[0] == "Live table parent"]
    parent_handle = open_folder(parent_fid)
    contents = open_table(parent_handle)
    silent = open_table(parent_handle, flags=0x50)
    content_tags = [0x674a0014, 0x0e070003]
    assert columns(contents, content_tags) == columns(silent, content_tags) == []

    def email(label):
        return jmap("Email/set", {"create": {"n": {"mailboxIds": {parent: True},
            "from": [{"email": client.user}], "subject": "Live table " + label,
            "textBody": [{"partId": "text", "type": "text/plain"}],
            "bodyValues": {"text": {"value": "Live table body"}}}}})["created"]["n"]["id"]

    first = email("first")
    hints(drain(client), [(hierarchy, 0x0100)])
    _, first_rows, extra = rows(contents, content_tags)
    assert len(first_rows) == 1 and not extra
    _, silent_rows, extra = rows(silent, content_tags)
    assert silent_rows == first_rows and not extra
    waiting, response = start_wait(client)
    second = email("second")
    finish_wait(waiting, response)
    hints(drain(client), [(hierarchy, 0x0100), (contents, 0x8100)])
    assert seek(contents) == []
    _, added, extra = rows(contents, content_tags)
    assert len(added) == 2 and not extra and added[0] == first_rows[0]
    third = email("third")
    _, silent_added, extra = rows(silent, content_tags)
    assert len(silent_added) == 2 and silent_added[0] == added[1], "live cursor repeated or skipped a later arrival"
    assert {event[:2] for event in extra} == {(hierarchy, 0x0100), (contents, 0x8100)}
    _, later, extra = rows(contents, content_tags)
    assert later == [silent_added[-1]] and not extra
    jmap("Email/set", {"update": {first: {"keywords/$seen": True}}})
    hints(drain(client), [(hierarchy, 0x0100), (contents, 0x8100)])
    assert seek(contents) == []
    _, modified, extra = rows(contents, content_tags)
    assert len(modified) == 3 and modified[0] == [first_rows[0][0], 1] and not extra

    assert client.rops(b"\x81\0\0", [contents])[1] == b"\x81\0" + b"\0" * 4
    fourth = email("after reset")
    hints(drain(client), [(hierarchy, 0x0100)])
    _, missing_columns, _ = client.rops(b"\x15\0\0\0\1\1\0", [contents])
    assert missing_columns == b"\x15\0" + struct.pack("<I", 0x4b9)
    assert drain(client) == b"", "a failed view operation activated notifications"
    assert columns(contents, content_tags) == []
    _, reset, extra = rows(contents, content_tags)
    assert len(reset) == 4 and not extra
    jmap("Email/set", {"destroy": [fourth]})
    hints(drain(client), [(hierarchy, 0x0100), (contents, 0x8100)])
    assert seek(contents) == []
    _, remaining, extra = rows(contents, content_tags)
    assert len(remaining) == 3 and not extra

    cursor_extra = email("cursor successor")
    hints(drain(client), [(hierarchy, 0x0100), (contents, 0x8100)])
    assert seek(contents) == []
    assert len(rows(contents, content_tags, count=2)[1]) == 2
    # Delete both an earlier row and the cursor's next row. Retaining its old
    # numeric offset would skip the surviving successor.
    jmap("Email/set", {"destroy": [first, third]})
    hints(drain(client), [(hierarchy, 0x0100), (contents, 0x8100)])
    _, successor, extra = rows(contents, content_tags)
    assert len(successor) == 1 and not extra, "deleting the cursor row skipped its surviving successor"

    child = jmap("Mailbox/set", {"create": {"n": {"name": "Subtree child", "parentId": parent}}})["created"]["n"]["id"]
    hints(drain(client), [(hierarchy, 0x0100)])
    deep = open_table(parent_handle, hierarchy=True, flags=0x44)
    assert columns(deep, hierarchy_tags) == []
    _, children, extra = rows(deep, hierarchy_tags)
    assert len(children) == 1 and children[0][0] == "Subtree child" and not extra
    grandchild = jmap("Mailbox/set", {"create": {"n": {"name": "Subtree grandchild", "parentId": child}}})["created"]["n"]["id"]
    hints(drain(client), [(deep, 0x0100)])
    assert seek(deep) == []
    _, descendants, extra = rows(deep, hierarchy_tags)
    assert len(descendants) == 2 and not extra
    jmap("Mailbox/set", {"update": {child: {"parentId": None}}})
    hints(drain(client), [(hierarchy, 0x0100), (deep, 0x0100)])
    assert seek(deep) == []
    assert rows(deep, hierarchy_tags)[1:] == ([], [])
    jmap("Mailbox/set", {"destroy": [grandchild, child]})
    hints(drain(client), [(hierarchy, 0x0100)])
    release(deep)
    release(contents)
    release(hierarchy)
    fifth = email("silent only")
    assert drain(client) == b"", "released or NoNotifications table retained a watch"
    assert seek(silent) == []
    _, silent_final, extra = rows(silent, content_tags)
    assert len(silent_final) == 3 and not extra
    release(silent)
    release(parent_handle)
    release(ipm)
    jmap("Email/set", {"destroy": [second, cursor_extra, fifth]})
    jmap("Mailbox/set", {"destroy": [parent, before_view]})
    assert drain(client) == b""
    print("Live MAPI tables: automatic watches, waits, cursor refresh, NoNotifications, subtree scope, reset and release passed.")


def budget(port, fixture, tls, Client, path, connect, logon):
    """The parent fixture reserves all but TWO global snapshot rows."""
    authorization = "Basic " + base64.b64encode((fixture["email"] + ":" + fixture["password"]).encode()).decode()

    def jmap(name, arguments):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=30)
        connection.request("POST", "/jmap", json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [[name, {"accountId": fixture["owner"], **arguments}, "c"]]}).encode(),
            {"Authorization": authorization, "Content-Type": "application/json"})
        response = connection.getresponse()
        result = json.loads(response.read())["methodResponses"][0]
        assert response.status == 200 and result[0] == name, result
        connection.close()
        return result[1]

    inbox, = [item["id"] for item in jmap("Mailbox/get", {"properties": ["id", "role"]})["list"] if item.get("role") == "inbox"]

    def email(label):
        return jmap("Email/set", {"create": {"n": {"mailboxIds": {inbox: True}, "from": [{"email": fixture["email"]}],
            "subject": "Row budget " + label, "textBody": [{"partId": "text", "type": "text/plain"}],
            "bodyValues": {"text": {"value": "Row budget body"}}}}})["created"]["n"]["id"]

    first, second = email("first"), email("second")
    client = Client(path)
    assert client.call("Connect", connect)[0] == 0
    _, response, handles = client.rops(logon, [0xffffffff])
    store = handles[0]
    folders = struct.unpack_from("<13Q", response, 7)
    _, response, handles = client.rops(b"\2\0\0\1" + struct.pack("<Q", folders[4]) + b"\0", [store, 0xffffffff])
    assert response == b"\2\1" + b"\0" * 6
    inbox_handle = handles[1]

    def open_table(hierarchy=False):
        tag = 4 if hierarchy else 5
        _, response, handles = client.rops(bytes([tag, 0, 0, 1, 0x40]), [inbox_handle, 0xffffffff])
        assert response[:6] == bytes([tag, 1]) + b"\0" * 4, response.hex()
        table = handles[1]
        tags = [0x67480014] if hierarchy else [0x674a0014, 0x0e070003]
        _, response, _ = client.rops(b"\x12\0\0\0" + struct.pack("<H", len(tags)) + struct.pack("<" + "I" * len(tags), *tags), [table])
        assert response == b"\x12\0" + b"\0" * 5
        return table

    def query(table, hierarchy=False, error=None, changed=False, reset=False):
        request = b"\x15\0\0\1\1\x10\0"  # NoAdvance
        if reset:
            request = b"\x18\0\0\0" + struct.pack("<iB", 0, 0) + request
        _, response, _ = client.rops(request, [table])
        if reset:
            assert response[:11] == b"\x18\0" + b"\0" * 9
            response = response[11:]
        if error is not None:
            assert response[:6] == b"\x15\0" + struct.pack("<I", error), response.hex()
            offset, values = 6, []
        else:
            assert response[:6] == b"\x15\0" + b"\0" * 4, response.hex()
            _, count = struct.unpack_from("<BH", response, 6)
            offset, values = 9, []
            for _ in range(count):
                assert response[offset] == 0
                if hierarchy:
                    values.append(struct.unpack_from("<Q", response, offset + 1)[0])
                    offset += 9
                else:
                    values.append(struct.unpack_from("<QI", response, offset + 1))
                    offset += 13
        expected = b"\x2a" + struct.pack("<IBHH", table, 0, 0x0100 if hierarchy else 0x8100, 1) if changed else b""
        assert response[offset:] == expected, response[offset:].hex()
        return values

    def release(table):
        assert client.rops(b"\1\0\0", [table])[1] == b""

    table = open_table()
    original = query(table)
    assert len(original) == 2
    assert client.rops(b"\x1a\0\0" + struct.pack("<II", 5, 2), [table])[1] == b"\x1a\0" + b"\0" * 4
    assert client.rops(b"\x17\0\0", [table])[1] == b"\x17\0" + b"\0" * 4 + struct.pack("<II", 2, 2)
    assert client.rops(b"\x1a\0\0" + struct.pack("<II", 0, 1), [table])[1] == b"\x1a\0" + b"\0" * 4
    jmap("Email/set", {"update": {first: {"keywords/$seen": True}}})
    modified = query(table, changed=True)
    assert modified == [(original[0][0], 1), original[1]], "same-size refresh required a second reservation"
    third = email("denied growth")
    query(table, error=0x8004010b, changed=True)
    jmap("Email/set", {"destroy": [third]})
    assert query(table, changed=True) == modified, "failed growth damaged the next refresh"
    jmap("Email/set", {"destroy": [second]})
    assert query(table, changed=True) == [modified[0]]
    replacement = open_table()
    assert query(replacement) == [modified[0]], "shrinking did not release its row reservation"
    release(table)
    fourth = email("growth after release")
    assert len(query(replacement, changed=True)) == 2
    release(replacement)
    jmap("Email/set", {"destroy": [first, fourth]})

    # This two-row subtree is much smaller than the account's complete folder
    # hierarchy. Its view must reserve only its own rows, then reuse them.
    children = jmap("Mailbox/set", {"create": {"a": {"name": "Budget a", "parentId": inbox}, "b": {"name": "Budget b", "parentId": inbox}}})["created"]
    hierarchy = open_table(hierarchy=True)
    before = query(hierarchy, hierarchy=True)
    assert len(before) == 2
    jmap("Mailbox/set", {"update": {children["a"]["id"]: {"name": "Budget z"}}})
    assert query(hierarchy, hierarchy=True, changed=True, reset=True) == list(reversed(before))
    third = jmap("Mailbox/set", {"create": {"n": {"name": "Budget c", "parentId": inbox}}})["created"]["n"]["id"]
    query(hierarchy, hierarchy=True, error=0x8004010b, changed=True)
    jmap("Mailbox/set", {"destroy": [third]})
    assert query(hierarchy, hierarchy=True, changed=True) == list(reversed(before))
    release(hierarchy)
    jmap("Mailbox/set", {"destroy": [entry["id"] for entry in children.values()]})
    assert client.call("Disconnect", b"\0" * 4)[0] == 0
    print("Live MAPI tables reuse two reserved rows, reject excess growth atomically, shrink, release and recover.")

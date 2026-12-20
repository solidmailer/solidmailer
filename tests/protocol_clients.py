"""Independent wire checks using the Python standard-library mail clients."""
import email
import imaplib
import poplib
import smtplib
import ssl
import sys

imap_port, smtp_port, submit_port, pop_port = map(int, sys.argv[1:])
host = "127.0.0.1"
username = "admin@example.test"
password = "correct admin test password"
tls = ssl._create_unverified_context()  # Only the ephemeral, local test certificate.


def imap():
    client = imaplib.IMAP4(host, imap_port, timeout=15)
    client.starttls(tls)
    assert client.login(username, password)[0] == "OK"
    return client


client = imaplib.IMAP4(host, imap_port, timeout=15)
try:
    client.login(username, password)
    raise AssertionError("IMAP accepted a password before TLS")
except imaplib.IMAP4.error:
    pass
client.starttls(tls)
client.login(username, password)
assert client.select()[1] == [b"0"]
raw = (
    b"From: Sender <sender@example.org>\r\n"
    b"To: admin@example.test\r\nSubject: UTF-8 test\r\n"
    b"Message-ID: <native-client-test@example.org>\r\n"
    b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
    b"A durable message.\r\n.dot-stuffed body\r\n"
)
assert client.append("INBOX", None, '"10-Dec-2026 12:00:00 +0000"', raw)[0] == "OK"
assert client.select()[1] == [b"1"]
assert client.search(None, "ALL")[1] == [b"1"]
# Request correlated UIDs and grouped folder counts without one STATUS per folder.
assert client.uid("SEARCH", "RETURN", "(COUNT MIN MAX ALL)", "ALL")[0] == "OK"
extended = client.response("ESEARCH")[1][0]
assert extended.startswith(b'(TAG "') and extended.endswith(b' UID COUNT 1 MIN 1 MAX 1 ALL 1'), extended
assert client._simple_command("SEARCH", "RETURN", "(MIN ALL COUNT)", "DELETED")[0] == "OK"
assert client.response("ESEARCH")[1][0].endswith(b' COUNT 0')
assert client._simple_command("LIST", '""', '("INBOX" "Sent" "INBOX")',
                              "RETURN (CHILDREN SUBSCRIBED SPECIAL-USE STATUS (MESSAGES UIDNEXT SIZE UNSEEN HIGHESTMODSEQ))")[0] == "OK"
folders = client.response("LIST")[1]
assert len(folders) == 2 and any(b"\\Sent" in f for f in folders), folders
counts = client.response("STATUS")[1]
assert len(counts) == 2 and any(b'"INBOX" (MESSAGES 1 UIDNEXT 2 SIZE ' + str(len(raw)).encode() + b' UNSEEN 1 HIGHESTMODSEQ ' in line for line in counts), counts
assert client._simple_command("LIST", "(SPECIAL-USE)", '""', '"*"')[0] == "OK"
special = client.response("LIST")[1]
assert any(b"\\Trash" in f for f in special) and not any(b'"INBOX"' in f for f in special)
assert client.status("INBOX", "(SIZE DELETED)")[1][0].endswith(b"(SIZE " + str(len(raw)).encode() + b" DELETED 0)")
assert client.search(None, "UNSEEN")[1] == [b"1"]
try:
    result = client.fetch("1", "(BODY[TEXT] INVALID[TEXT])")
    assert result[0] != "OK", result
except imaplib.IMAP4.error:
    pass
assert client.search(None, "UNSEEN")[1] == [b"1"]  # Invalid FETCH must not mark the message seen.
assert client.search(None, "NEW")[1] == [b"1"]
assert client.search(None, "SUBJECT", '"UTF-8"')[1] == [b"1"]
result = client.fetch("1", "(UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODYSTRUCTURE BODY.PEEK[])")
assert result[0] == "OK" and any(isinstance(item, tuple) and item[1] == raw for item in result[1])
assert client.search(None, "UNSEEN")[1] == [b"1"]
assert client.fetch("1", "BODY[TEXT]<2.7>")[0] == "OK"
assert client.search(None, "SEEN")[1] == [b"1"]
assert b"UNSEEN 0" in client.status("INBOX", "(UNSEEN)")[1][0]
assert client.copy("1", "INBOX")[0] == "OK"
client.noop()
assert client.search(None, "ALL")[1] == [b"1 2"]
assert client.create("Wire-Test")[0] == "OK"
assert client.uid("MOVE", "1", "Wire-Test")[0] == "OK"
assert client.search(None, "ALL")[1] == [b"1"]
assert client.uid("SEARCH", None, "ALL")[1] == [b"2"]
assert client.store("1", "+FLAGS", "(\\Deleted)")[0] == "OK"
assert client.expunge()[0] == "OK"
assert client.search(None, "ALL")[1] == [b""]
client.select("Wire-Test")
assert client.fetch("1", "BODY.PEEK[]")[1][0][1] == raw
client.close()
client.delete("Wire-Test")
client.logout()

# Inbound SMTP may deliver locally and must reject an unauthenticated relay.
with smtplib.SMTP(host, smtp_port, timeout=15) as smtp:
    smtp.ehlo("test.example.org")
    assert smtp.mail("sender@example.org")[0] == 250
    assert smtp.rcpt("somebody@example.net")[0] == 550
    smtp.rset()
    assert smtp.mail("sender@example.org", options=["SIZE=1024"])[0] == 250
    assert smtp.rcpt("full@example.test")[0] == 452
    smtp.rset()
    # Omitted SIZE. A late quota failure must leave exactly one durable retry.
    assert smtp.mail("sender@example.org")[0] == 250
    assert smtp.rcpt("full@example.test")[0] == 250
    assert smtp.rcpt("admin+testing@example.test")[0] == 250
    assert smtp.data(raw)[0] == 250

# Submission requires TLS and authorizes both envelope and message From.
with smtplib.SMTP(host, submit_port, timeout=15) as smtp:
    smtp.ehlo()
    assert smtp.docmd("AUTH", "PLAIN AGFkbWluQGV4YW1wbGUudGVzdAB3cm9uZw==")[0] == 538
    smtp.starttls(context=tls)
    smtp.ehlo()
    smtp.login(username, password)
    assert smtp.mail("forged@example.org")[0] == 553
    smtp.rset()
    outgoing = raw.replace(b"Sender <sender@example.org>", username.encode())
    for fields in [b"Sender: forged@external.test\r\nSender: " + username.encode() + b"\r\n",
                   b"Sender: " + username.encode() + b", forged@external.test\r\n",
                   b"Sender:\r\n"]:
        assert smtp.mail(username)[0] == 250
        assert smtp.rcpt(username)[0] == 250
        assert smtp.data(fields + outgoing)[0] >= 500, "SMTP accepted ambiguous or empty Sender"
        smtp.rset()
    smtp.sendmail(username, [username], outgoing)

pop = poplib.POP3(host, pop_port, timeout=15)
try:
    pop.user(username)
    raise AssertionError("POP3 accepted USER before TLS")
except poplib.error_proto:
    pass
pop.stls(tls)
pop.user(username)
pop.pass_(password)
count, _ = pop.stat()
assert count == 2, count
uids = pop.uidl()[1]
assert len(uids) == count
assert b".dot-stuffed body" in pop.retr(1)[1]
assert b".dot-stuffed body" not in pop.top(1, 0)[1]
assert email.message_from_bytes(b"\r\n".join(pop.retr(2)[1])).get("DKIM-Signature")
pop.dele(1)
pop.close()  # DELE must not commit on disconnect.

pop = poplib.POP3(host, pop_port, timeout=15)
pop.stls(tls)
pop.user(username)
pop.pass_(password)
assert pop.stat()[0] == count
assert pop.uidl()[1] == uids
pop.dele(1)
pop.quit()
client = imap()
assert client.select()[1] == [b"1"]
client.logout()

# Preserve APPEND's civil date and numeric offset, including across UTC midnight.
client = imap()
assert client.create("Dates/Leaf")[0] == "OK"  # Intermediate hierarchy is created too.
assert client.subscribe("Dates/Leaf")[0] == "OK"
assert client.unsubscribe("Dates")[0] == "OK"
assert client._simple_command("LIST", "(SUBSCRIBED RECURSIVEMATCH)", '""', '"Dates"')[0] == "OK"
assert any(b'CHILDINFO ("SUBSCRIBED")' in f for f in client.response("LIST")[1])
assert client.subscribe("Dates")[0] == "OK"
assert client.append("Dates/Leaf", None, '"10-Dec-2026 23:30:00 -0700"', raw)[0] == "OK"
assert client.select("Dates/Leaf")[1] == [b"1"]
assert client.search(None, "ON", "10-Dec-2026")[1] == [b"1"]
assert client.search(None, "ON", "11-Dec-2026")[1] == [b""]
assert client.search(None, "SENTON", "10-Dec-2026")[1] == [b""]  # Message has no Date header.
assert b'10-Dec-2026 23:30:00 -0700' in client.fetch("1", "INTERNALDATE")[1][0]
client.unselect()
assert client.rename("Dates", "Renamed-Dates")[0] == "OK"
assert client.select("Renamed-Dates/Leaf")[1] == [b"1"]
assert client.fetch("1", "BODY.PEEK[]")[1][0][1] == raw
client.unselect()
assert client.delete("Renamed-Dates")[0] == "NO"  # Parent cannot orphan a live child.
assert client.delete("Renamed-Dates/Leaf")[0] == "OK"
assert client.delete("Renamed-Dates")[0] == "OK"
client.logout()

# Changes from a second session must not silently renumber FETCH/SEARCH results.
one, two = imap(), imap()
assert one.create("Concurrent")[0] == "OK"
first = raw.replace(b"A durable message.", b"First message.")
second = raw.replace(b"A durable message.", b"Second message.")
assert one.append("Concurrent", None, None, first)[0] == "OK"
assert one.append("Concurrent", None, None, second)[0] == "OK"
assert one.select("Concurrent")[1] == [b"2"]
assert two.select("Concurrent")[1] == [b"2"]
assert two.store("1", "+FLAGS", "(\\Seen)")[0] == "OK"
assert one.search(None, "SEEN")[1] == [b"1"]  # No NOOP required to see current flags.
assert two.store("1", "+FLAGS", "(\\Deleted)")[0] == "OK"
assert two.expunge()[0] == "OK"
fetched = one.fetch("2", "BODY.PEEK[]")
assert any(isinstance(item, tuple) and item[0].startswith(b"2 (") and item[1] == second for item in fetched[1]), fetched
assert not one.untagged_responses.get("EXPUNGE")
assert one.search(None, "ALL")[1] == [b"2"]
assert one.uid("SEARCH", None, "ALL")[1] == [b"2"]
one.noop()
assert one.untagged_responses["EXPUNGE"] == [b"1"]
assert one.search(None, "ALL")[1] == [b"1"]
assert one.uid("SEARCH", None, "ALL")[1] == [b"2"]
one.unselect()
two.unselect()
assert one.delete("Concurrent")[0] == "OK"
one.logout()
two.logout()

# RFC 7162, two independent sessions and a saved mailbox state.
a, b = imap(), imap()
assert a.create("Changes")[0] == "OK"
for content in (b"orange", b"grape", b"melon"):
    assert a.append("Changes", None, None, raw.replace(b"durable",content))[0] == "OK"
assert a._simple_command("ENABLE","QRESYNC")[0]=="OK"
assert a.select("Changes")[1] == [b"3"]
uidvalidity = a.response("UIDVALIDITY")[1][0].decode()
revision = a.response("HIGHESTMODSEQ")[1][0].decode()
assert a.uid("SEARCH",None,"BODY",'"GRAPE"')[1]==[b"2"]
assert a.search(None,"OR","BODY",'"nope"',"TEXT",'"melon"')[1]==[b"3"]
assert a.search(None,"NOT","BODY",'"melon"')[1]==[b"1 2"]
assert b.select("Changes")[0]=="OK"
assert b.store("2","+FLAGS",r"(\Flagged)")[0]=="OK"
assert a._simple_command("UID","STORE","2",f"(UNCHANGEDSINCE {revision})","+FLAGS",r"(\Seen)")[0]=="OK"
assert a.response("MODIFIED")[1]==[b"2"]
assert a.uid("SEARCH",None,"SEEN")[1]==[b""]
assert a._simple_command("UID","STORE","3",f"(UNCHANGEDSINCE {revision})","+FLAGS.SILENT",r"(\Seen)")[0]=="OK"
assert b.store("1","+FLAGS",r"(\Deleted)")[0]=="OK"
assert b.expunge()[0]=="OK"
assert a.noop()[0]=="OK"
assert a.untagged_responses.get('VANISHED')==[b'1'],a.untagged_responses
a.unselect()
a.untagged_responses.clear()
assert a._simple_command("SELECT","Changes",f"(QRESYNC ({uidvalidity} {revision} 1:3))")[0]=="OK"
a.state="SELECTED"
assert a.response("VANISHED")[1] == [b"(EARLIER) 1"]
changed=a.response("FETCH")[1]
assert len(changed)==2 and all(b"MODSEQ" in line for line in changed),changed
assert a._simple_command("UID","FETCH","1:3","(UID FLAGS)",f"(CHANGEDSINCE {revision} VANISHED)")[0]=="OK"
assert a.response("VANISHED")[1] == [b"(EARLIER) 1"]
assert len(a.response("FETCH")[1])==2
assert b"MODSEQ" in a.uid("SEARCH",None,"MODSEQ",revision)[1][0]
assert a.status("Changes","(HIGHESTMODSEQ)")[0]=="OK"
a.unselect()
b.unselect()
assert b.delete("Changes")[0]=="OK"
a.logout()
b.logout()

# RFC 3501 gives INBOX a special rename: move mail, retain INBOX and its children.
client = imap()
assert client.create("INBOX/Child")[0] == "OK"
assert client.append("INBOX/Child", None, None, raw)[0] == "OK"
assert client.rename("INBOX", "Saved-Inbox")[0] == "OK"
assert client.select("INBOX")[1] == [b"0"]
assert client.select("INBOX/Child")[1] == [b"1"]
assert client.select("Saved-Inbox")[1] == [b"1"]
client.unselect()
assert client.delete("Saved-Inbox")[0] == "OK"
assert client.delete("INBOX/Child")[0] == "OK"
client.logout()
# POP3 deletions refer to the original Inbox entries. An IMAP user can
# refile a message and restore it to the Inbox while the POP3 session is open.
client = imap()
assert client.append("INBOX", None, None, raw)[0] == "OK"
assert client.append("INBOX", None, None, second)[0] == "OK"
assert client.select("INBOX")[1] == [b"2"]
pop = poplib.POP3(host, pop_port, timeout=15)
pop.stls(tls)
pop.user(username)
pop.pass_(password)
assert pop.stat()[0] == 2
pop.dele(1)
pop.dele(2)
assert client.create("Refile")[0] == "OK"
assert client.uid("MOVE", client.uid("SEARCH", None, "ALL")[1][0].split()[0].decode(), "Refile")[0] == "OK"
assert client.select("Refile")[1] == [b"1"]
assert client.uid("MOVE", "1", "INBOX")[0] == "OK"
pop.quit()
assert client.select("INBOX")[1] == [b"1"], "Stale POP3 deletion removed restored mail"
assert client.fetch("1", "BODY.PEEK[]")[1][0][1] == raw
client.unselect()
assert client.delete("Refile")[0] == "OK"
for folder in ("Sent", "Drafts", "Trash", "Junk"):
    assert client.delete(folder)[0] == "NO", folder
# Expunge one complete thread without deleting another flagged UID.
assert client.append("INBOX", None, None, raw.replace(b"native-client-test", b"expunge-thread"))[0] == "OK"
assert client.select("INBOX")[1] == [b"2"]
uids = client.uid("SEARCH", None, "ALL")[1][0].split()
assert client.store("1:2", "+FLAGS", "(\\Deleted)")[0] == "OK"
assert client.uid("EXPUNGE", uids[1].decode())[0] == "OK"
assert client.uid("SEARCH", None, "ALL")[1] == [uids[0]]
client.unselect()
client.logout()
print("SMTP, submission, IMAP and POP3 independent client checks passed")

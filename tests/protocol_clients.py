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
    smtp.sendmail("sender@example.org", [username], raw)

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
print("SMTP, submission, IMAP and POP3 independent client checks passed")

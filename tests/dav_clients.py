"""Independent HTTPS/XML checks for DAV, using only Python's standard library."""
import base64
import http.client
import ssl
import sys
import uuid
import xml.etree.ElementTree as ET

port = int(sys.argv[1])
auth = "Basic " + base64.b64encode(b"admin@example.test:correct admin test password").decode()
tls = ssl._create_unverified_context()  # Ephemeral test certificate only.
DAV = "DAV:"
CAL = "urn:ietf:params:xml:ns:caldav"
CARD = "urn:ietf:params:xml:ns:carddav"


def request(method, path, body=b"", headers=None, authenticated=True):
    client = http.client.HTTPSConnection("127.0.0.1", port, timeout=20, context=tls)
    fields = dict(headers or {})
    if authenticated:
        fields["Authorization"] = auth
    client.request(method, path, body, fields)
    response = client.getresponse()
    status, fields, data = response.status, dict(response.getheaders()), response.read()
    client.close()
    return status, {k.lower(): v for k, v in fields.items()}, data


def propfind(path, properties, depth="0"):
    body = f'<d:propfind xmlns:d="DAV:" xmlns:c="{CAL}" xmlns:a="{CARD}"><d:prop>{properties}</d:prop></d:propfind>'.encode()
    status, _, data = request("PROPFIND", path, body, {"Depth": depth, "Content-Type": "application/xml"})
    assert status == 207, (status, data)
    return ET.fromstring(data)


assert request("PROPFIND", "/dav/", authenticated=False)[0] == 401
assert request("GET", "/.well-known/caldav")[0] == 307
root = propfind("/dav/", "<d:current-user-principal/><c:calendar-home-set/><a:addressbook-home-set/>")
principal = root.find(f".//{{{DAV}}}current-user-principal/{{{DAV}}}href").text
calendar_home = root.find(f".//{{{CAL}}}calendar-home-set/{{{DAV}}}href").text
addressbook_home = root.find(f".//{{{CARD}}}addressbook-home-set/{{{DAV}}}href").text
assert propfind(principal, "<c:calendar-home-set/>").find(f".//{{{CAL}}}calendar-home-set/{{{DAV}}}href").text == calendar_home
owner = calendar_home.split("/")[2]
files = f"/dav/{owner}/files/"
folder = files + "Reports%20%26%20Notes/"
assert request("MKCOL", folder)[0] == 201
path = folder + "hello.txt"
data = b"A durable file.\n\x00Binary-safe content.\n"
status, headers, _ = request("PUT", path, data, {"If-None-Match": "*", "Content-Type": "application/octet-stream"})
assert status == 201, status
etag = headers["etag"]
status, headers, fetched = request("GET", path)
assert status == 200 and fetched == data
assert headers["content-disposition"] == "attachment"
assert "default-src 'none'" in headers["content-security-policy"]
assert request("HEAD", path)[1]["content-length"] == str(len(data))
assert request("GET", path, headers={"If-None-Match": "W/" + etag})[0] == 304
assert request("PUT", path, b"overwrite", {"If-None-Match": "*"})[0] == 412
assert request("PUT", path, b"overwrite", {"If-Match": '"stale"'})[0] == 412

property_body = b'<d:propertyupdate xmlns:d="DAV:"><d:set><d:prop><d:displayname>&lt;script&gt;display safely&lt;/script&gt;</d:displayname></d:prop></d:set></d:propertyupdate>'
assert request("PROPPATCH", path, property_body, {"Content-Type": "application/xml"})[0] == 207
assert propfind(path, "<d:displayname/>").find(f".//{{{DAV}}}displayname").text == "<script>display safely</script>"
assert request("GET", path)[2] == data
copied = folder + "copy.txt"
moved = folder + "moved.txt"
assert request("COPY", path, headers={"Destination": f"https://127.0.0.1:{port}{copied}", "Overwrite": "F"})[0] == 201
assert request("GET", copied)[2] == data
assert request("COPY", path, headers={"Destination": f"https://127.0.0.1:{port}{copied}", "Overwrite": "F"})[0] == 412
assert request("MOVE", path, headers={"Destination": moved})[0] == 201
assert request("GET", path)[0] == 404
assert request("GET", moved)[2] == data
lock_body = b'<d:lockinfo xmlns:d="DAV:"><d:lockscope><d:exclusive/></d:lockscope><d:locktype><d:write/></d:locktype><d:owner><d:href>test-client</d:href></d:owner></d:lockinfo>'
status, lock_headers, lock_xml = request("LOCK", moved, lock_body, {"Depth": "0", "Timeout": "Second-120", "Content-Type": "application/xml"})
assert status == 200, (status, lock_xml)
lock_token = lock_headers["lock-token"]
assert ET.fromstring(lock_xml).find(f".//{{{DAV}}}locktoken/{{{DAV}}}href").text == lock_token[1:-1]
assert request("PUT", moved, b"blocked")[0] == 423
assert request("DELETE", folder)[0] == 423
assert request("PUT", moved, b"blocked", {"If": "(Not " + lock_token + ")"})[0] == 412
assert request("PUT", moved, data, {"If": "(" + lock_token + ")"})[0] == 204
assert propfind(moved, "<d:lockdiscovery/>").find(f".//{{{DAV}}}locktoken/{{{DAV}}}href").text == lock_token[1:-1]
status, refreshed_headers, _ = request("LOCK", moved, headers={"If": "(" + lock_token + ")", "Timeout": "Second-300"})
assert status == 200 and "lock-token" not in refreshed_headers
assert request("COPY", moved, headers={"Destination": folder + "unlocked-copy.txt"})[0] == 201
assert request("PUT", folder + "unlocked-copy.txt", b"copy is unlocked")[0] == 204
assert request("UNLOCK", moved, headers={"Lock-Token": lock_token})[0] == 204
assert request("PUT", moved, data, {"If": '(["stale"])'})[0] == 412
assert request("PUT", moved, data, {"If": "([" + etag + "])"})[0] == 204

status, deep_headers, _ = request("LOCK", folder, lock_body, {"Depth": "infinity"})
assert status == 200
deep_token = deep_headers["lock-token"]
assert request("PUT", folder + "new.txt", b"blocked")[0] == 423
assert request("MKCOL", folder + "blocked/")[0] == 423
tagged = f'<https://127.0.0.1:{port}{folder}> ({deep_token})'
assert request("PUT", folder + "new.txt", b"allowed", {"If": tagged})[0] == 201
assert request("DELETE", folder + "new.txt", headers={"If": "(" + deep_token + ")"})[0] == 204
assert request("UNLOCK", folder, headers={"Lock-Token": deep_token})[0] == 204

# LOCK on an unmapped file creates the empty resource atomically.
status, empty_headers, _ = request("LOCK", folder + "empty.txt", lock_body, {"Depth": "0"})
assert status == 201 and request("GET", folder + "empty.txt")[2] == b""
assert request("UNLOCK", folder + "empty.txt", headers={"Lock-Token": empty_headers["lock-token"]})[0] == 204
assert request("MOVE", folder, headers={"Destination": files})[0] in (403, 409)
assert request("GET", moved)[2] == data
assert request("DELETE", folder)[0] == 204
assert request("GET", copied)[0] == 404
assert request("DELETE", files)[0] == 403
assert request("PROPFIND", f"/dav/{uuid.uuid4()}/files/", headers={"Depth": "0"})[0] == 404

calendar = calendar_home + "wire-test/"
assert request("MKCALENDAR", calendar)[0] == 201
event = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//solidMailer//Tests//EN\r\nBEGIN:VEVENT\r\nUID:wire-event\r\nDTSTAMP:20261211T120000Z\r\nDTSTART:20261212T100000Z\r\nDTEND:20261212T110000Z\r\nSUMMARY:Meeting\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
assert request("PUT", calendar + "one.ics", event, {"Content-Type": "text/calendar"})[0] == 201
status, _, error = request("PUT", calendar + "duplicate.ics", event, {"Content-Type": "text/calendar"})
assert status == 403 and ET.fromstring(error).find(f"{{{CAL}}}no-uid-conflict") is not None
assert request("PUT", calendar + "one.ics", event.replace(b"UID:wire-event", b"UID:changed"), {"Content-Type": "text/calendar"})[0] == 403
types = propfind(calendar, "<d:resourcetype/><c:supported-calendar-component-set/>")
assert types.find(f".//{{{CAL}}}calendar") is not None
assert request("GET", calendar + "one.ics")[2] == event

status, _, busy = request("REPORT",calendar,b'<c:free-busy-query xmlns:c="urn:ietf:params:xml:ns:caldav"><c:time-range start="20261212T000000Z" end="20261213T000000Z"/></c:free-busy-query>',{"Depth":"1","Content-Type":"application/xml"})
assert status==200 and b"FREEBUSY:20261212T100000Z/20261212T110000Z" in busy and b"Meeting" not in busy,(status,busy)

def report(path, name, inner, namespace=DAV):
    body = f'<r:{name} xmlns:r="{namespace}" xmlns:d="DAV:" xmlns:c="{CAL}" xmlns:a="{CARD}">{inner}</r:{name}>'.encode()
    status, _, data = request("REPORT", path, body, {"Depth": "1", "Content-Type": "application/xml"})
    assert status == 207, (status, data)
    return ET.fromstring(data)


query = '<d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:time-range start="20261212T100000Z" end="20261212T110000Z"/></c:comp-filter></c:comp-filter></c:filter>'
found = report(calendar, "calendar-query", query, CAL)
assert found.find(f".//{{{CAL}}}calendar-data").text.replace("\n", "\r\n").encode() == event
assert len(found.findall(f"{{{DAV}}}response")) == 1
empty = report(calendar, "calendar-query", query.replace("20261212", "20261213"), CAL)
assert len(empty.findall(f"{{{DAV}}}response")) == 0
found = report(calendar, "calendar-multiget", f'<d:prop><d:getetag/><c:calendar-data/></d:prop><d:href>{calendar}one.ics</d:href><d:href>{calendar}missing.ics</d:href>', CAL)
assert len(found.findall(f"{{{DAV}}}response")) == 2
assert found.findall(f"{{{DAV}}}response")[1].find(f"{{{DAV}}}status").text.endswith("404 Not Found")
sync_request = '<d:sync-token>{}</d:sync-token><d:sync-level>1</d:sync-level><d:prop><d:getetag/></d:prop>'
initial = report(calendar, "sync-collection", sync_request.format(""))
token = initial.find(f"{{{DAV}}}sync-token").text
assert len(initial.findall(f"{{{DAV}}}response")) == 1
assert request("PUT", calendar + "one.ics", event.replace(b"SUMMARY:Meeting", b"SUMMARY:Changed"), {"Content-Type": "text/calendar"})[0] == 204
assert request("PUT", calendar + "two.ics", event.replace(b"UID:wire-event", b"UID:second"), {"Content-Type": "text/calendar"})[0] == 201
assert request("PUT", calendar + "three.ics", event.replace(b"UID:wire-event", b"UID:third"), {"Content-Type": "text/calendar"})[0] == 201
assert request("DELETE", calendar + "one.ics")[0] == 204
page = report(calendar, "sync-collection", sync_request.format(token) + '<d:limit><d:nresults>1</d:nresults></d:limit>')
seen = set()
while True:
    rows = page.findall(f"{{{DAV}}}response")
    for row in rows:
        href = row.find(f"{{{DAV}}}href").text
        if href != calendar:
            assert href not in seen
            seen.add(href)
            if href.endswith("one.ics"):
                assert row.find(f"{{{DAV}}}status").text.endswith("404 Not Found")
    token = page.find(f"{{{DAV}}}sync-token").text
    partial = any(row.find(f"{{{DAV}}}status") is not None and row.find(f"{{{DAV}}}status").text.endswith("507 Insufficient Storage") for row in rows)
    if not partial:
        break
    page = report(calendar, "sync-collection", sync_request.format(token) + '<d:limit><d:nresults>1</d:nresults></d:limit>')
assert seen == {calendar + name for name in ("one.ics", "two.ics", "three.ics")}
assert len(report(calendar, "sync-collection", sync_request.format(token)).findall(f"{{{DAV}}}response")) == 0
assert request("DELETE", calendar)[0] == 204

book = addressbook_home + "wire-test/"
create_book = f'<d:mkcol xmlns:d="DAV:" xmlns:a="{CARD}"><d:set><d:prop><d:resourcetype><d:collection/><a:addressbook/></d:resourcetype><d:displayname>Contacts</d:displayname></d:prop></d:set></d:mkcol>'.encode()
assert request("MKCOL", book, create_book, {"Content-Type": "application/xml"})[0] == 201
card = b"BEGIN:VCARD\r\nVERSION:4.0\r\nUID:wire-contact\r\nFN:Alice\r\nEMAIL:alice@example.test\r\nEND:VCARD\r\n"
assert request("PUT", book + "one.vcf", card, {"Content-Type": "text/vcard"})[0] == 201
assert request("GET", book + "one.vcf")[2] == card
found = report(book, "addressbook-query", '<d:prop><a:address-data/></d:prop><a:filter><a:prop-filter name="FN"><a:text-match match-type="equals">ALICE</a:text-match></a:prop-filter></a:filter>', CARD)
assert found.find(f".//{{{CARD}}}address-data").text.replace("\n", "\r\n").encode() == card
wrong_token = f'<d:sync-collection xmlns:d="DAV:">{sync_request.format(token)}</d:sync-collection>'.encode()
status, _, error = request("REPORT", book, wrong_token, {"Content-Type": "application/xml"})
assert status == 403 and ET.fromstring(error).find(f"{{{DAV}}}valid-sync-token") is not None
assert request("DELETE", book)[0] == 204
print("Independent WebDAV, calendar and address-book HTTP checks passed")

"""Independent HTTPS/pyspnego client. Private fixture credentials arrive on stdin."""
import base64
import hashlib
import http.client
import json
import re
import ssl
import struct
import sys
import time
import xml.etree.ElementTree as ET
import spnego
from spnego.channel_bindings import GssChannelBindings
from cryptography import x509

fixture = json.load(sys.stdin)
port = int(sys.argv[1])
tls = ssl._create_unverified_context()  # Ephemeral test fixture certificate only.
if len(sys.argv) > 2 and sys.argv[2] in ("notifications", "table-budget", "sync-state", "fast-transfer", "fx-sequence", "hierarchy-sync", "contents-sync", "replica-ids", "replica-holes", "hard-deletes", "hierarchy-deletes", "message-moves", "collector-read", "folder-uploads"):
    import mapi_clients
    mapi_clients.run(port, fixture, tls, mode=sys.argv[2])
    sys.exit(0)
OUTLOOK = "http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006"
RESULT = "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a"


def document(email=None):
    return (f'<Autodiscover xmlns="{OUTLOOK}"><Request><EMailAddress>{email or fixture["email"]}</EMailAddress>'
            f'<AcceptableResponseSchema>{RESULT}</AcceptableResponseSchema></Request></Autodiscover>').encode()


def send(connection, token=None, body=None, delay=0):
    headers = {"Content-Type": "text/xml", "X-MapiHttpCapability": "1"}
    if token is not None:
        headers["Authorization"] = "NTLM " + base64.b64encode(token).decode()
    payload = body or document()
    if delay:
        connection.putrequest("POST", "/autodiscover/autodiscover.xml")
        for name, value in headers.items():
            connection.putheader(name, value)
        connection.putheader("Content-Length", str(len(payload)))
        connection.endheaders()
        time.sleep(delay)
        connection.send(payload)
    else:
        connection.request("POST", "/autodiscover/autodiscover.xml", payload, headers)
    response = connection.getresponse()
    return response.status, dict((name.lower(), value) for name, value in response.getheaders()), response.read()


def negotiate(password=None, bindings=True, hostname="mail.example.test", alter=None, delay=0):
    connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=30, context=tls)
    connection.connect()
    certificate = connection.sock.getpeercert(binary_form=True)
    algorithm = x509.load_der_x509_certificate(certificate).signature_hash_algorithm
    algorithm = algorithm.name if algorithm and algorithm.name not in ("md5", "sha1") else "sha256"
    endpoint = hashlib.new(algorithm, certificate).digest()
    binding = GssChannelBindings(application_data=b"tls-server-end-point:" +
                                (endpoint if bindings is True else b"0" * 32)) if bindings is not None else None
    client = spnego.client(fixture["email"], password or fixture["password"], protocol="ntlm",
                           hostname=hostname, service="HTTP", channel_bindings=binding)
    status, headers, _ = send(connection, client.step(), delay=delay)
    assert status == 401, status
    encoded = re.search(r"(?:^|,\s*)NTLM\s+([A-Za-z0-9+/=]+)", headers["www-authenticate"])
    assert encoded, "NTLM challenge missing"
    authenticate = client.step(base64.b64decode(encoded[1]))
    assert client.complete
    token = bytearray(authenticate)
    if alter == "mic":
        flags = struct.unpack_from("<I", token, 60)[0]
        token[72 if flags & 0x02000000 else 64] ^= 1
    status, headers, body = send(connection, token)
    return connection, authenticate, status, headers, body


connection, token, status, headers, body = negotiate(delay=0.1)
assert status == 200, (status, body[:200])
root = ET.fromstring(body)
assert root.find(f".//{{{RESULT}}}AutoDiscoverSMTPAddress").text == fixture["email"]
assert str(fixture["owner"]) in root.find(f".//{{{RESULT}}}MailStore/{{{RESULT}}}ExternalUrl").text
assert send(connection)[0] == 200
assert send(connection, body=document("alice@example.test"))[0] == 403
connection.close()

import http_slow_clients
http_slow_clients.run(port, tls)

import mapi_clients
mapi_clients.run(port, fixture, tls)

import ews_clients
ews_clients.run(port, fixture, tls)

import eas_clients
eas_clients.run(port, fixture, tls)

for options in [{"bindings": False}, {"bindings": None}, {"hostname": "wrong.example.test"},
                {"alter": "mic"}, {"password": fixture["primary_password"]}]:
    connection, original, status, _, _ = negotiate(**options)
    assert status == 401, (options.keys(), status)
    # A failed proof consumes its challenge; the original token cannot be retried.
    assert send(connection, original)[0] == 401
    connection.close()

connection, _, status, _, _ = negotiate()
assert status == 200
management = http.client.HTTPSConnection("127.0.0.1", port, timeout=30, context=tls)
basic = base64.b64encode((fixture["email"] + ":" + fixture["primary_password"]).encode()).decode()
management.request("DELETE", "/api/credentials/" + fixture["credential"], headers={"Authorization": "Basic " + basic})
response = management.getresponse()
assert response.status == 204
response.read()
management.close()
assert send(connection)[0] == 401
connection.close()
connection, _, status, _, _ = negotiate()
assert status == 401
connection.close()
print("Independent Exchange Autodiscover, NTLMv2, MIC, TLS binding, isolation and live revocation checks passed.")

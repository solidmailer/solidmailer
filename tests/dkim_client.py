"""Verify native signatures with an independent implementation and mock DNS."""
import base64
import json
import sys

import dkim

fixture = json.load(sys.stdin)
raw = base64.b64decode(fixture["raw"])
expected = f'sm1._domainkey.{fixture["domain"]}'.encode()


def dns(name, timeout=5):
    assert name.rstrip(b".") == expected, name
    return ("v=DKIM1; k=rsa; p=" + fixture["public_key"]).encode()


assert dkim.verify(raw, dnsfunc=dns)
assert not dkim.verify(raw.replace(b"Integrity test", b"Tampered subject"), dnsfunc=dns)
assert not dkim.verify(raw.replace(b"Signed body.", b"Tampered body."), dnsfunc=dns)
assert b"\r\nBcc:" not in raw
print("Independent DKIM signature, alignment, tampering and Bcc checks passed")

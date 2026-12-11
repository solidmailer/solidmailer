"""Exercise real TLS request framing and shared HTTP admission limits."""
import http.client
import time


def run(port, tls):
    stalled = []
    try:
        for _ in range(8):
            connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=3, context=tls)
            connection.connect()
            stalled.append(connection)
            connection.putrequest("POST", "/api/login")
            connection.putheader("Content-Type", "application/json")
            connection.putheader("Content-Length", "100")
            connection.endheaders()
        time.sleep(0.2)
        # A client withholding its body must not occupy a handler slot.
        probe = http.client.HTTPSConnection("127.0.0.1", port, timeout=2, context=tls)
        try:
            started = time.monotonic()
            probe.request("GET", "/healthz")
            response = probe.getresponse()
            assert response.status == 200, response.status
            response.read()
            assert time.monotonic() - started < 2
        finally:
            probe.close()
    finally:
        for connection in stalled:
            connection.close()

    connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=3, context=tls)
    try:
        connection.request("POST", "/api/login", iter([b"x" * 10000, b"y" * 10000]),
                           {"Content-Type": "application/json"}, encode_chunked=True)
        response = connection.getresponse()
        assert response.status == 413, response.status
        response.read()
    finally:
        connection.close()
    print("Independent TLS slow-body isolation and chunked request bounds passed.")

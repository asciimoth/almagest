"""Compare the native fallback listener with Xray 25.3.6 on the same rules."""
import concurrent.futures
import json
import socket
import ssl
import struct
import subprocess
import threading
from pathlib import Path
from uuid import UUID, uuid4


fallback_open = threading.Event()


# Each service echoes the bytes it receives and identifies its listening port.
def echo(listener, port):
    while True:
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(5)
            data = b""
            while b"probe-end" not in data or (b"HTTP/1.1" in data and not data.endswith(b"\r\n\r\n")):
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
                if data == b"hold-open":
                    fallback_open.set()
            conn.sendall(str(port).encode() + b":" + data)


for port in range(18120, 18126):
    listener = socket.create_server(("127.0.0.1", port))
    threading.Thread(target=echo, args=(listener, port), daemon=True).start()


def connect(port, name, alpn):
    context = ssl.create_default_context(cafile="ca.pem")
    if alpn:
        context.set_alpn_protocols([alpn])
    return context.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5),
                               server_hostname=name)


def request(port, name, alpn, data):
    with connect(port, name, alpn) as conn:
        return exchange(conn, data)


def exchange(conn, data):
    conn.sendall(data)
    with conn.makefile("rb") as response:
        return response.read()


def http(path):
    return f"GET {path} HTTP/1.1\r\nHost: vless.test\r\nConnection: close\r\nX-Probe: probe-end\r\n\r\n".encode()


def decode_proxy(data, version, source_port, listener_port):
    if version == 1:
        line, data = data.split(b"\r\n", 1)
        assert line == f"PROXY TCP4 127.0.0.1 127.0.0.1 {source_port} {listener_port}".encode(), line
    elif version == 2:
        assert data[:12] == b"\r\n\r\n\0\r\nQUIT\n", data
        assert data[12:16] == b"\x21\x11\0\x0c", data
        assert data[16:24] == b"\x7f\0\0\x01" * 2, data
        assert struct.unpack("!HH", data[24:28]) == (source_port, listener_port), data
        data = data[28:]
    return data


cases = [
    ("other.test", "", "/", 18120, 0),
    ("other.test", "", "/path?key=value", 18121, 0),
    ("vless.test", "", "/", 18122, 0),
    ("vless.test", "http/1.1", "/", 18123, 0),
    ("www.less.test", "", "/", 18121, 0),
    ("www.vless.test", "", "/", 18122, 0),
    ("www.vless.test", "h2", "/path", 18124, 0),
    ("vless.test", "http/1.1", "/path", 18125, 0),
    ("vless.test", "http/1.1", "/proxy1", 18123, 0),
    ("other.test", "", "/proxy1", 18120, 1),
    ("other.test", "", "/proxy2", 18120, 2),
]
for name, alpn, path, expected, version in cases:
    for port in (14100, 14101):
        data = http(path)
        with connect(port, name, alpn) as conn:
            source_port = conn.getsockname()[1]
            result = exchange(conn, data)
        label, body = result.split(b":", 1)
        assert int(label) == expected, (port, name, alpn, path, result)
        assert decode_proxy(body, version, source_port, port) == data, result

identity = UUID(json.loads(Path("protected_alm.hujson").read_text())["Secrets"]["peer"]["Value"])
# The requested proxy destination exists only in the graph. Authentication
# failure must send these bytes to the fixed default service instead.
unknown = b"\0" + uuid4().bytes + b"\0\x01" + struct.pack("!H", 18090) + b"\x02\x14target.almagest.test" + b"probe-end"
for data in (b"probe-end", b"\x01" + b"x" * 17 + b"probe-end", unknown):
    for port in (14100, 14101):
        assert request(port, "other.test", "", data) == b"18120:" + data

# After a known UUID, decoding errors and flow errors close the connection.
for data in (b"\0" + identity.bytes + b"\0\xffprobe-end",
             b"\0" + identity.bytes + b"\x12\x0a\x10xtls-rprx-vision\x01\x00\x50\x01\x7f\0\0\x01probe-end"):
    for port in (14100, 14101):
        with connect(port, "other.test", "") as conn:
            try:
                response = exchange(conn, data)
            except (ConnectionResetError, ssl.SSLError):
                response = b""
        assert response == b"", f"listener {port} returned {len(response)} bytes"

for port, expected in ((14100, b"Fallback target"), (14101, b"Xray target")):
    response = request(port, "other.test", "", http("/graph-only"))
    assert b"200" in response.split(b"\r\n", 1)[0] and expected in response, response

# Wait until the fallback service receives the first bytes. Keep that relay
# open until an authenticated Xray request completes on the same listener.
with connect(14100, "other.test", "") as conn:
    conn.sendall(b"hold-open")
    assert fallback_open.wait(5), "fallback service did not receive the first bytes"
    body = subprocess.check_output(["curl", "--fail", "--silent", "--show-error", "--max-time", "4",
                                    "--noproxy", "", "--socks5-hostname", "127.0.0.1:14103",
                                    "http://target.almagest.test:18090/"])
    assert body.rstrip(b"\n") == b"Almagest target", body
    conn.sendall(b"probe-end")
    with conn.makefile("rb") as response:
        assert response.read() == b"18120:hold-openprobe-end"

with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    results = list(pool.map(lambda _: request(14100, "other.test", "", http("/")), range(8)))
    assert all(result.startswith(b"18120:") for result in results)

# Vision still authenticates on a listener that also has fallback rules.
for port in (12040, 12041):
    assert request(port, "vless.test", "", http("/")) == b"18122:" + http("/")

print("fallback selection and authentication match Xray 25.3.6")

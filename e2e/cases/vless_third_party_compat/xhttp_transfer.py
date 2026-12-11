"""Check a split HTTP tunnel through a SOCKS listener."""
import base64
import json
import re
import socket
import socketserver
import ssl
import struct
import sys
from contextlib import closing
from http.client import HTTPConnection
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4

CANCEL_BYTE = b"\xff"
CANCEL_REPLY = CANCEL_BYTE * 1024


def read(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        assert chunk, "unexpected EOF"
        data.extend(chunk)
    return bytes(data)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while data := self.request.recv(8192):
                if data.startswith(CANCEL_BYTE):
                    # Send only the start of the reply and keep reading until
                    # the tunnel closes the target connection.
                    try:
                        self.request.sendall(CANCEL_REPLY)
                        while self.request.recv(8192):
                            pass
                    finally:
                        print("partial transfer closed", flush=True)
                    return
                self.request.sendall(data)
        except ConnectionError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ReverseProxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def forward_headers(self):
        return {key: self.headers[key] for key in ("Host", "Referer", "Content-Type") if key in self.headers}

    def forward(self, body=None):
        backend = HTTPConnection("127.0.0.1", self.server.backend_port, timeout=5)
        try:
            backend.request(self.command, self.path, body=body, headers=self.forward_headers())
            upstream = backend.getresponse()
            self.log_message("%s %s %s -> HTTP/1.%d %d %s", self.command, self.path,
                             getattr(self.connection, "selected_alpn_protocol", lambda: "cleartext")(), upstream.version - 10,
                             upstream.status, upstream.getheader("Transfer-Encoding", ""))
            self.send_response(upstream.status)
            if upstream.chunked:
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                while data := upstream.read1(8192):
                    self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            else:
                data = upstream.read()
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        except (ConnectionError, TimeoutError, ssl.SSLEOFError):
            self.close_connection = True
        finally:
            backend.close()

    def do_GET(self):
        self.forward()

    def do_POST(self):
        self.forward(self.rfile.read(int(self.headers["Content-Length"])))


class LayoutProxy(ReverseProxy):
    def forward_headers(self):
        return {key: value for key, value in self.headers.items() if key.lower() != "connection"}

    def inspect(self):
        upload, download = (self.server.layout[leg] for leg in ("upload", "download"))
        parts = urlsplit(self.path)
        query = {key: values[0] for key, values in parse_qs(parts.query).items()}
        cookies = {name: value.value for name, value in SimpleCookie(self.headers.get("Cookie", "")).items()}
        fields = {"query": query, "cookie": cookies, "header": self.headers}
        seq = fields[upload["seqPlacement"]].get("x_seq")
        layout = upload if seq is not None else download
        assert self.command == (upload["uplinkHTTPMethod"] if seq is not None else "GET")
        assert parts.path == layout["path"], f"wrong path: {parts.path}"
        assert self.headers["X-Layout"] == layout["headers"]["X-Layout"]
        session_keys = {"query": "x_session", "header": "X-Session", "cookie": "link"}
        placement = layout["sessionIDPlacement"]
        session = fields[placement][session_keys[placement]]
        assert re.fullmatch("[0-9a-f]{12}", session), f"wrong session ID: {session}"
        padding_place = layout["xPaddingPlacement"]
        padding_key = "X-Padding" if padding_place == "header" else "x_padding"
        padding = fields[padding_place][padding_key]
        bounds = [int(n) for n in str(layout["xPaddingBytes"]).split("-")]
        assert bounds[0] <= len(padding) <= bounds[-1], f"wrong padding size: {len(padding)}"
        assert set(padding) == {"X"}, "wrong padding bytes"
        assert not int(self.headers.get("Content-Length", 0)), "unexpected HTTP request body"
        if seq is None:
            print(f"download {session}", flush=True)
        else:
            assert seq.isdecimal(), f"wrong sequence: {seq}"
            carrier = upload["uplinkDataPlacement"]
            prefix = "X-Data-" if carrier == "header" else "x_data_"
            chunk_fields = fields[carrier]
            count = sum(key.lower().startswith(prefix.lower()) for key in chunk_fields)
            chunks = [chunk_fields[prefix + str(i)] for i in range(count)]
            assert chunks and all(len(chunk) == 128 for chunk in chunks[:-1]) and 0 < len(chunks[-1]) <= 128
            encoded = "".join(chunks)
            decoded = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
            assert 0 < len(decoded) <= 1024
            print(f"upload {seq} {session}", flush=True)
        self.forward()

    do_GET = inspect
    do_PUT = inspect


class PacketProxy(ReverseProxy):
    def do_POST(self):
        self.inspect(int(self.headers["Content-Length"]))
        super().do_POST()

    def do_GET(self):
        self.inspect(0)
        super().do_GET()

    def inspect(self, size):
        print(f"packet {self.command} {urlsplit(self.path).path} {self.request_version} {size}", flush=True)


def verify_packet_ranges(log, count):
    downloads = set()
    uploads = {}
    for line in log.read_text().splitlines():
        if not line.startswith("packet "):
            continue
        _, method, path, version, size = line.split()
        assert version == "HTTP/1.1", line
        session, *sequence = path.removeprefix("/packet/").split("/")
        if method == "GET":
            downloads.add(session)
            continue
        assert len(sequence) == 1 and 0 < int(size) <= 1024, line
        uploads.setdefault(session, {})[int(sequence[0])] = int(size)
    assert len(downloads) == count and downloads == uploads.keys(), log
    for sizes in uploads.values():
        assert {0, 1, 2} <= sizes.keys() and 768 <= max(sizes.values()) <= 1024, sizes


def verify_layout(log):
    downloads = []
    uploads = {}
    for line in log.read_text().splitlines():
        if line.startswith("download "):
            downloads.append(line.split()[1])
        elif line.startswith("upload "):
            _, seq, session = line.split()
            uploads.setdefault(session, set()).add(int(seq))
    assert len(downloads) == len(set(downloads)) == 2, f"expected two distinct downloads in {log}"
    assert set(downloads) == uploads.keys(), f"upload and download sessions differ in {log}"
    assert all({0, 1, 2} <= values for values in uploads.values()), f"missing numbered uploads in {log}"


def reject_layout(port):
    # Keep the route and upload sequence valid, but send the session ID in the query.
    backend = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        backend.request("GET", "/layout-header?x_session=abcdef012345&x_seq=0", headers={
            "Host": "vless.test", "X-Layout": "header", "X-Padding": "X" * 220, "X-Data-0": "YQ",
        })
        assert backend.getresponse().status == 404
    finally:
        backend.close()

    backend = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        backend.request("GET", "/layout-download?x_padding=" + "X" * 128, headers={
            "Host": "vless.test", "X-Layout": "download", "Cookie": "link=abcdef012345",
        })
        assert backend.getresponse().status == 400
    finally:
        backend.close()


def transfer(port, target):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
        client.sendall(b"\x05\x01\x00")
        assert read(client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", target))
        version, status, _, family = read(client, 4)
        assert (version, status) == (5, 0), f"SOCKS port {port} returned status {status}"
        size = read(client, 1)[0] if family == 3 else {1: 4, 4: 16}[family]
        read(client, size + 2)

        # In packet-up each write needs multiple numbered POSTs. Read each
        # reply while the upload is still open, before sending the next write.
        for start in (0, 64):
            data = b"".join(bytes([value]) * 256 for value in range(start, start + 16))
            client.sendall(data)
            assert read(client, len(data)) == data
        # Close the SOCKS connection with a transfer still in progress.
        client.sendall(CANCEL_BYTE * 32768)
        assert read(client, len(CANCEL_REPLY)) == CANCEL_REPLY


def upload_before_download(port, target):
    links = json.loads(Path("routing-links.json").read_text())
    identity = UUID(urlsplit(links["xhttp1-cleartext"]).username)
    path = f"/packet/{uuid4()}"
    request = b"\x00" + identity.bytes + b"\x00\x01" + struct.pack("!H", target) + b"\x01\x7f\x00\x00\x01"
    headers = {"Host": "vless.test", "Referer": "http://vless.test/?x_padding=" + "X" * 128}

    # Both uploads must receive an acknowledgement before the GET is issued.
    with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as peer:
        for sequence, data in ((1, b"second"), (0, request + b"first")):
            peer.request("POST", f"{path}/{sequence}", body=data, headers=headers)
            reply = peer.getresponse()
            assert reply.status == 200, (port, sequence, reply.status)
            reply.read()
        peer.request("GET", path, headers=headers)
        reply = peer.getresponse()
        assert reply.status == 200, (port, reply.status)
        assert reply.read(13) == b"\x00\x00firstsecond"


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        with Server(("127.0.0.1", int(sys.argv[2])), Echo) as server:
            server.serve_forever()
    elif sys.argv[1] == "proxy":
        with ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), ReverseProxy) as proxy:
            proxy.backend_port = int(sys.argv[3])
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain("server.pem", "server.key")
            tls.set_alpn_protocols(["http/1.1"])
            proxy.socket = tls.wrap_socket(proxy.socket, server_side=True)
            proxy.serve_forever()
    elif sys.argv[1] == "layout-proxy":
        port = int(sys.argv[2])
        with ThreadingHTTPServer(("127.0.0.1", port), LayoutProxy) as proxy:
            proxy.layout = json.loads(Path(f"xhttp-layout-{port}.json").read_text())
            proxy.backend_port = proxy.layout["backend"]
            proxy.serve_forever()
    elif sys.argv[1] == "packet-proxy":
        with ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), PacketProxy) as proxy:
            proxy.backend_port = int(sys.argv[3])
            proxy.serve_forever()
    elif sys.argv[1] == "verify-packet-ranges":
        verify_packet_ranges(Path(sys.argv[2]), int(sys.argv[3]))
    elif sys.argv[1] == "verify-packet-links":
        imported, exported = (parse_qs(urlsplit(link).query) for link in sys.argv[2:])
        assert "alpn" not in imported and exported["alpn"] == ["http/1.1"]
        extra = json.loads(exported["extra"][0])
        assert extra["scMaxEachPostBytes"] == "768-1024", extra
        assert extra["scMinPostsIntervalMs"] == "5-15", extra
    elif sys.argv[1] == "reject-layout":
        reject_layout(int(sys.argv[2]))
    elif sys.argv[1] == "verify-layout":
        verify_layout(Path(sys.argv[2]))
    elif sys.argv[1] == "upload-before-download":
        for port in map(int, sys.argv[3:]):
            upload_before_download(port, int(sys.argv[2]))
    else:
        for port in map(int, sys.argv[2:]):
            for _ in range(2):
                transfer(port, int(sys.argv[1]))

"""Check a split HTTP tunnel through a SOCKS listener."""
import socket
import socketserver
import ssl
import struct
import sys
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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

    def forward(self, body=None):
        backend = HTTPConnection("127.0.0.1", self.server.backend_port, timeout=5)
        try:
            headers = {key: self.headers[key] for key in ("Host", "Referer", "Content-Type") if key in self.headers}
            backend.request(self.command, self.path, body=body, headers=headers)
            upstream = backend.getresponse()
            self.log_message("%s %s %s -> HTTP/1.%d %d %s", self.command, self.path,
                             self.connection.selected_alpn_protocol(), upstream.version - 10,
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
    else:
        for port in map(int, sys.argv[2:]):
            for _ in range(2):
                transfer(port, int(sys.argv[1]))

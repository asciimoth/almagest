"""Serve the ECH HTTPS record for the controlled resolver profile."""

import base64
import socket
import ssl
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

QUESTION = b"\x06config\x05vless\x04test\x00\x00\x41\x00\x01"
TTL = 1
DNS_MEDIA_TYPE = "application/dns-message"


def lookup(query, transport):
    if query[12:12 + len(QUESTION)] != QUESTION:
        return None
    record = Path("matrix-ech-dns-record").read_text().strip()
    config = b"\x00\x00" if record == "invalid" else base64.b64decode(record)
    answer = b""
    if config:
        svc = b"\x00\x01\x00" + struct.pack("!HH", 5, len(config)) + config
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 65, 1, TTL, len(svc)) + svc
    header = struct.pack("!HHHHH", 0x8180, 1, bool(answer), 0, 0)
    print(f"HTTPS query over {transport}", flush=True)
    return query[:2] + header + QUESTION + answer


class DoH(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/dns-query" or self.headers.get("Content-Type") != DNS_MEDIA_TYPE:
            self.send_error(400)
            return
        size = int(self.headers.get("Content-Length", "0"))
        response = lookup(self.rfile.read(size), "DoH")
        if response is None:
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header("Content-Type", DNS_MEDIA_TYPE)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


with (ThreadingHTTPServer(("127.0.0.1", 20684), DoH) as doh,
      socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("ech-resolver.pem", "server.key")
    doh.socket = tls.wrap_socket(doh.socket, server_side=True)
    listener.bind(("127.0.0.1", 20683))
    threading.Thread(target=doh.serve_forever, daemon=True).start()
    while True:
        query, peer = listener.recvfrom(4096)
        response = lookup(query, "UDP")
        if response is not None:
            listener.sendto(response, peer)

"""TLS 1.3 target for concurrent REALITY handshakes and Xray target probes."""
import socketserver
import ssl
import sys

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
port, cert, *alpn = sys.argv[1:] or ["18096", "signed-target.pem"]
context.load_cert_chain(cert, "server.key")
if alpn:
    context.set_alpn_protocols(alpn)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            with context.wrap_socket(self.request, server_side=True) as conn:
                if conn.recv(4096):
                    conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            # REALITY closes the target after reading its server handshake.
            pass


with socketserver.ThreadingTCPServer(("127.0.0.1", int(port)), Handler) as server:
    server.serve_forever()

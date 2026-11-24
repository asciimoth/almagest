"""TLS 1.3 target for concurrent REALITY handshakes and Xray target probes."""
import socketserver
import ssl

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.load_cert_chain("signed-target.pem", "server.key")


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


with socketserver.ThreadingTCPServer(("127.0.0.1", 18096), Handler) as server:
    server.serve_forever()

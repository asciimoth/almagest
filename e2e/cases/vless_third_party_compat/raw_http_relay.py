"""Fragment the Xray RAW request and send the final byte with VLESS data."""
import socket
import socketserver
import threading
import time


def forward(src, dst):
    try:
        while data := src.recv(8192):
            dst.sendall(data)
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass


class Relay(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        start = self.rfile.readline(8192)
        if not start:
            return
        assert start == b"GET /raw-header HTTP/1.1\r\n", start
        header = bytearray(start)
        headers = {}
        while True:
            line = self.rfile.readline(8192)
            header.extend(line)
            if line == b"\r\n":
                break
            name, _, value = line.partition(b":")
            assert name and value, line
            headers[name.lower()] = value.strip()
        assert headers[b"host"] == b"route.test", headers
        # Version, UUID, empty addons, TCP command, port, and IPv4 destination.
        request = self.rfile.read(26)
        assert request[:1] == b"\x00" and request[-5:] == b"\x01\x7f\x00\x00\x01", request
        with socket.create_connection(("127.0.0.1", 20320), timeout=5) as backend:
            backend.sendall(header[:8])
            time.sleep(0.05)
            backend.sendall(header[8:-1])
            time.sleep(0.05)
            backend.sendall(header[-1:] + request)
            upload = threading.Thread(target=self.upload, args=(backend,), daemon=True)
            upload.start()
            forward(backend, self.request)
            upload.join()

    def upload(self, backend):
        try:
            while data := self.rfile.read1(8192):
                backend.sendall(data)
            backend.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


with Server(("127.0.0.1", 20324), Relay) as server:
    server.serve_forever()

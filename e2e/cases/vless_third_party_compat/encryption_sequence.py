"""Check a full and resumed VLESS encryption handshake in each direction."""
import socket
import socketserver
import subprocess
import threading
from contextlib import contextmanager, suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Queue

TARGET = ("127.0.0.1", 20340)
BODY = b"Encryption sequence target"
# The full server hello contains the key exchange, ticket and fixed padding.
FULL_HELLO_SIZE = 1136 + 32 + 35


def forward(source, destination):
    size = 0
    while True:
        try:
            data = source.recv(8192)
        except ConnectionResetError:
            return size, True
        except OSError:
            return size, False
        if not data:
            with suppress(OSError):
                destination.shutdown(socket.SHUT_WR)
            return size, True
        try:
            destination.sendall(data)
        except OSError:
            return size, False
        size += len(data)


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        with socket.create_connection(("127.0.0.1", self.server.upstream), timeout=5) as upstream:
            uploaded = Queue()
            upload = threading.Thread(
                target=lambda: uploaded.put(forward(self.request, upstream)), daemon=True,
            )
            upload.start()
            reply, finished = forward(upstream, self.request)
            # The peer's reply is complete. Stop reading from the client even
            # if it keeps its upload open after a rejected handshake.
            with suppress(OSError):
                self.request.shutdown(socket.SHUT_RD)
            upload.join()
            sent, _ = uploaded.get()
            self.server.transfers.put((sent, reply, finished))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port, upstream):
        self.upstream = upstream
        self.transfers = Queue()
        super().__init__(("127.0.0.1", port), Relay)


class Target(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, fmt, *args):
        pass


@contextmanager
def serving(server):
    with server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def request(socks):
    return subprocess.run([
        "curl", "--fail", "--silent", "--show-error", "--max-time", "8", "--noproxy", "",
        "--socks5-hostname", f"127.0.0.1:{socks}", f"http://{TARGET[0]}:{TARGET[1]}/",
    ], capture_output=True, check=False)


def check_handshakes(socks, relay):
    for resumed in (False, True):
        result = request(socks)
        assert result.returncode == 0, (socks, resumed, result.stderr)
        assert result.stdout == BODY, (socks, resumed)
        _, size, finished = relay.transfers.get(timeout=6)
        assert finished, (socks, "relay did not observe the server close")
        if resumed:
            # The resumed stream carries a 16-byte IV and the small response.
            assert 16 < size < FULL_HELLO_SIZE, (socks, size)
        else:
            assert size > FULL_HELLO_SIZE, (socks, size)


def check_rejections(target, relay, ports):
    for socks in ports:
        result = request(socks)
        sent, reply, finished = relay.transfers.get(timeout=6)
        # Verify that the handshake reached the same server as the valid one.
        assert sent > 16 and finished, (socks, sent, reply, finished)
        try:
            conn, _ = target.accept()
        except BlockingIOError:
            pass
        else:
            conn.close()
            raise AssertionError(f"rejected sequence on SOCKS port {socks} reached the destination")
        assert result.returncode in (52, 55, 56, 97), (socks, result.returncode, result.stderr)


with serving(Server(20334, 20331)) as xray, serving(Server(20335, 20330)) as almagest:
    with serving(ThreadingHTTPServer(TARGET, Target)):
        check_handshakes(20332, xray)
        check_handshakes(20333, almagest)

    # Any destination dial remains queued for accept even after the peer closes.
    with socket.create_server(TARGET) as target:
        target.setblocking(False)
        check_rejections(target, xray, range(20341, 20344))
        check_rejections(target, almagest, range(20344, 20347))

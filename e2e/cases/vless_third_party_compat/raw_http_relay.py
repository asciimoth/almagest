"""Inspect RAW HTTP and the first VLESS bytes in both directions."""
import json
import socket
import socketserver
import struct
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID


identity = UUID(urlsplit(json.loads(Path("routing-links.json").read_text())["raw-header"]).username).bytes


def read_header(reader, start):
    header = bytearray(start)
    headers = {}
    while True:
        line = reader.readline(8192)
        header.extend(line)
        if line == b"\r\n":
            return header, headers
        name, _, value = line.partition(b":")
        assert name and value, line
        headers[name.lower()] = value.strip()


class Relay(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        start = self.rfile.readline(8192)
        if not start:
            return
        graph = self.server.server_address[1] == 20324
        method, path, version = start.rstrip(b"\r\n").split(b" ")
        assert version == b"HTTP/1.1", start
        if graph:
            assert method == b"PUT" and path in (b"/raw-header", b"/raw-alt", b"/outside"), start
        else:
            assert method == b"PATCH" and path == b"/raw-peer", start
        header, headers = read_header(self.rfile, start)
        assert headers[b"host"] == b"route.test", headers
        assert headers[b"x-raw-request"] == (b"xray" if graph else b"almagest"), headers
        # Version, UUID, empty addons, TCP command, port, and IPv4 destination.
        request = self.rfile.read(26)
        assert request == b"\x00" + identity + b"\x00\x01" + struct.pack("!H", 18090 if graph else 18091) + b"\x01\x7f\x00\x00\x01", request
        with socket.create_connection(("127.0.0.1", 20320 if graph else 20327), timeout=5) as backend, backend.makefile("rb") as reader:
            if graph:
                backend.sendall(header[:8])
                time.sleep(0.05)
                backend.sendall(header[8:-1])
                time.sleep(0.05)
                header = header[-1:]
            backend.sendall(header + request)
            upload = threading.Thread(target=self.upload, args=(backend,), daemon=True)
            upload.start()
            try:
                response = reader.readline(8192)
            except ConnectionResetError:
                if path != b"/outside":
                    raise
                response = b""
            if path == b"/outside":
                assert not response, response
                print("rejected /outside", flush=True)
                self.request.shutdown(socket.SHUT_WR)
            else:
                assert response == b"HTTP/1.1 202 Accepted\r\n", response
                header, headers = read_header(reader, response)
                assert headers[b"x-raw-response"] == (b"almagest" if graph else b"xray"), headers
                reply = reader.read(2)
                assert reply == b"\x00\x00", reply
                print(f"exchanged {path.decode()} and 202", flush=True)
                self.request.sendall(header + reply)
                self.download(reader)
            upload.join()

    def download(self, reader):
        try:
            while data := reader.read1(8192):
                self.request.sendall(data)
            self.request.shutdown(socket.SHUT_WR)
        except OSError:
            pass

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


with Server(("127.0.0.1", 20324), Relay) as graph, Server(("127.0.0.1", 20328), Relay) as peer:
    thread = threading.Thread(target=peer.serve_forever, daemon=True)
    thread.start()
    graph.serve_forever()

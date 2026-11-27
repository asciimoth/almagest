"""Check Xray mKCP masks and graph route replacement."""

import hashlib
import json
import selectors
import socket
import struct
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, suppress
from pathlib import Path


def read(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        assert chunk, ("unexpected EOF", len(data), size)
        data.extend(chunk)
    return bytes(data)


class Impairment:
    def __init__(self):
        self.dropped = False
        self.reordered = False
        self.held = None

    def forward(self, data, send):
        # Ignore ACKs and control packets. These datagrams carry application data.
        if len(data) > 800:
            if not self.dropped:
                self.dropped = True
                return
            if self.held is None and not self.reordered:
                self.held = data
                return
            if self.held is not None:
                send(data)
                send(self.held)
                self.held = None
                self.reordered = True
                return
        send(data)


def relay(stack, listen, backend):
    front = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    front.bind(("127.0.0.1", listen))
    selector = stack.enter_context(selectors.DefaultSelector())
    selector.register(front, selectors.EVENT_READ, None)
    peers = {}
    upload, download = Impairment(), Impairment()
    stop = threading.Event()

    def pump():
        with ExitStack() as upstream_sockets:
            while not stop.is_set():
                for key, _ in selector.select(timeout=0.1):
                    sock = key.fileobj
                    if sock == front:
                        data, addr = front.recvfrom(65536)
                        if addr not in peers:
                            upstream = upstream_sockets.enter_context(
                                socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            )
                            upstream.connect(("127.0.0.1", backend))
                            selector.register(upstream, selectors.EVENT_READ, addr)
                            peers[addr] = upstream
                        # A pending ICMP error from a replaced listener can
                        # surface on either operation on the connected socket.
                        with suppress(ConnectionRefusedError):
                            upload.forward(data, peers[addr].send)
                    else:
                        with suppress(ConnectionRefusedError):
                            download.forward(
                                sock.recv(65536),
                                lambda data, addr=key.data: front.sendto(data, addr),
                            )

    worker = stack.enter_context(ThreadPoolExecutor(max_workers=1)).submit(pump)

    def cleanup():
        stop.set()
        worker.result()

    stack.callback(cleanup)
    return upload, download


def dial(stack, port, target):
    client = stack.enter_context(
        socket.create_connection(("127.0.0.1", port), timeout=12)
    )
    client.sendall(b"\x05\x01\x00")
    assert read(client, 2) == b"\x05\x00"
    client.sendall(
        b"\x05\x01\x00\x01"
        + socket.inet_aton("127.0.0.1")
        + struct.pack("!H", target.getsockname()[1])
    )
    version, status, _, family = read(client, 4)
    size = read(client, 1)[0] if family == 3 else {1: 4, 4: 16}[family]
    read(client, size + 2)
    assert (version, status) == (5, 0)
    return client


def exchange(stack, port, target, size):
    client = dial(stack, port, target)
    client.sendall(b"first request")
    upstream = stack.enter_context(target.accept()[0])
    upstream.settimeout(12)
    assert read(upstream, 13) == b"first request"
    upstream.sendall(b"first reply")
    assert read(client, 11) == b"first reply"
    for source, destination, label in (
        (client, upstream, b"upload"),
        (upstream, client, b"download"),
    ):
        data = hashlib.shake_256(label).digest(size)
        source.sendall(data[: len(data) // 2])
        source.sendall(data[len(data) // 2 :])
        assert read(destination, len(data)) == data, label
    return client, upstream


def rejected(stack, port, target):
    client = dial(stack, port, target)
    client.sendall(b"mismatched mKCP transport")
    target.settimeout(2)
    try:
        conn, _ = target.accept()
    except TimeoutError:
        pass
    else:
        conn.close()
        raise AssertionError(f"mismatched mKCP transport via SOCKS port {port} reached the destination")
    finally:
        target.settimeout(12)


def check_seed_route():
    with ExitStack() as relays, ExitStack() as sockets:
        target = sockets.enter_context(socket.create_server(("127.0.0.1", 20358)))
        target.settimeout(12)
        old_sessions = []
        for listen, backend, socks in ((20352, 20350, 20354), (20353, 20351, 20355)):
            upload, download = relay(relays, listen, backend)
            try:
                old_sessions.append(exchange(sockets, socks, target, 192 * 1024))
                assert (
                    upload.dropped
                    and upload.reordered
                    and download.dropped
                    and download.reordered
                )
            except Exception as exc:
                raise AssertionError(
                    f"impaired transfer via SOCKS port {socks} failed"
                ) from exc
        rejected(sockets, 20356, target)
        rejected(sockets, 20357, target)
        print("replace")
        assert sys.stdin.readline().strip() == "replaced"
        # Replacing the client route closes its downstream SOCKS stream. Replacing
        # the server route closes the accepted target connection.
        for stream in (old_sessions[0][1], old_sessions[1][0]):
            try:
                assert not stream.recv(1), "old route still carried data"
            except ConnectionResetError:
                pass
        for port in (20354, 20355):
            client, upstream = exchange(sockets, port, target, 64 * 1024)
            # Close immediately after the last write. The carrier must deliver the
            # queued data before it reports EOF to the client.
            final = hashlib.shake_256(b"final reply").digest(32 * 1024)
            upstream.sendall(final)
            upstream.shutdown(socket.SHUT_WR)
            assert read(client, len(final)) == final, port
            assert client.recv(1) == b"", port


def check_masks(reimported=False):
    profiles = json.loads(Path("mkcp-masks.json").read_text())
    socks = profiles["socks"]
    if reimported:
        socks = {"reimported stack": [socks["stack"][0], profiles["reimportSocks"]]}
    with socket.create_server(("127.0.0.1", 20358)) as target:
        target.settimeout(12)
        for label, ports in socks.items():
            for port in ports:
                with ExitStack() as sockets:
                    try:
                        exchange(sockets, port, target, 64 * 1024)
                    except Exception as exc:
                        raise AssertionError(
                            f"mKCP {label} transfer via SOCKS port {port} failed"
                        ) from exc
        if reimported:
            return
        for ports in profiles["reject"].values():
            for port in ports:
                with ExitStack() as sockets:
                    rejected(sockets, port, target)


def check_additional_masks(phase):
    profiles = json.loads(Path("mkcp-additional-masks.json").read_text())
    with socket.create_server(("127.0.0.1", 20358)) as target:
        target.settimeout(12)
        for label, profile in profiles.items():
            ports = profile["socks"] if phase == "additional" else [profile[phase]]
            for port in ports:
                with ExitStack() as sockets:
                    try:
                        exchange(sockets, port, target, 8 * 1024)
                    except Exception as exc:
                        raise AssertionError(f"mKCP {label} {phase} via SOCKS port {port} failed") from exc
        if phase == "additional":
            for port in (21206, 21207):
                with ExitStack() as sockets:
                    rejected(sockets, port, target)


if __name__ == "__main__":
    match sys.argv[1:]:
        case []:
            check_seed_route()
        case ["masks"]:
            check_masks()
        case ["reimported"]:
            check_masks(reimported=True)
        case ["reference" | "additional" | "reimport" as phase]:
            check_additional_masks(phase)
        case _:
            raise SystemExit("usage: mkcp_transfer.py [masks|reimported|reference|additional|reimport]")

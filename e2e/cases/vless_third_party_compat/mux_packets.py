"""Check mixed SOCKS traffic on one VLESS carrier and close it during use."""

import errno
import select
import socket
import socketserver
import struct
import sys
import threading
import time
from contextlib import ExitStack, closing


def address(endpoint):
    return b"\x01" + socket.inet_aton(endpoint[0]) + struct.pack("!H", endpoint[1])


def read(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        assert chunk, "unexpected EOF"
        data.extend(chunk)
    return bytes(data)


def request(sock, command, endpoint):
    sock.sendall(b"\x05\x01\x00")
    assert read(sock, 2) == b"\x05\x00"
    sock.sendall(bytes((5, command, 0)) + address(endpoint))
    version, status, _, family = read(sock, 4)
    assert (version, status) == (5, 0), f"SOCKS command {command} returned {status}"
    size = read(sock, 1)[0] if family == 3 else {1: 4, 4: 16}[family]
    host, port = read(sock, size), struct.unpack("!H", read(sock, 2))[0]
    return socket.inet_ntoa(host) if family == 1 else None, port


class ForwardCarrier(socketserver.BaseRequestHandler):
    def handle(self):
        downstream = self.request
        with socket.create_connection(("127.0.0.1", backend), timeout=5) as upstream:
            self.server.carriers.append(downstream)
            peers = {downstream: upstream, upstream: downstream}
            try:
                while True:
                    readable, _, _ = select.select(peers, [], [])
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        peers[source].sendall(data)
            except OSError:
                # Shutting down the carrier can interrupt either direction.
                return


def udp_socket(stack):
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(5)
    return sock


def exchange_packets(control, client, targets):
    relay = request(control, 3, ("0.0.0.0", 0))
    packets = [(target, bytes((index,))) for index, target in enumerate(targets)]
    for target, payload in packets:
        client.sendto(bytes(3) + address(target.getsockname()) + payload, relay)
    senders = set()
    for target, expected in reversed(packets):
        payload, sender = target.recvfrom(256)
        assert payload == expected
        target.sendto(payload, sender)
        assert client.recv(256) == bytes(3) + address(target.getsockname()) + expected
        senders.add(sender)
    assert len(senders) == 1, f"expected one UDP socket for both destinations, got {senders}"
    return senders.pop()


def wait_udp_release(endpoint):
    deadline = time.monotonic() + 5
    with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as sock:
        while True:
            try:
                sock.bind(endpoint)
                return
            except OSError as error:
                if error.errno != errno.EADDRINUSE or time.monotonic() >= deadline:
                    raise AssertionError(f"UDP egress socket {endpoint} stayed open") from error
                time.sleep(0.05)


socks, forward, backend = map(int, sys.argv[1:])
with ExitStack() as stack:
    proxy = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", forward), ForwardCarrier))
    proxy.daemon_threads = True
    proxy.carriers = []
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    stack.callback(proxy.shutdown)

    listener = stack.enter_context(socket.socket())
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(5)
    tcp = stack.enter_context(socket.create_connection(("127.0.0.1", socks), timeout=5))
    request(tcp, 1, listener.getsockname())
    tcp.sendall(b"before UDP")
    peer = stack.enter_context(listener.accept()[0])
    peer.settimeout(5)
    assert read(peer, 10) == b"before UDP"

    targets = [udp_socket(stack), udp_socket(stack)]
    with ExitStack() as association:
        control = association.enter_context(socket.create_connection(("127.0.0.1", socks), timeout=5))
        sender = exchange_packets(control, udp_socket(association), targets)
        assert len(proxy.carriers) == 1, "TCP and UDP used different carriers"
    wait_udp_release(sender)

    peer.sendall(b"after UDP")
    assert read(tcp, 9) == b"after UDP"
    tcp.sendall(b"still open")
    assert read(peer, 10) == b"still open"
    control = stack.enter_context(socket.create_connection(("127.0.0.1", socks), timeout=5))
    sender = exchange_packets(control, udp_socket(stack), targets)
    assert len(proxy.carriers) == 1, "new UDP association did not reuse the carrier"
    proxy.carriers[0].shutdown(socket.SHUT_RDWR)
    assert not tcp.recv(1), "TCP client remained open after carrier loss"
    assert not peer.recv(1), "TCP destination remained open after carrier loss"
    wait_udp_release(sender)

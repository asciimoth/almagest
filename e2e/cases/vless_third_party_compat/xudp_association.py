"""Check addressed replies from Xray over one Almagest packet socket."""

import socket
import struct
from contextlib import ExitStack


def address(endpoint):
    host, port = endpoint
    return b"\x01" + socket.inet_aton(host) + struct.pack("!H", port)


with ExitStack() as stack:
    control = stack.enter_context(socket.create_connection(("127.0.0.1", 12113), timeout=5))
    replies = stack.enter_context(control.makefile("rb"))
    control.sendall(bytes.fromhex("05 01 00"))
    assert replies.read(2) == bytes.fromhex("05 00"), "SOCKS authentication"
    control.sendall(bytes.fromhex("05 03 00") + address(("0.0.0.0", 0)))
    assert replies.read(4) == bytes.fromhex("05 00 00 01"), "SOCKS UDP association"
    relay = (socket.inet_ntoa(replies.read(4)), struct.unpack("!H", replies.read(2))[0])

    def udp_socket():
        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(5)
        return sock

    client = udp_socket()
    targets = [(udp_socket(), b"first"), (udp_socket(), b"second")]
    for target, payload in targets:
        client.sendto(bytes(3) + address(target.getsockname()) + payload, relay)

    senders = []
    for target, payload in targets:
        data, sender = target.recvfrom(256)
        assert data == payload
        senders.append(sender)
    for (target, payload), sender in reversed(list(zip(targets, senders))):
        target.sendto(payload, sender)
        assert client.recv(256) == bytes(3) + address(target.getsockname()) + payload

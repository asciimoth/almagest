"""Check destinations and reply addresses through a SOCKS5 UDP association."""

import argparse
import ipaddress
import socket
import struct
from contextlib import ExitStack


def address(endpoint):
    host, port = endpoint[:2]
    ip = ipaddress.ip_address(host)
    atyp = b"\x01" if ip.version == 4 else b"\x04"
    return atyp + ip.packed + struct.pack("!H", port)


def expect_no_datagram(sock):
    sock.settimeout(0.5)
    try:
        sock.recv(256)
    except TimeoutError:
        return
    raise AssertionError("Vision forwarded UDP/443")


def associate(stack, port, host):
    control = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=5))
    replies = stack.enter_context(control.makefile("rb"))
    control.sendall(bytes.fromhex("05 01 00"))
    assert replies.read(2) == bytes.fromhex("05 00"), "SOCKS authentication"
    control.sendall(bytes.fromhex("05 03 00") + address((host, 0)))
    assert replies.read(4) == bytes.fromhex("05 00 00 01"), "SOCKS UDP association"
    return (socket.inet_ntoa(replies.read(4)), struct.unpack("!H", replies.read(2))[0])


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("port", type=int)
parser.add_argument("target", choices=("graph", "peer"))
parser.add_argument("policy", choices=("block443", "allow443", "skip443"))
parser.add_argument("--family", choices=("4", "6"), default="4", help="IP version of the UDP targets")
args = parser.parse_args()
family = socket.AF_INET6 if args.family == "6" else socket.AF_INET
host = "::1" if args.family == "6" else "127.0.0.1"
wildcard = "::" if args.family == "6" else "0.0.0.0"

with ExitStack() as stack:
    def udp_socket(port=0, family=socket.AF_INET):
        sock = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        sock.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", port))
        sock.settimeout(5)
        return sock

    relay = associate(stack, args.port, wildcard)
    client = udp_socket()
    if args.target == "graph":
        # Keep all requests in flight and check each reply's source address.
        expected = set()
        for target_port in (18100, 18102):
            dest = address((host, target_port))
            payload = str(target_port).encode()
            client.sendto(bytes(3) + dest + payload, relay)
            expected.add(bytes(3) + dest + b"pong:" + payload)
        while expected:
            reply = client.recv(256)
            assert reply in expected, f"unexpected graph reply {reply!r}"
            expected.remove(reply)

        if args.policy != "skip443":
            # Xray applies its outbound flow policy when it opens a carrier.
            # Test port 443 as the first destination of a new association.
            relay = associate(stack, args.port, wildcard)
            client = udp_socket()
            dest = address((host, 443))
            client.sendto(bytes(3) + dest + b"443", relay)
            if args.policy == "block443":
                expect_no_datagram(client)
            else:
                assert client.recv(256) == bytes(3) + dest + b"pong:443"
    else:
        targets = [(udp_socket(family=family), b"first"), (udp_socket(family=family), b"second")]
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

        if args.policy != "skip443":
            quic = udp_socket(443, family)
            client.sendto(bytes(3) + address(quic.getsockname()) + b"443", relay)
            if args.policy == "block443":
                expect_no_datagram(quic)
            else:
                data, sender = quic.recvfrom(256)
                assert data == b"443"
                quic.sendto(data, sender)
                assert client.recv(256) == bytes(3) + address(quic.getsockname()) + data

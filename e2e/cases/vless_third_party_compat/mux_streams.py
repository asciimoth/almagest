"""Keep two SOCKS streams open and check which destination gets each payload."""
import hashlib
import socket
import struct
import sys
from contextlib import ExitStack
from pathlib import Path


def read(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        assert chunk, "unexpected EOF"
        data.extend(chunk)
    return bytes(data)


def carriers(port, protocol):
    result = set()
    for table in (protocol, protocol + "6"):
        for row in Path("/proc/net", table).read_text().splitlines()[1:]:
            _, local, remote, state, *_ = row.split()
            if int(remote.rsplit(":", 1)[1], 16) == port and state == "01":
                result.add((table, local, remote))
    return result


def exchange_streams(socks_port, carrier_port=None, protocol="tcp", *, shared_inbound=False, second_socks_port=None):
    previous_carriers = carriers(carrier_port, protocol) if shared_inbound else set()
    with ExitStack() as stack:
        streams = []
        for index, port in enumerate((socks_port, second_socks_port or socks_port)):
            listener = stack.enter_context(socket.socket())
            listener.settimeout(5)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            client = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=5))
            client.sendall(b"\x05\x01\x00")
            assert read(client, 2) == b"\x05\x00"
            client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") +
                           struct.pack("!H", listener.getsockname()[1]))
            version, status, _, family = read(client, 4)
            assert (version, status) == (5, 0), f"SOCKS port {port} returned version {version}, status {status}"
            size = read(client, 1)[0] if family == 3 else {1: 4, 4: 16}[family]
            read(client, size + 2)
            data = f"stream {index}".encode()
            client.sendall(data)
            target = stack.enter_context(listener.accept()[0])
            target.settimeout(5)
            assert read(target, len(data)) == data
            streams.append((client, target, data))
        if carrier_port is not None:
            connections = carriers(carrier_port, protocol) - previous_carriers
            assert len(connections) == 1, f"{len(connections)} carriers for two streams on port {carrier_port}"
        ports = [target.getsockname()[1] for _, target, _ in streams]
        for client, target, data in reversed(streams):
            reply = hashlib.shake_256(data).digest(64 * 1024)
            target.sendall(reply)
            assert read(client, len(reply)) == reply
        streams[1][0].close()
        # Check a fresh exchange on the first stream after closing the second.
        client, target, _ = streams[0]
        upload, reply = b"another request", b"another reply"
        client.sendall(upload)
        assert read(target, len(upload)) == upload
        target.sendall(reply)
        assert read(client, len(reply)) == reply
    return ports


if __name__ == "__main__":
    exchange_streams(int(sys.argv[1]), int(sys.argv[2]), *sys.argv[3:])

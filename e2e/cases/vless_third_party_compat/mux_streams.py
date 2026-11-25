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


protocol = sys.argv[3] if len(sys.argv) > 3 else "tcp"
with ExitStack() as stack:
    streams = []
    for index in range(2):
        listener = stack.enter_context(socket.socket())
        listener.settimeout(5)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        client = stack.enter_context(socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5))
        client.sendall(b"\x05\x01\x00")
        assert read(client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") +
                       struct.pack("!H", listener.getsockname()[1]))
        version, status, _, family = read(client, 4)
        assert (version, status) == (5, 0), f"SOCKS port {sys.argv[1]} returned version {version}, status {status}"
        size = read(client, 1)[0] if family == 3 else {1: 4, 4: 16}[family]
        read(client, size + 2)
        data = f"stream {index}".encode()
        client.sendall(data)
        target = stack.enter_context(listener.accept()[0])
        target.settimeout(5)
        assert read(target, len(data)) == data
        streams.append((client, target, data))
    # Both SOCKS streams are still live. Count the client sockets that
    # connect to the VLESS listener to catch fallback to one carrier per dial.
    port = int(sys.argv[2])
    connections = 0
    for table in (protocol, protocol + "6"):
        for row in Path("/proc/net", table).read_text().splitlines()[1:]:
            _, _, remote, state, *_ = row.split()
            if int(remote.rsplit(":", 1)[1], 16) == port and state == "01":
                connections += 1
    assert connections == 1, f"{connections} carriers for two streams on port {port}"
    for client, target, data in reversed(streams):
        reply = hashlib.shake_256(data).digest(64 * 1024)
        target.sendall(reply)
        assert read(client, len(reply)) == reply
        client.close()

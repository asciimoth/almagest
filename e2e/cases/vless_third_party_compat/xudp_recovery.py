"""Replace the Xray carrier while one UDP socket has a reply pending."""

import socket
from contextlib import ExitStack

TARGET_PORT = 20314


def endpoint(port):
    return ("127.0.0.1", port)


def socks_address(address):
    host, port = address
    return b"\x01" + socket.inet_aton(host) + port.to_bytes(2, "big")


def read(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        assert chunk, "unexpected carrier EOF"
        data.extend(chunk)
    return bytes(data)


def read_datagram(sock, status):
    size = read(sock, 2)
    header = read(sock, int.from_bytes(size, "big"))
    assert header[2:5] == bytes((status, 1, 2)), header.hex()
    length = read(sock, 2)
    payload = read(sock, int.from_bytes(length, "big"))
    return size + header + length + payload, header, payload


def carrier(stack, listener, client, ingress, payload):
    control = stack.enter_context(socket.create_connection(endpoint(ingress), timeout=5))
    control.sendall(b"\x05\x01\x00")
    assert read(control, 2) == b"\x05\x00", "SOCKS authentication"
    control.sendall(b"\x05\x03\x00" + socks_address(client.getsockname()))
    assert read(control, 4) == b"\x05\x00\x00\x01", "SOCKS UDP association"
    relay = (socket.inet_ntoa(read(control, 4)), int.from_bytes(read(control, 2), "big"))
    client.sendto(bytes(3) + socks_address(endpoint(TARGET_PORT)) + payload, relay)
    xray = stack.enter_context(listener.accept()[0])
    xray.settimeout(5)
    request = read(xray, 19)
    assert request[0] == 0 and request[17:19] == b"\x00\x03", request.hex()
    frame, header, body = read_datagram(xray, 1)
    assert body == payload
    # Session ID, New, Data, UDP, port, IPv4 type, address, global ID.
    assert header[5:12] == TARGET_PORT.to_bytes(2, "big") + b"\x01\x7f\x00\x00\x01", header.hex()
    global_id = header[12:]
    assert len(global_id) == 8 and any(global_id), header.hex()
    server = stack.enter_context(socket.create_connection(endpoint(20310), timeout=5))
    server.sendall(request + frame)
    return xray, server, global_id, relay


def reply(xray, server, client, payload, relay, first=False):
    response = read(server, 2) if first else b""
    if first:
        assert response == bytes(2), response.hex()
    frame, _, body = read_datagram(server, 2)
    assert body == payload
    xray.sendall(response + frame)
    assert client.recvfrom(256) == (bytes(3) + socks_address(endpoint(TARGET_PORT)) + payload, relay)


with ExitStack() as stack:
    listener = stack.enter_context(socket.socket())
    listener.bind(endpoint(20311))
    listener.listen()
    listener.settimeout(5)
    client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    client.bind(endpoint(0))
    client.settimeout(5)
    target = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    target.bind(endpoint(TARGET_PORT))
    target.settimeout(5)

    with ExitStack() as first:
        xray, server, global_id, relay = carrier(first, listener, client, 20312, b"before")
        payload, source = target.recvfrom(256)
        assert payload == b"before"
        target.sendto(b"before reply", source)
        reply(xray, server, client, b"before reply", relay, first=True)
        # Read EOF after ending the upload so Almagest has detached this carrier.
        server.shutdown(socket.SHUT_WR)
        assert server.recv(1) == b"", "server kept the first carrier open"
    target.sendto(b"delayed reply", source)

    xray, server, new_id, relay = carrier(stack, listener, client, 20313, b"after")
    assert new_id == global_id, (global_id.hex(), new_id.hex())
    assert target.recvfrom(256) == (b"after", source), "UDP source port changed"
    reply(xray, server, client, b"delayed reply", relay, first=True)
    target.sendto(b"after reply", source)
    reply(xray, server, client, b"after reply", relay)

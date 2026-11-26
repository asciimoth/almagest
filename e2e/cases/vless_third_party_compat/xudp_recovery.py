"""Replace an XUDP carrier in both Almagest endpoint roles."""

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


def socks_association(stack, ingress, client=None):
    source = client.getsockname() if client is not None else ("0.0.0.0", 0)
    if client is None:
        client = udp_socket(stack)
    control = stack.enter_context(socket.create_connection(endpoint(ingress), timeout=5))
    control.sendall(b"\x05\x01\x00")
    assert read(control, 2) == b"\x05\x00", "SOCKS authentication"
    control.sendall(b"\x05\x03\x00" + socks_address(source))
    assert read(control, 4) == b"\x05\x00\x00\x01", "SOCKS UDP association"
    relay = (socket.inet_ntoa(read(control, 4)), int.from_bytes(read(control, 2), "big"))
    return control, client, relay


def udp_socket(stack, port=0):
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    sock.bind(endpoint(port))
    sock.settimeout(5)
    return sock


def listen(stack, port):
    listener = stack.enter_context(socket.socket())
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(endpoint(port))
    listener.listen()
    listener.settimeout(5)
    return listener


def send(client, relay, payload):
    client.sendto(bytes(3) + socks_address(endpoint(TARGET_PORT)) + payload, relay)


def carrier(stack, listener, port, payload):
    client = stack.enter_context(listener.accept()[0])
    client.settimeout(5)
    request = read(client, 19)
    assert request[0] == 0 and request[17:19] == b"\x00\x03", request.hex()
    frame, header, body = read_datagram(client, 1)
    assert body == payload, (body, payload)
    # Session ID, New, Data, UDP, port, IPv4 type, address, global ID.
    assert header[5:12] == TARGET_PORT.to_bytes(2, "big") + b"\x01\x7f\x00\x00\x01", header.hex()
    global_id = header[12:]
    assert len(global_id) == 8 and any(global_id), header.hex()
    server = stack.enter_context(socket.create_connection(endpoint(port), timeout=5))
    server.sendall(request + frame)
    return client, server, global_id


def reply(upstream, server, client, payload, relay, first=False, previous=None):
    response = read(server, 2) if first else b""
    if first:
        assert response == bytes(2), response.hex()
    frame, _, body = read_datagram(server, 2)
    if body == previous:
        # The old carrier can close before the server gets its write result.
        frame, _, body = read_datagram(server, 2)
    assert body == payload, (body, payload)
    upstream.sendall(response + frame)
    assert client.recvfrom(256) == (bytes(3) + socks_address(endpoint(TARGET_PORT)) + payload, relay)


def drop(sock):
    sock.shutdown(socket.SHUT_WR)
    assert sock.recv(1) == b"", "peer kept the failed carrier open"


def server_recovery():
    with ExitStack() as stack:
        listener = listen(stack, 20311)
        target = udp_socket(stack, TARGET_PORT)
        client = udp_socket(stack)
        with ExitStack() as first:
            _, _, relay = socks_association(first, 20312, client)
            send(client, relay, b"before")
            xray, server, global_id = carrier(first, listener, 20310, b"before")
            payload, source = target.recvfrom(256)
            assert payload == b"before"
            target.sendto(b"before reply", source)
            reply(xray, server, client, b"before reply", relay, first=True)
            drop(server)
        target.sendto(b"delayed reply", source)

        _, _, next_relay = socks_association(stack, 20313, client)
        send(client, next_relay, b"after")
        xray, server, new_id = carrier(stack, listener, 20310, b"after")
        assert new_id == global_id, (global_id.hex(), new_id.hex())
        assert target.recvfrom(256) == (b"after", source), "UDP source port changed"
        reply(xray, server, client, b"delayed reply", next_relay, first=True, previous=b"before reply")
        target.sendto(b"after reply", source)
        reply(xray, server, client, b"after reply", next_relay)


def client_recovery():
    with ExitStack() as stack:
        listener = listen(stack, 20315)
        target = udp_socket(stack, TARGET_PORT)
        _, client, relay = socks_association(stack, 20317)
        send(client, relay, b"before")
        almagest, server, global_id = carrier(stack, listener, 20316, b"before")
        payload, source = target.recvfrom(256)
        assert payload == b"before"
        target.sendto(b"before reply", source)
        reply(almagest, server, client, b"before reply", relay, first=True)
        send(client, relay, b"hold reply")
        frame, _, body = read_datagram(almagest, 2)
        assert body == b"hold reply"
        server.sendall(frame)
        assert target.recvfrom(256) == (b"hold reply", source)

        other_control, other, other_relay = socks_association(stack, 20317)
        send(other, other_relay, b"other")
        second, second_server, other_id = carrier(stack, listener, 20316, b"other")
        assert other_id != global_id, "two sockets share an XUDP ID"
        payload, other_source = target.recvfrom(256)
        assert payload == b"other" and other_source != source, (payload, other_source, source)

        drop(server)
        drop(almagest)
        target.sendto(b"other reply", other_source)
        reply(second, second_server, other, b"other reply", other_relay, first=True)
        send(client, relay, b"after")
        almagest, server, new_id = carrier(stack, listener, 20316, b"after")
        assert new_id == global_id, (global_id.hex(), new_id.hex())
        assert target.recvfrom(256) == (b"after", source), "Xray changed the source port"
        target.sendto(b"delayed reply", source)
        reply(almagest, server, client, b"delayed reply", relay, first=True)

        drop(second_server)
        drop(second)
        other_control.close()
        target.sendto(b"still active", source)
        reply(almagest, server, client, b"still active", relay)


server_recovery()
client_recovery()

"""Compare isolated peer traffic with the profiles in matrix-checks.json."""

import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager, suppress
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

from mux_streams import exchange_streams, read
from peer_matrix import IPV6_LOOPBACK, LOOPBACK, PACKET_LISTEN_IP

DNS_QUERY = bytes.fromhex("332101000001000000000000066d617472697804746573740000010001")
DNS_REPLY = bytes.fromhex("332181830001000000000000") + DNS_QUERY[12:]
PACKET = b"matrix high port\x00\xff"
TCP_UPLOAD = b"matrix first upload\x00\xff"
TCP_REPLY = b"matrix first download\x00\xff"
RPC_UPLOAD = b"matrix gRPC"
RPC_REPLY = b"matrix RPC reply"


def address(port, ipv6=False):
    if ipv6:
        return b"\x04" + socket.inet_pton(socket.AF_INET6, IPV6_LOOPBACK) + struct.pack("!H", port)
    return b"\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", port)


def request(sock, command, dst):
    sock.sendall(b"\x05\x01\x00")
    assert read(sock, 2) == b"\x05\x00"
    sock.sendall(bytes((5, command, 0)) + dst)
    version, status, reserved, family = read(sock, 4)
    assert (version, reserved) == (5, 0), "invalid SOCKS reply header"
    if family == 1:
        host = socket.inet_ntop(socket.AF_INET, read(sock, 4))
    elif family == 4:
        host = socket.inet_ntop(socket.AF_INET6, read(sock, 16))
    else:
        assert family == 3, f"unsupported SOCKS address type {family}"
        host = read(sock, read(sock, 1)[0]).decode("ascii")
    return status, (host, struct.unpack("!H", read(sock, 2))[0])


def connect(port):
    deadline = time.monotonic() + 8
    while True:
        try:
            return socket.create_connection((LOOPBACK, port), timeout=3)
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


def tcp(socks, rejected=False, timeout=3, during=None):
    with socket.socket() as target, connect(socks) as client:
        target.bind((LOOPBACK, 0))
        target.listen()
        target.settimeout(3)
        client.settimeout(timeout)
        status, _ = request(client, 1, address(target.getsockname()[1]))
        if status == 0:
            try:
                client.sendall(TCP_UPLOAD)
            except (BrokenPipeError, ConnectionResetError):
                if not rejected:
                    raise
        if rejected:
            if status == 0:
                try:
                    assert client.recv(1) == b"", "rejected profile returned application bytes"
                except ConnectionResetError:
                    pass
            expect_no_connection(target)
            return
        assert status == 0, f"SOCKS CONNECT failed with status {status}"
        conn, _ = target.accept()
        with conn:
            conn.settimeout(3)
            def exchange():
                assert read(conn, len(TCP_UPLOAD)) == TCP_UPLOAD
                conn.sendall(TCP_REPLY)
                assert read(client, len(TCP_REPLY)) == TCP_REPLY

            exchange()
            if during:
                during()
                client.sendall(TCP_UPLOAD)
                exchange()


def expect_no_connection(target):
    target.settimeout(0.5)
    try:
        conn, _ = target.accept()
    except TimeoutError:
        return
    conn.close()
    raise AssertionError("rejected profile opened the target")


def vless_addons(port, identity):
    with socket.create_server((LOOPBACK, 0)) as target, connect(port) as client:
        target.settimeout(3)
        # VLESS v0, UUID, empty seed and unknown varint, then TCP over IPv4.
        addons = b"\x12\x00\x18\x01"
        request_header = b"\x00" + UUID(identity).bytes + bytes((len(addons),)) + addons
        destination = struct.pack("!HB", target.getsockname()[1], 1) + socket.inet_aton(LOOPBACK)
        client.sendall(request_header + b"\x01" + destination + TCP_UPLOAD)
        conn, _ = target.accept()
        with conn:
            conn.settimeout(3)
            assert read(conn, len(TCP_UPLOAD)) == TCP_UPLOAD
            conn.sendall(TCP_REPLY)
            assert read(client, 2) == b"\x00\x00"
            assert read(client, len(TCP_REPLY)) == TCP_REPLY


def udp(socks, ports=(53, 20660), *, bound=False, rejected=False, xudp_ports=None, ipv6=False):
    family, host = (socket.AF_INET6, IPV6_LOOPBACK) if ipv6 else (socket.AF_INET, LOOPBACK)
    wildcard = b"\x04" + bytes(18) if ipv6 else b"\x01" + bytes(6)
    for port in ports:
        payload, reply = (DNS_QUERY, DNS_REPLY) if port == 53 else (PACKET, PACKET[::-1])
        with (socket.socket(family, socket.SOCK_DGRAM) as target,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client,
              connect(socks) as control):
            target.bind((host, port))
            target.settimeout(1 if rejected else 3)
            client.bind((LOOPBACK, 0))
            client.settimeout(3)
            # Almagest's SOCKS extension uses a specified destination to
            # open a connected graph socket for native VLESS UDP.
            destination = address(port, ipv6)
            status, relay = request(control, 3, destination if bound else wildcard)
            if not rejected:
                assert status == 0, f"SOCKS UDP ASSOCIATE failed with status {status}"
            elif bound:
                assert status != 0, "wrong Encryption key opened the UDP association"
            prefix = bytes(3) + destination
            if status == 0:
                if relay[0] == "0.0.0.0":
                    relay = (LOOPBACK, relay[1])
                client.connect(relay)
                client.send(prefix + payload)
            try:
                received, sender = target.recvfrom(512)
            except TimeoutError as error:
                if rejected:
                    continue
                raise AssertionError(f"UDP target on port {port} did not receive the packet") from error
            assert not rejected, f"rejected UDP profile reached port {port}"
            assert received == payload, (port, received)
            if xudp_ports is not None:
                expected_ip = PACKET_LISTEN_IP if port in xudp_ports else LOOPBACK
                assert sender[0] == expected_ip, f"UDP port {port} received from {sender}, expected {expected_ip}"
            target.sendto(reply, sender)
            assert client.recv(512) == prefix + reply, port


def reverse(socks, slot):
    deadline = time.monotonic() + 10
    while True:
        result = subprocess.run(
            ["curl", "--fail", "--silent", "--show-error", "--max-time", "2", "--noproxy", "",
             "--socks5-hostname", f"{LOOPBACK}:{socks}", f"http://{LOOPBACK}:20644/"],
            capture_output=True, check=False,
        )
        if result.returncode == 0:
            assert result.stdout == f"bridge-{slot}".encode(), (socks, result.stdout)
            return
        if time.monotonic() >= deadline:
            raise AssertionError(result.stderr.decode().strip())
        time.sleep(0.2)


@contextmanager
def reverse_relay(port, portal):
    with TemporaryDirectory() as temp:
        log = Path(temp) / "relay.log"
        with log.open("w") as output, subprocess.Popen(
            ["socat", "-d", "-d", f"TCP-LISTEN:{port},bind={LOOPBACK},reuseaddr,fork", f"TCP:{LOOPBACK}:{portal}"],
            stdout=output, stderr=output, start_new_session=True,
        ) as relay:
            try:
                yield log
            finally:
                with suppress(ProcessLookupError):
                    os.killpg(relay.pid, signal.SIGTERM)


@contextmanager
def open_reverse_stream(socks, target):
    # Xray's gRPC client can back off for over 19 seconds after a failed dial.
    deadline = time.monotonic() + 30
    while True:
        with connect(socks) as access:
            try:
                assert request(access, 1, address(20644))[0] == 0, "SOCKS CONNECT failed"
                access.sendall(TCP_UPLOAD)
                bridge, _ = target.accept()
            except (AssertionError, OSError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.15)
                continue
            with bridge:
                bridge.settimeout(3)
                assert read(bridge, len(TCP_UPLOAD)) == TCP_UPLOAD
                yield access, bridge
                return


def reverse_exchange(access, bridge, payload, reply):
    access.sendall(payload)
    assert read(bridge, len(payload)) == payload
    bridge.sendall(reply)
    assert read(access, len(reply)) == reply


def reverse_stream(socks, target):
    with open_reverse_stream(socks, target) as (access, bridge):
        bridge.sendall(TCP_REPLY)
        assert read(access, len(TCP_REPLY)) == TCP_REPLY
        for payload in (bytes(range(256)) * 128, TCP_UPLOAD[::-1]):
            reverse_exchange(access, bridge, payload, payload[::-1])


def reverse_isolation():
    with ExitStack() as stack:
        targets = [stack.enter_context(socket.create_server((LOOPBACK, port))) for port in (20708, 20709)]
        for target in targets:
            target.settimeout(2)
        second = stack.enter_context(open_reverse_stream(20707, targets[1]))
        with reverse_relay(20705, 20704):
            first = stack.enter_context(open_reverse_stream(20706, targets[0]))
            reverse_exchange(*first, TCP_UPLOAD, b"bridge-0")
            reverse_exchange(*second, TCP_UPLOAD, b"bridge-1")
        with suppress(ConnectionResetError):
            assert first[0].recv(1) == b"", "disconnected bridge left its access stream open"
        reverse_exchange(*second, TCP_UPLOAD, b"bridge-1 still connected")
        reverse_stream(20707, targets[1])


def reverse_replace(socks, relay, portal, port, tag=None, peer="xray-server"):
    with socket.create_server((LOOPBACK, port)) as target:
        target.settimeout(2)
        for _ in range(2):
            offset = len(peer_log(peer)) if tag else 0
            with reverse_relay(relay, portal):
                reverse_stream(socks, target)
            if tag:
                expect_log(peer, offset, "received request for tcp:v1.rvs.cool:0", f"[in-{socks} -> {tag}]")


def reverse_udp(socks, relay, portal, port):
    with socket.create_server((LOOPBACK, port)) as target, reverse_relay(relay, portal):
        target.settimeout(2)
        with open_reverse_stream(socks, target) as (access, bridge):
            bridge.sendall(TCP_REPLY)
            assert read(access, len(TCP_REPLY)) == TCP_REPLY
            udp(socks)
            reverse_exchange(access, bridge, TCP_UPLOAD, TCP_REPLY)


def reverse_rejected(socks, relay, portal, port):
    with socket.create_server((LOOPBACK, port)) as target, reverse_relay(relay, portal) as log:
        deadline = time.monotonic() + 10
        while "successfully connected" not in log.read_text():
            assert time.monotonic() < deadline, "test bridge did not reach the portal"
            time.sleep(0.1)
        for _ in range(4):
            with connect(socks) as access:
                if request(access, 1, address(20644))[0] == 0:
                    try:
                        assert access.recv(1) == b"", "rejected bridge returned application bytes"
                    except ConnectionResetError:
                        pass
                expect_no_connection(target)


def gun_reply(body):
    data = bytearray()
    while body:
        assert len(body) >= 5, "truncated gRPC message header"
        compressed, size = struct.unpack_from("!BI", body)
        assert compressed == 0 and size <= len(body) - 5
        hunk, body = body[5:5 + size], body[5 + size:]
        # These test replies use one bytes field with a one-byte length.
        assert len(hunk) >= 2 and hunk[0] == 0x0a and hunk[1] == len(hunk) - 2
        data.extend(hunk[2:])
    return data


def guna():
    link = urlsplit(json.loads(Path("matrix-links.json").read_text())["guna"])
    fields = parse_qs(link.query)
    sni, service, mode = (fields[key][0] for key in ("sni", "serviceName", "mode"))
    # Qv2ray's proposal puts raw data after the five-byte gRPC message header.
    with socket.socket() as target, TemporaryDirectory() as directory:
        target.bind((LOOPBACK, 0))
        target.listen()
        target.settimeout(3)
        data = bytes(1) + UUID(link.username).bytes + b"\x00\x01" + struct.pack("!H", target.getsockname()[1])
        data += b"\x01" + socket.inet_aton(LOOPBACK) + RPC_UPLOAD
        body_path = Path(directory) / "reply"
        for subtype, payload in (("proto", b"\x0a" + bytes((len(data),)) + data), (mode, data)):
            frame = struct.pack("!BI", 0, len(payload)) + payload
            command = ["curl", "--http2", "--silent", "--show-error", "--max-time", "4",
                       "--cacert", "ca.pem", "--resolve", f"{sni}:{link.port}:{link.hostname}", "--noproxy", "*",
                       "-H", f"content-type: application/grpc+{subtype}", "-H", "te: trailers",
                       "--data-binary", "@-", "--dump-header", "-", "--output", str(body_path),
                       f"https://{sni}:{link.port}/{service}/Tun"]
            body_path.unlink(missing_ok=True)
            with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as rpc:
                rpc.stdin.write(frame)
                rpc.stdin.close()
                rpc.stdin = None
                if subtype == "proto":
                    conn, _ = target.accept()
                    with conn:
                        conn.settimeout(3)
                        assert read(conn, len(RPC_UPLOAD)) == RPC_UPLOAD
                        conn.sendall(RPC_REPLY)
                headers, stderr = rpc.communicate(timeout=6)
                assert rpc.returncode == 0, stderr
                assert headers.startswith(b"HTTP/2 200"), headers
                if subtype == "proto":
                    assert gun_reply(body_path.read_bytes()) == bytes(2) + RPC_REPLY
                else:
                    assert b"grpc-status: 13" in headers.splitlines(), headers
                    assert not body_path.exists() or body_path.stat().st_size == 0
                    expect_no_connection(target)
                    print("  REFERENCE UNSUPPORTED: Xray rejected the guna codec with gRPC status 13", flush=True)


def peer_log(name):
    return (Path(os.environ["E2E_RUNTIME"]) / f"matrix-{name}.log").read_text()


def expect_log(peer, offset, *messages):
    deadline = time.monotonic() + 2
    while True:
        recent = peer_log(peer)[offset:]
        missing = [message for message in messages if message not in recent]
        if not missing:
            return recent
        if time.monotonic() >= deadline:
            raise AssertionError(f"{peer} log missing {missing}")
        time.sleep(0.05)


def check(kind, args):
    if kind == "mux":
        socks, carrier = args
        with connect(socks):
            pass
        exchange_streams(socks, carrier, shared_inbound=True)
    elif kind == "sing-carrier-mux":
        socks, peer, tag = args
        with connect(socks):
            pass
        offset = len(peer_log(peer))
        exchange_streams(socks)
        prefix = (f"inbound/vless[in-{tag}]: [0] inbound connection to " if peer.endswith("-server")
                  else f"outbound/vless[{tag}]: outbound connection to ")
        recent = expect_log(peer, offset, prefix + "sp.mux.sing-box.arpa:444")
        assert recent.count(prefix) == 1, f"{tag}: expected one authenticated mux carrier"
    elif kind == "xray-mux":
        socks, peer, *direct = args
        if direct:
            tcp(direct[0])
        with connect(socks):
            pass
        offset = len(peer_log(peer))
        ports = exchange_streams(socks)
        # gRPC can carry separate VLESS requests on one TCP connection. Verify
        # that Xray decoded both destinations inside the same mux session.
        logger = "proxy/vless/multiplex" if peer == "xhttp-mux-server" else "common/mux"
        prefix = f"{logger}: received request for tcp:{LOOPBACK}:"
        recent = expect_log(peer, offset, *(f"{prefix}{port}" for port in ports))
        records = re.findall(r"\[(\d+)\] " + re.escape(prefix) + r"(\d+)$",
                             recent, re.MULTILINE)
        sessions = [{session for session, dest in records if int(dest) == port} for port in ports]
        assert len(sessions[0]) == 1 and sessions[0] == sessions[1], f"mux sessions for {ports}: {sessions}"
    elif kind == "xray-mux-inbound":
        socks, carrier, peer, tag = args
        with connect(socks):
            pass
        offset = len(peer_log(peer))
        ports = exchange_streams(socks)
        route = f"in-{socks} -> {tag}"
        recent = expect_log(peer, offset, *(f"accepted tcp:{LOOPBACK}:{port} [{route}]" for port in ports))
        opens = [line for line in recent.splitlines()
                 if "proxy/vless/outbound: tunneling request" in line and line.endswith(f"via {LOOPBACK}:{carrier}")]
        assert len(opens) == 1, f"VLESS carrier opens on port {carrier}: {opens}"
    elif kind == "xray-mux-mixed":
        socks, carrier, tag = args
        peer = "xray-client"
        offset = len(peer_log(peer))
        tcp(socks, during=lambda: udp(socks, (20660,)))
        recent = expect_log(peer, offset, f"accepted udp:{LOOPBACK}:20660 [in-{socks} -> {tag}]")
        opens = [line for line in recent.splitlines()
                 if "proxy/vless/outbound: tunneling request" in line and line.endswith(f"via {LOOPBACK}:{carrier}")]
        assert len(opens) == 1, f"TCP and UDP used separate VLESS carriers on port {carrier}: {opens}"
    elif kind == "vless-addons":
        vless_addons(*args)
    elif kind == "xhttp-mux":
        socks, direct = args
        tcp(direct)
        offset = len(peer_log("xray-server"))
        tcp(socks, rejected=True)
        expect_log("xray-server", offset, "common/mux: unexpected network TCP")
        print("  REFERENCE UNSUPPORTED: Xray XHTTP rejected TCP mux; direct VLESS passed", flush=True)
    elif kind in ("encrypted-udp", "reality-udp"):
        socks, *xudp = args
        native_ports = (53, 443) if kind == "reality-udp" else (53,)
        offset = len(peer_log("xray-server"))
        udp(socks, native_ports, bound=bool(xudp))
        udp(xudp[0] if xudp else socks, (20660,))
        expect_log("xray-server", offset,
                   *(f"proxy/vless/inbound: received request for udp:127.0.0.1:{port}" for port in native_ports),
                   "proxy/vless/inbound: received request for tcp:v1.mux.cool:0",
                   "common/mux: received request for udp:127.0.0.1:20660")
    elif kind == "ipv6-carrier":
        socks, bound, server_encoding = args
        peer = "carriers-xray-server"
        offset = len(peer_log(peer)) if server_encoding else 0
        tcp(socks, during=lambda: udp(socks, (20660,), bound=bound, ipv6=True))
        if server_encoding:
            logger = "proxy/vless/inbound" if server_encoding == "native" else "common/mux"
            expect_log(peer, offset, f"{logger}: received request for udp:[{IPV6_LOOPBACK}]:20660")
    elif kind == "graph-udp-commands":
        socks, native_ports = args
        udp(socks, (*native_ports, 20660), xudp_ports=(20660,))
    elif kind == "xray-carrier-udp":
        socks, encoding, bound, peer = args
        offset = len(peer_log(peer))
        udp(socks, bound=bound)
        logger = "proxy/vless/inbound" if encoding == "native" else "common/mux"
        recent = expect_log(peer, offset, *(f"{logger}: received request for udp:{LOOPBACK}:{port}"
                                            for port in (53, 20660)))
        assert ("proxy/vless/inbound: received request for tcp:v1.mux.cool:0" in recent) == (encoding == "xudp")
    elif kind == "graph-carrier-udp":
        socks, encoding = args
        udp(socks, xudp_ports=(53, 20660) if encoding == "xudp" else ())
    elif kind == "carrier-udp-rejected":
        socks, bound, peer, *route = args
        for port in (53, 20660):
            offset = len(peer_log(peer))
            udp(socks, (port,), rejected=True, bound=bound)
            messages = ["ML-KEM-768 handshake failed"]
            if route:
                messages.append(f"accepted udp:{LOOPBACK}:{port} [in-{socks} -> {route[0]}]")
            expect_log(peer, offset, *messages)
    elif kind == "udp-rejected":
        socks, bound = args
        peer = "xray-server" if bound else "xray-client"
        offset = len(peer_log(peer))
        udp(socks, (53,), bound=bound, rejected=True)
        message = ("ML-KEM-768 handshake failed" if bound
                   else f"accepted udp:127.0.0.1:53 [in-{socks} -> encrypted-udp-wrong-key]")
        expect_log(peer, offset, message)
    elif kind == "ech-rejected":
        offset = len(peer_log("mihomo-client"))
        tcp(args[0], rejected=True, timeout=10)
        expect_log("mihomo-client", offset, "tls: server rejected ECH")
    elif kind == "mux-rejected":
        socks, tag = args
        offset = len(peer_log("sing-client"))
        tcp(socks, rejected=True)
        expect_log("sing-client", offset,
                   f"outbound/vless[{tag}]: outbound connection to sp.mux.sing-box.arpa:444")
    elif kind == "mux-unknown":
        port, identity = args
        endpoint = b"sp.mux.sing-box.arpa"
        # VLESS v0, UUID, no addons, TCP command, and a domain destination.
        vless_header = b"\x00" + UUID(identity).bytes + struct.pack("!BBHBB", 0, 1, 444, 2, len(endpoint)) + endpoint
        padding = bytes(256)
        # Sing mux version 1, unknown protocol ID, padded carrier.
        preface = struct.pack("!BBBH", 1, 255, 1, len(padding))
        with connect(port) as client:
            client.sendall(vless_header + preface + padding)
            try:
                assert client.recv(1) == b"", "listener accepted unknown mux protocol"
            except ConnectionResetError:
                pass
    elif kind == "tcp":
        tcp(args[0])
    elif kind == "tcp-rejected":
        tcp(args[0], rejected=True, timeout=10)
    elif kind == "reverse":
        reverse(*args)
    elif kind == "reverse-replace":
        reverse_replace(*args)
    elif kind == "reverse-udp":
        reverse_udp(*args)
    elif kind == "reverse-isolation":
        reverse_isolation()
    elif kind == "reverse-rejected":
        reverse_rejected(*args)
    elif kind in ("udp", "quic-udp"):
        offset = len(peer_log("sing-server"))
        if kind == "quic-udp":
            socks, bound, xudp_ports, *server_messages = args
            tcp(socks, during=lambda: udp(socks, bound=bound, xudp_ports=xudp_ports))
        else:
            socks, *server_messages = args
            udp(socks)
        if server_messages:
            expect_log("sing-server", offset, *server_messages)
    elif kind == "guna":
        guna()
    else:
        raise AssertionError(f"unknown matrix probe {kind}")


if __name__ == "__main__":
    phase = sys.argv[1]
    failures = []
    for kind, label, *args in json.loads(Path("matrix-checks.json").read_text())[phase]:
        print(f"{phase}: {label}", flush=True)
        try:
            check(kind, args)
        except (AssertionError, OSError, subprocess.SubprocessError) as error:
            failures.append(label)
            print(f"{phase} FAILURE: {label}: {error}", file=sys.stderr, flush=True)
    assert not failures, f"{phase} failures: {', '.join(failures)}"

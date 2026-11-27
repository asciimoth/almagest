"""Build and check V2Fly QUIC UDP packet profiles."""

import json
import select
import socket
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, suppress
from pathlib import Path

from mkcp_transfer import exchange, read

LOOPBACK = "127.0.0.1"


def generate(node, allowed, identity, directory):
    profiles = {
        "plain": ("none", "", "none"),
        "aes": ("aes-128-gcm", "aes-test", "none"),
        "chacha": ("ChaCha20-Poly1305", "chacha-test", "none"),
        **{h: ("none", "", h) for h in ("srtp", "utp", "wechat-video", "dtls", "wireguard")},
        "combined": ("aes-128-gcm", " quic +%🔑 ", "srtp"),
    }
    server = {"inbounds": [], "outbounds": [{"protocol": "freedom"}]}
    peers = {"server": server}
    routes = {}

    def packet(profile):
        security, key, header = profile
        return {"security": security, "key": key, "header": {"type": header}}

    def stream(profile, tls):
        return {"network": "quic", "security": "tls", "quicSettings": packet(profile), "tlsSettings": tls}

    def peer_client(peer, tag, socks, port, profile):
        client = peers.setdefault(peer, {"inbounds": [], "outbounds": [], "routing": {"rules": []}})
        client["inbounds"].append({"tag": tag, "protocol": "socks", "listen": LOOPBACK, "port": socks})
        client["outbounds"].append({
            "tag": tag, "protocol": "vless", "settings": {"vnext": [{
                "address": LOOPBACK, "port": port, "users": [{"id": identity, "encryption": "none"}],
            }]},
            "streamSettings": stream(profile, {
                "serverName": "vless.test", "alpn": ["h3"], "disableSystemRoot": True,
                "certificates": [{"usage": "verify", "certificateFile": str(directory / "ca.pem")}],
            }),
        })
        client["routing"]["rules"].append({"type": "field", "inboundTag": [tag], "outboundTag": tag})

    def graph_client(label, socks, port, profile):
        name = "Client QUIC packets " + label
        allowed.append(name)
        settings = {"quicSettings": packet(profile)} if profile is not None else {}
        node(name, "VlessClient", ["out -> [Transport] Network"], address=f"{LOOPBACK}:{port}",
             network="quic", tlsEnabled=True, serverName="vless.test", uuidSecret="peer", **settings)
        node("SOCKS QUIC packets " + label, "LocalProxy", [f"proxy -> [{name}] Network"],
             socksHost=LOOPBACK, socksPort=socks, wsHost="", wsPort=0)

    for index, (label, profile) in enumerate(profiles.items()):
        base = 20900 + index * 6
        routes[label] = {"server": base + 1, "reference": base + 2, "client": base + 3, "listener": base + 4}
        server["inbounds"].append({
            "protocol": "vless", "listen": LOOPBACK, "port": base,
            "settings": {"decryption": "none", "clients": [{"id": identity}]},
            "streamSettings": stream(profile, {"alpn": ["h3"], "certificates": [{
                "certificateFile": str(directory / "server.pem"), "keyFile": str(directory / "server.key"),
            }]}),
        })
        graph_server = "Server QUIC packets " + label
        allowed.append(graph_server)
        node(graph_server, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Transport] Network"],
             address=f"{LOOPBACK}:{base+1}", network="quic", tlsEnabled=True, serverName="vless.test",
             quicSettings=packet(profile), users=[{"id": "quic-packets", "uuidSecret": "peer"}])
        peer_client("client", label + "-ref", base + 2, base, profile)
        graph_client(label, base + 3, base, profile)
        peer_client("client", label + "-graph", base + 4, base + 1, profile)

    combined = routes["combined"]["server"]
    rejected = []
    for label, socks, profile in (
        ("wrong-key", 20955, ("aes-128-gcm", "wrong", "srtp")),
        ("wrong-header", 20957, ("aes-128-gcm", profiles["combined"][1], "wireguard")),
    ):
        # Give each probe an observable UDP route to the correct listener.
        # V2Fly pools carriers by endpoint, so these routes stay separate.
        for peer, socks_port, listener in (("almagest", socks, combined - 1), ("v2fly", socks + 1, combined)):
            relay = 20960 + len(rejected)
            rejected.append((socks_port, relay, listener))
            if peer == "almagest":
                graph_client(label, socks_port, relay, profile)
            else:
                peer_client(label, label, socks_port, relay, profile)
    graph_client("reimported", 20959, combined - 1, None)
    for name, config in peers.items():
        Path(f"v2fly-quic-{name}.json").write_text(json.dumps(config))
    Path("quic-packets.json").write_text(json.dumps({"routes": routes, "rejected": rejected}))


def transfer(profile, role, port):
    with socket.create_server((LOOPBACK, 0)) as target, ExitStack() as stack:
        target.settimeout(12)
        try:
            exchange(stack, port, target, 128 * 1024)
        except Exception as exc:
            raise AssertionError(f"{profile} QUIC {role} transfer through SOCKS port {port}") from exc


def reject(port, relay_port, listener_port):
    with ExitStack() as stack:
        target = stack.enter_context(socket.create_server((LOOPBACK, 0)))
        relay = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        relay.bind((LOOPBACK, relay_port))
        listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        listener.connect((LOOPBACK, listener_port))
        client = stack.enter_context(socket.create_connection((LOOPBACK, port), timeout=5))
        client.sendall(b"\x05\x01\x00")
        assert read(client, 2) == b"\x05\x00", port
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", target.getsockname()[1]))

        watched = [target, relay, listener, client]
        reply = bytearray()
        sender = None
        deadline = time.monotonic() + 5
        while (remaining := deadline - time.monotonic()) > 0:
            readable, _, _ = select.select(watched, [], [], remaining)
            if target in readable:
                raise AssertionError(f"mismatched QUIC profile through SOCKS port {port} reached the destination")
            if relay in readable:
                packet, sender = relay.recvfrom(65536)
                listener.send(packet)
            if listener in readable:
                relay.sendto(listener.recv(65536), sender)
            if client in readable:
                status = b""
                with suppress(ConnectionResetError):
                    status = client.recv(2 - len(reply))
                reply.extend(status)
                if not status or len(reply) == 2:
                    watched.remove(client)
                if reply == b"\x05\x00":
                    # The V2Fly SOCKS peer waits for request data before it dials.
                    with suppress(ConnectionResetError, BrokenPipeError):
                        client.sendall(b"mismatched QUIC profile")
        assert sender is not None, f"SOCKS port {port} sent no QUIC packets"


def main(mode):
    if mode == "reimported":
        transfer("combined", "reimported client", 20959)
        return
    profiles = json.loads(Path("quic-packets.json").read_text())
    routes = profiles["routes"]
    roles = ("reference",) if mode == "reference" else ("client", "listener")
    with ThreadPoolExecutor(max_workers=8) as pool:
        tasks = [pool.submit(transfer, name, role, route[role]) for role in roles for name, route in routes.items()]
        if mode == "graph":
            tasks.extend(pool.submit(reject, *route) for route in profiles["rejected"])
        for task in tasks:
            task.result()


if __name__ == "__main__":
    main(sys.argv[1])

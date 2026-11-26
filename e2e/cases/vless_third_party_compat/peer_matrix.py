"""Build paired upstream and Almagest profiles for the additional VLESS matrix."""

import json
import subprocess
from copy import deepcopy
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import uuid4

LOOPBACK = "127.0.0.1"
PROTOCOLS = ("h2mux", "smux", "yamux")
CARRIERS = {"ws": 20500, "grpc": 20510, "xhttp": 20520, "reality": 20530}


class PeerConfig:
    def __init__(self, role, *, sing=False):
        self.role = role
        self.sing = sing
        self.inbounds, self.outbounds, self.rules = [], [], []

    def inbound(self, protocol, port, **fields):
        tag = f"in-{port}"
        self.inbounds.append({
            "type" if self.sing else "protocol": protocol,
            "listen_port" if self.sing else "port": port,
            "tag": tag, "listen": LOOPBACK, **fields,
        })
        return tag

    def outbound(self, tag, protocol, **fields):
        self.outbounds.append({"type" if self.sing else "protocol": protocol, "tag": tag, **fields})

    def route(self, source, destination):
        if self.sing:
            rule = {"inbound": [source], "action": "route", "outbound": destination}
        else:
            rule = {"type": "field", "inboundTag": [source], "outboundTag": destination}
        self.rules.append(rule)

    def socks(self, port, destination, udp=False):
        tag = self.inbound("socks", port, **({} if self.sing else {"settings": {"udp": udp}}))
        self.route(tag, destination)

    def write(self):
        profile = {
            "log": {"level": "debug"} if self.sing else {"loglevel": "debug"},
            "inbounds": self.inbounds, "outbounds": self.outbounds,
            "route" if self.sing else "routing": {"rules": self.rules},
        }
        Path(f"matrix-{self.role}.json").write_text(json.dumps(profile))


def local_freedom(redirect=None):
    settings = {"finalRules": [{"action": "allow", "ip": [LOOPBACK]}]}
    if redirect:
        settings["redirect"] = redirect
    return settings


def xray_in(peer, port, users, carrier=None, decryption="none"):
    peer.inbound("vless", port, settings={"clients": users, "decryption": decryption},
                 **({"streamSettings": carrier} if carrier else {}))


def xray_out(peer, tag, port, identity, carrier=None, mux=None, encryption="none", reverse=None):
    settings = {"address": LOOPBACK, "port": port, "id": identity, "encryption": encryption}
    if reverse:
        settings["reverse"] = {"tag": reverse}
    peer.outbound(tag, "vless", settings=settings, **({"streamSettings": carrier} if carrier else {}),
                  **({"mux": mux} if mux else {}))


def generate(node, allowed, identity, stream, keys, sing_tls):
    xray_server = PeerConfig("xray-server")
    xray_server.outbound("direct", "freedom", settings=local_freedom())
    xray_client = PeerConfig("xray-client")
    xray_client.outbound("reject", "blackhole")
    sing_server = PeerConfig("sing-server", sing=True)
    sing_server.outbound("direct", "direct")
    sing_client = PeerConfig("sing-client", sing=True)
    checks = {"reference": [], "almagest": []}

    def probe(phase, kind, label, *args):
        checks[phase].append([kind, label, *args])

    def graph(kind, name, address, secret="peer", **fields):
        name = "Matrix " + name
        if secret == "peer":
            allowed.append(name)
        if kind == "client":
            node(name, "VlessClient", ["out -> [Transport] Network"],
                 address=f"{LOOPBACK}:{address}", uuidSecret=secret, **fields)
        else:
            node(name, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Transport] Network"],
                 address=f"{LOOPBACK}:{address}", users=[{"id": "matrix", "uuidSecret": secret}], **fields)
        return name

    def graph_socks(name, port, client, udp=False):
        node(name, "LocalProxy", [f"proxy -> [{client}] Network"],
             socksHost=LOOPBACK, socksPort=port, wsHost="", wsPort=0,
             commands={"cmdUDPAssoc": True} if udp else {})

    def carriers(name):
        client, server = stream(False, name), stream(True, name)
        if name == "reality":
            private, public = keys["reality"]
            client["realitySettings"]["publicKey"] = public
            server["realitySettings"].update(target=f"{LOOPBACK}:20658", privateKey=private)
            del server["realitySettings"]["dest"]
        return client, server

    for name, port in CARRIERS.items():
        client_stream, server_stream = carriers(name)
        xray_in(xray_server, port, [{"id": identity}], server_stream)
        xray_out(xray_client, name, port, identity, client_stream,
                 mux={"enabled": True, "concurrency": 8, "xudpConcurrency": -1})
        xray_client.socks(port + 1, name)
        xray_out(xray_client, name + "-direct", port, identity, client_stream)
        xray_client.socks(port + 2, name + "-direct")
        if name == "xhttp":
            probe("reference", "xhttp-mux", "Xray mux over XHTTP stream-one", port + 1, port + 2)
        else:
            probe("reference", "xray-mux", "Xray mux over " + name, port + 1, port + 2)

    # One inbound must accept three different sing-mux codecs. The Almagest
    # client uses each codec. The Almagest inbound selects h2mux explicitly.
    sing_server.inbound("vless", 20540, users=[{"uuid": identity}], multiplex={"enabled": True})
    graph("server", "sing mux inbound", 20541, tlsEnabled=False, muxProtocol="h2mux")
    for index, protocol in enumerate(PROTOCOLS):
        reference_port, server_port, client_port = (20542 + index, 20545 + index, 20548 + index)
        for tag, carrier_port, socks_port in (
            (protocol, 20540, reference_port), (protocol + "-graph", 20541, server_port),
        ):
            sing_client.outbound(tag, "vless", server=LOOPBACK, server_port=carrier_port, uuid=identity,
                                 multiplex={"enabled": True, "protocol": protocol, "max_connections": 1})
            sing_client.socks(socks_port, tag)
        client = graph("client", protocol, 20540, tlsEnabled=False, muxProtocol=protocol,
                       muxMaxConnections=1, muxMaxStreams=2)
        graph_socks("Matrix SOCKS " + protocol, client_port, client)
        probe("reference", "mux", "sing-box " + protocol + " to shared inbound", reference_port, 20540)
        probe("almagest", "mux", "Almagest " + protocol + " to sing-box", client_port, 20540)
        if protocol == "h2mux":
            probe("almagest", "mux", "sing-box h2mux to Almagest", server_port, 20541)
        else:
            probe("almagest", "mux-rejected", "sing-box " + protocol + " to h2mux-only Almagest",
                  server_port, protocol + "-graph")

    encryption, decryption = keys["encryption"]
    xray_in(xray_server, 20560, [{"id": identity}], decryption=decryption)
    xray_out(xray_client, "udp-encryption", 20560, identity, encryption=encryption)
    xray_client.socks(20561, "udp-encryption", udp=True)
    probe("reference", "encrypted-udp", "Xray UDP with VLESS Encryption", 20561)

    client_tls, server_tls = sing_tls
    sing_server.inbound("vless", 20562, users=[{"uuid": identity}], tls=server_tls, transport={"type": "quic"})
    sing_client.outbound("udp-quic", "vless", server=LOOPBACK, server_port=20562, uuid=identity,
                         tls=client_tls, transport={"type": "quic"}, packet_encoding="")
    sing_client.socks(20563, "udp-quic")
    probe("reference", "udp", "sing-box native UDP over V2Ray QUIC", 20563,
          "inbound/vless[in-20562]: [0] inbound packet connection to 127.0.0.1:53",
          "inbound/vless[in-20562]: [0] inbound packet connection to 127.0.0.1:20660")

    v2fly = PeerConfig("v2fly-client")
    v2fly.outbound("reject", "blackhole")
    graph("server", "packetaddr inbound", 20566, tlsEnabled=False, udpEnabled=True)
    for tag, socks, carrier in (("packetaddr", 20565, 20564), ("packetaddr-graph", 20567, 20566)):
        source = v2fly.inbound("socks", socks, settings={
            "auth": "noauth", "udp": True, "ip": LOOPBACK, "packetEncoding": "Packet",
        })
        v2fly.outbound(tag, "vless", settings={"vnext": [
            {"address": LOOPBACK, "port": carrier, "users": [{"id": identity, "encryption": "none"}]},
        ]})
        v2fly.route(source, tag)
    sing_server.inbound("vless", 20564, users=[{"uuid": identity}])
    packetaddr_log = "inbound/vless[in-20564]: [0] inbound packet addr connection"
    probe("reference", "udp", "V2Fly packetaddr to sing-box", 20565, packetaddr_log)
    probe("almagest", "udp", "V2Fly packetaddr to Almagest", 20567)
    packet_client = graph("client", "packetaddr outbound", 20564, tlsEnabled=False, udpEnabled=True,
                          packetEncoding="packetaddr")
    graph_socks("Matrix SOCKS packetaddr", 20568, packet_client, udp=True)
    probe("almagest", "udp", "Almagest packetaddr to sing-box", 20568, packetaddr_log)

    # Use two users on one Xray portal. The bridge tags map the same requested
    # destination to different targets. This detects a cross-user route.
    bridge_b = str(uuid4())
    graph_bridge_b = ""
    for index, name in enumerate(("bare", *CARRIERS)):
        port = 20570 + index * 10
        client_stream, server_stream = carriers(name)
        users = []
        for slot, user_id in enumerate((identity, bridge_b)):
            tag = f"portal-{name}-{slot}"
            bridge = f"bridge-{name}-{slot}"
            users.append({"id": user_id, "email": f"{tag}@test", "reverse": {"tag": tag}})
            xray_server.socks(port + 1 + slot, tag)
            xray_out(xray_client, bridge, port, user_id, client_stream, reverse=bridge)
            xray_client.outbound(bridge + "-target", "freedom", settings=local_freedom(f"{LOOPBACK}:{20645 + slot}"))
            xray_client.route(bridge, bridge + "-target")
            probe("reference", "reverse", f"Xray reverse {name} user {slot}", port + 1 + slot, slot)
        xray_in(xray_server, port, users, server_stream)
        if name == "bare":
            xray_in(xray_server, port + 3, [{**u, "reverse": {"tag": u["reverse"]["tag"] + "-graph"}} for u in users])
            for slot in range(2):
                graph_bridge = graph("client", f"bridge {slot}", port + 3, tlsEnabled=False, reverseEnabled=True,
                                     secret="matrix-bridge" if slot else "peer")
                if slot:
                    graph_bridge_b = graph_bridge
                node(f"Matrix bridge target {slot}", "HttpServer", [f"Network -> [{graph_bridge}] Reverse"],
                     host="127.0.0.1", port=20644, response=f"bridge-{slot}")
                xray_server.socks(port + 4 + slot, f"portal-{name}-{slot}-graph")
                probe("almagest", "reverse", f"Almagest bridge user {slot}", port + 4 + slot, slot)
    # Translate the same required ECH setting from the share URI into the
    # Mihomo profile. The no-key control serves the same certificate.
    ech_result = subprocess.check_output(
        ["xray-routing", "tls", "ech", "--serverName", "other.test"], text=True,
    ).splitlines()
    ech_list, ech_keys = ech_result[1], ech_result[3]
    ech_server = stream(True, "builtin")
    ech_server["tlsSettings"].update(echServerKeys=ech_keys, minVersion="1.3")
    xray_in(xray_server, 20650, [{"id": identity}], ech_server)
    no_ech = deepcopy(ech_server)
    del no_ech["tlsSettings"]["echServerKeys"]
    xray_in(xray_server, 20651, [{"id": identity}], no_ech)
    graph("server", "external ECH inbound", 20652, tlsEnabled=False)
    xray_server.inbound("dokodemo-door", 20653, settings={"address": LOOPBACK, "port": 20652},
                        streamSettings=ech_server)

    def share_link(port, **fields):
        query = urlencode({"security": "tls", "sni": "vless.test", "encryption": "none", **fields})
        return f"vless://{identity}@{LOOPBACK}:{port}?{query}"

    links = {
        "ech": share_link(20650, type="tcp", ech=ech_list),
        "ech-control": share_link(20650, type="tcp"),
        "guna": share_link(20510, type="grpc", serviceName="GraphTunnel", mode="guna"),
        "guna-control": share_link(20510, type="grpc", serviceName="GraphTunnel", mode="gun"),
    }
    ech_uri = urlsplit(links["ech"])
    ech_fields = parse_qs(ech_uri.query)
    proxy = {"type": "vless", "server": ech_uri.hostname, "uuid": ech_uri.username, "tls": True,
             "servername": ech_fields["sni"][0], "ech-opts": {"enable": True, "config": ech_fields["ech"][0]}}
    mihomo = {
        "log-level": "debug",
        "listeners": [
            {"name": name, "type": "socks", "listen": LOOPBACK, "port": socks, "proxy": name}
            for name, socks in (("ech", 20654), ("no-ech", 20655), ("graph", 20656))
        ],
        "proxies": [{**proxy, "name": name, "port": port}
                    for name, port in (("ech", ech_uri.port), ("no-ech", 20651), ("graph", 20653))],
    }
    Path("matrix-mihomo-client.json").write_text(json.dumps(mihomo))
    probe("reference", "tcp", "Mihomo ECH to Xray", 20654)
    probe("reference", "ech-rejected", "Mihomo ECH to Xray without ECH keys", 20655)
    probe("reference", "guna", "Xray gRPC codec capability")
    probe("almagest", "tcp", "Mihomo ECH through Xray TLS termination to Almagest", 20656)
    node("Matrix share client", "VlessClient", ["out -> [Transport] Network"], tlsEnabled=False)
    Path("matrix-links.json").write_text(json.dumps(links))

    # A missing client route must fail instead of reaching the target directly.
    sing_client.rules.append({"action": "reject"})
    for peer in (xray_server, xray_client, sing_server, sing_client, v2fly):
        peer.write()
    Path("matrix-checks.json").write_text(json.dumps(checks))
    return {"matrix-bridge": {"Value": bridge_b, "Nodes": [graph_bridge_b]}}

"""Build paired upstream and Almagest profiles for the additional VLESS matrix."""

import json
import subprocess
from copy import deepcopy
from functools import partial
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import uuid4

LOOPBACK = "127.0.0.1"
IPV6_LOOPBACK = "::1"
PACKET_LISTEN_IP = "127.0.0.2"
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


def local_freedom(redirect=None, *, ipv6=False):
    settings = {"finalRules": [{"action": "allow", "ip": [LOOPBACK, IPV6_LOOPBACK] if ipv6 else [LOOPBACK]}]}
    if redirect:
        settings["redirect"] = redirect
    return settings


def xray_in(peer, port, users, carrier=None, decryption="none", *, listen=LOOPBACK):
    peer.inbound("vless", port, listen=listen, settings={"clients": users, "decryption": decryption},
                 **({"streamSettings": carrier} if carrier else {}))


def xray_out(peer, tag, port, identity, carrier=None, mux=None, encryption="none", reverse=None, *, multiplex=None,
             flow="", address=LOOPBACK):
    settings = {"address": address, "port": port, "id": identity, "encryption": encryption}
    if flow:
        settings["flow"] = flow
    if reverse:
        settings["reverse"] = {"tag": reverse}
    if multiplex:
        settings["multiplex"] = multiplex
    peer.outbound(tag, "vless", settings=settings, **({"streamSettings": carrier} if carrier else {}),
                  **({"mux": mux} if mux else {}))


def additional_mux_and_udp(graph, socks, probe, identity, stream, keys, sing_tls, udp_egress):
    sing_server = PeerConfig("carriers-sing-server", sing=True)
    sing_server.outbound("direct", "direct")
    sing_client = PeerConfig("carriers-sing-client", sing=True)
    client_tls, server_tls = sing_tls
    for network, base in (("ws", 21300), ("grpc", 21312)):
        host = "vless.test"
        listener_host = host
        if network == "ws":
            transport = {"type": "ws", "path": "/graph", "headers": {"Host": host}}
            fields = {"path": "/graph"}
        else:
            transport = {"type": "grpc", "service_name": "GraphTunnel"}
            fields = {"serviceName": "GraphTunnel"}
            # The pinned sing-box gRPC transport sends the SNI and port as its authority.
            listener_host = f"{host}:{base + 1}"
        fields.update(network=network, serverName=host, muxMaxStreams=8)
        sing_server.inbound("vless", base, users=[{"uuid": identity}], tls=server_tls,
                            transport=transport, multiplex={"enabled": True})
        graph("server", f"sing mux {network} inbound", base + 1,
              host=listener_host, muxProtocol="sing-auto", muxPadding=True, **fields)
        for index, protocol in enumerate(PROTOCOLS):
            label = f"{network} {protocol}"
            for endpoint, port, padding, phase, log_role in (
                (base, base + 2 + index, False, "carrier-reference", sing_server.role),
                (base + 1, base + 5 + index, True, "carrier-almagest", sing_client.role),
            ):
                tag = f"{network}-{protocol}-{endpoint}"
                sing_client.outbound(tag, "vless", server=LOOPBACK, server_port=endpoint, uuid=identity,
                                     tls=client_tls, transport=transport, multiplex={
                                         "enabled": True, "protocol": protocol, "max_connections": 1, "padding": padding,
                                     })
                sing_client.socks(port, tag)
                direction = "to sing-box" if endpoint == base else "to Almagest"
                probe(phase, "sing-carrier-mux", f"sing-box {label} {direction}", port, log_role,
                      str(endpoint) if endpoint == base else tag)
            name = graph("client", f"sing mux {label}", base, host=host,
                         muxProtocol=protocol, muxMaxConnections=1, **fields)
            socks("Matrix SOCKS sing mux " + label, base + 8 + index, name)
            probe("carrier-almagest", "sing-carrier-mux", f"Almagest {label}", base + 8 + index,
                  sing_server.role, str(base))
    sing_client.rules.append({"action": "reject"})

    xray_server = PeerConfig("carriers-xray-server")
    xray_server.outbound("direct", "freedom", settings=local_freedom(ipv6=True))
    xray_client = PeerConfig("carriers-xray-client")
    xray_client.outbound("reject", "blackhole")
    encryption, decryption = keys["encryption"]
    graph_encryption = keys["graph-encryption"]
    decrypt_fields = {"decryption": "mlkem768x25519plus.native.0s", "decryptionSecret": "decrypt-key"}
    mux = {"enabled": True, "concurrency": 8, "xudpConcurrency": -1}
    mux_fields = {"tlsEnabled": False, "muxProtocol": "xray", "muxMaxConnections": 1, "muxMaxStreams": 8}
    xray_in(xray_server, 21324, [{"id": identity}], decryption=decryption)
    graph("server", "encrypted RAW mux inbound", 21325, **mux_fields, **decrypt_fields)
    for tag, port, endpoint, key in (
        ("encrypted-raw", 21326, 21324, encryption), ("encrypted-raw-graph", 21327, 21325, graph_encryption),
    ):
        xray_out(xray_client, tag, endpoint, identity, mux=mux, encryption=key)
        xray_client.socks(port, tag)
    name = graph("client", "encrypted RAW mux outbound", 21324, encryption=encryption, **mux_fields)
    socks("Matrix SOCKS encrypted RAW mux", 21328, name)
    probe("carrier-reference", "xray-mux", "Xray encrypted RAW mux", 21326, xray_server.role)
    probe("carrier-almagest", "xray-mux-inbound", "Xray encrypted RAW mux to Almagest",
          21327, 21325, xray_client.role, "encrypted-raw-graph")
    probe("carrier-almagest", "xray-mux", "Almagest encrypted RAW mux to Xray", 21328, xray_server.role)

    seed = "carrier-udp"
    kcp = {"network": "kcp", "finalmask": {"udp": [{"type": "mkcp-legacy", "settings": {"value": seed}}]}}
    for network, base, client_transport, server_transport, fields, encrypted in (
        ("kcp", 21330, kcp, kcp, {"tlsEnabled": False, "mkcpSeed": seed}, False),
        ("ws", 21340, stream(False, "ws"), stream(True, "ws"),
         {"serverName": "vless.test", "host": "vless.test", "path": "/graph"}, True),
    ):
        fields.update(network=network, udpEnabled=True)
        xray_in(xray_server, base, [{"id": identity}], server_transport, decryption if encrypted else "none")
        graph("server", f"{network} UDP inbound", base + 1, proxy=udp_egress, **fields,
              **(decrypt_fields if encrypted else {}))
        for index, encoding in enumerate(("native", "xudp")):
            label = f"{network} {encoding}"
            udp_mux = {"enabled": True, "concurrency": -1, "xudpConcurrency": 1} if encoding == "xudp" else None
            for port, endpoint, key in (
                (base + 2 + index, base, encryption), (base + 4 + index, base + 1, graph_encryption),
            ):
                tag = f"{network}-{encoding}-{endpoint}"
                xray_out(xray_client, tag, endpoint, identity, client_transport, mux=udp_mux,
                         encryption=key if encrypted else "none")
                xray_client.socks(port, tag, udp=True)
            client_fields = {"encryption": encryption} if encrypted else {}
            name = graph("client", label, base, packetEncoding=encoding, **fields, **client_fields)
            socks("Matrix SOCKS " + label, base + 6 + index, name, udp=True)
            probe("carrier-reference", "xray-carrier-udp", f"Xray {label}",
                  base + 2 + index, encoding, False, xray_server.role)
            probe("carrier-almagest", "xray-carrier-udp", f"Almagest {label} to Xray",
                  base + 6 + index, encoding, encoding == "native", xray_server.role)
            probe("carrier-almagest", "graph-carrier-udp", f"Xray {label} to Almagest", base + 4 + index, encoding)
            if encrypted:
                tag = f"wrong-key-{encoding}"
                for endpoint, port, key in (
                    (base, 21352 + index, graph_encryption), (base + 1, 21348 + index, encryption),
                ):
                    outbound = f"{tag}-{endpoint}"
                    xray_out(xray_client, outbound, endpoint, identity, client_transport, mux=udp_mux, encryption=key)
                    xray_client.socks(port, outbound, udp=True)
                probe("carrier-reference", "carrier-udp-rejected", f"Xray {label} with wrong key",
                      21352 + index, False, xray_server.role)
                probe("carrier-almagest", "carrier-udp-rejected", f"Xray {label} to Almagest with wrong key",
                      21348 + index, False, xray_client.role, f"{tag}-{base + 1}")
                name = graph("client", f"wrong key {label}", base, packetEncoding=encoding,
                             encryption=graph_encryption, **fields)
                socks("Matrix SOCKS wrong key " + label, 21350 + index, name, udp=True)
                probe("carrier-almagest", "carrier-udp-rejected", f"Almagest {label} with wrong key",
                      21350 + index, encoding == "native", xray_server.role)

    ipv6_carriers(graph, socks, probe, identity, stream, xray_server, xray_client)
    for peer in (sing_server, sing_client, xray_server, xray_client):
        peer.write()


def ipv6_carriers(graph, socks, probe, identity, stream, xray_server, xray_client):
    wrong_id = str(uuid4())
    for mode, base, encoding, fields in (
        ("bare", 21360, "native", {"tlsEnabled": False}),
        ("ws", 21370, "xudp", {"network": "ws", "host": "vless.test", "path": "/graph", "serverName": "vless.test"}),
    ):
        label = f"IPv6 {mode}"
        traffic = "native UDP" if encoding == "native" else "XUDP"
        fields["udpEnabled"] = True
        xray_in(xray_server, base, [{"id": identity}], stream(True, mode), listen=IPV6_LOOPBACK)
        graph("server", label + " inbound", base + 1, ipv6=True, **fields)
        mux = {"enabled": True, "concurrency": -1, "xudpConcurrency": 1} if encoding == "xudp" else None

        for phase, peer, endpoint, valid_port, rejected_port in (
            ("carrier-reference", "Xray", base, base + 2, base + 5),
            ("carrier-almagest", "Almagest", base + 1, base + 3, base + 6),
        ):
            for port, user in ((valid_port, identity), (rejected_port, wrong_id)):
                tag = f"ipv6-{mode}-{port}"
                xray_out(xray_client, tag, endpoint, user, stream(False, mode), mux=mux, address=IPV6_LOOPBACK)
                xray_client.socks(port, tag, udp=True)
            probe(phase, "tcp-rejected", f"Xray {label} wrong UUID to {peer}", rejected_port)
            probe(phase, "ipv6-carrier", f"Xray {label} TCP and {traffic} to {peer}",
                  valid_port, False, encoding if endpoint == base else None)

        name = graph("client", label + " outbound", base, ipv6=True, packetEncoding=encoding, **fields)
        socks("Matrix SOCKS " + label, base + 4, name, udp=True)
        probe("carrier-almagest", "ipv6-carrier", f"Almagest {label} TCP and {traffic} to Xray",
              base + 4, encoding == "native", encoding)
        imported = graph("client", label + " reimported", base, secret="", tlsEnabled=False)
        socks("Matrix SOCKS " + label + " reimported", base + 7, imported)
        probe("carrier-ipv6-reimport", "tcp", f"Almagest {label} to Xray after share reimport", base + 7)


def generate(node, allowed, identity, stream, keys, sing_tls, carrier_node):
    xray_server = PeerConfig("xray-server")
    xray_server.outbound("direct", "freedom", settings=local_freedom())
    reverse_reference = PeerConfig("reverse-reference")
    reverse_reference.outbound("reject", "blackhole")
    xray_client = PeerConfig("xray-client")
    xray_client.outbound("reject", "blackhole")
    xhttp_server = PeerConfig("xhttp-mux-server")
    xhttp_server.outbound("direct", "freedom", settings=local_freedom())
    xhttp_client = PeerConfig("xhttp-mux-client")
    xhttp_client.outbound("reject", "blackhole")
    sing_server = PeerConfig("sing-server", sing=True)
    sing_server.outbound("direct", "direct")
    sing_client = PeerConfig("sing-client", sing=True)
    checks = {}

    def probe(phase, kind, label, *args):
        checks.setdefault(phase, []).append([kind, label, *args])

    def graph(kind, name, port, secret="peer", proxy="Transport", *, add_node=node, ipv6=False, **fields):
        name = "Matrix " + name
        host = f"[{IPV6_LOOPBACK}]" if ipv6 else LOOPBACK
        if secret == "peer":
            allowed.append(name)
        if kind == "client":
            add_node(name, "VlessClient", ["out -> [Transport] Network"],
                     address=f"{host}:{port}", uuidSecret=secret, **fields)
        else:
            add_node(name, "VlessServer", ["listen -> [Transport] Network", f"proxy -> [{proxy}] Network"],
                     address=f"{host}:{port}", users=[{"id": "matrix", "uuidSecret": secret}], **fields)
        return name

    def graph_socks(name, port, client, udp=False, *, add_node=node):
        add_node(name, "LocalProxy", [f"proxy -> [{client}] Network"],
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

    multiplex = {"concurrency": 8}
    legacy_mux = {"enabled": True, "xudpConcurrency": -1, **multiplex}
    for name, port in CARRIERS.items():
        client_stream, server_stream = carriers(name)
        xray_in(xray_server, port, [{"id": identity}], server_stream)
        xray_out(xray_client, name, port, identity, client_stream, mux=legacy_mux)
        xray_client.socks(port + 1, name)
        xray_out(xray_client, name + "-direct", port, identity, client_stream)
        xray_client.socks(port + 2, name + "-direct")
        if name == "xhttp":
            probe("reference", "xhttp-mux", "Xray mux over XHTTP stream-one", port + 1, port + 2)
            upstream_port, inbound_port = port + 3, port + 5
            to_graph_socks, graph_socks_port = port + 6, port + 7
            peer_client, peer_server = xhttp_client, xhttp_server
            mux_settings = {"multiplex": multiplex}
            xray_in(peer_server, upstream_port, [{"id": identity}], server_stream)
            xray_out(peer_client, name, upstream_port, identity, client_stream, **mux_settings)
            peer_client.socks(port + 4, name)
            probe("reference", "xray-mux", "November 25 Xray mux over XHTTP stream-one",
                  port + 4, peer_server.role)
        else:
            upstream_port, inbound_port = port, port + 3
            to_graph_socks, graph_socks_port = port + 4, port + 5
            peer_client, peer_server = xray_client, xray_server
            mux_settings = {"mux": legacy_mux}
            probe("reference", "xray-mux", "Xray mux over " + name, port + 1, peer_server.role, port + 2)

        inbound_fields, outbound_fields = {}, {}
        transport = {"muxProtocol": "xray", "muxMaxConnections": 1, "muxMaxStreams": 8}
        to_graph = deepcopy(client_stream)
        if name == "reality":
            short_id = client_stream["realitySettings"]["shortId"]
            transport.update(security="reality", serverName="vless.test", shortId=short_id)
            inbound_fields.update(privateKeySecret="matrix-reality", realityTarget=f"{LOOPBACK}:20658")
            outbound_fields.update(publicKey=keys["reality"][1], fingerprint="chrome133")
            to_graph["realitySettings"]["publicKey"] = keys["graph-reality"][1]
        else:
            transport.update(network=name, serverName="vless.test", host="vless.test")
            if name == "grpc":
                transport["serviceName"] = "GraphTunnel"
            else:
                transport["path"] = "/graph"
        inbound = graph("server", "mux " + name + " inbound", inbound_port, **transport, **inbound_fields)
        if name == "reality":
            mux_reality_inbound = inbound
        client = graph("client", "mux " + name + " outbound", upstream_port, **transport, **outbound_fields)
        xray_out(peer_client, name + "-graph", inbound_port, identity, to_graph, **mux_settings)
        peer_client.socks(to_graph_socks, name + "-graph")
        graph_socks("Matrix SOCKS mux " + name, graph_socks_port, client)
        probe("almagest", "xray-mux-inbound", "Xray mux to Almagest over " + name,
              to_graph_socks, inbound_port, peer_client.role, name + "-graph")
        probe("almagest", "xray-mux", "Almagest mux to Xray over " + name,
              graph_socks_port, peer_server.role)

    xray_in(xray_server, 20830, [{"id": identity}], stream(True, "bare"))
    graph("server", "mixed Xray mux inbound", 20832, tlsEnabled=False, udpEnabled=True,
          muxProtocol="xray", muxMaxConnections=1, muxMaxStreams=8)
    for phase, port in (("reference", 20830), ("almagest", 20832)):
        tag = "mixed-mux-" + phase
        xray_out(xray_client, tag, port, identity, stream(False, "bare"),
                 mux={"enabled": True, "concurrency": 8, "xudpConcurrency": 0})
        xray_client.socks(port + 1, tag, udp=True)
        probe(phase, "xray-mux-mixed", "Xray TCP and UDP on one Mux.Cool carrier", port + 1, port, tag)
        probe(phase, "vless-addons", "VLESS request with an unknown protobuf field", port, identity)

    # One inbound accepts all three sing-mux codecs with the same padding policy.
    sing_server.inbound("vless", 20540, users=[{"uuid": identity}], multiplex={"enabled": True})
    graph("server", "sing mux inbound", 20541, tlsEnabled=False, muxProtocol="sing-auto", muxPadding=True)
    for index, protocol in enumerate(PROTOCOLS):
        reference_port, server_port, client_port = (20542 + index, 20545 + index, 20548 + index)
        for tag, carrier_port, socks_port, padding in (
            (protocol, 20540, reference_port, False), (protocol + "-graph", 20541, server_port, True),
        ):
            sing_client.outbound(tag, "vless", server=LOOPBACK, server_port=carrier_port, uuid=identity,
                                 multiplex={"enabled": True, "protocol": protocol, "max_connections": 1,
                                            "padding": padding})
            sing_client.socks(socks_port, tag)
        client = graph("client", protocol, 20540, tlsEnabled=False, muxProtocol=protocol,
                       muxMaxConnections=1, muxMaxStreams=2)
        graph_socks("Matrix SOCKS " + protocol, client_port, client)
        probe("reference", "mux", "sing-box " + protocol + " to shared inbound", reference_port, 20540)
        probe("almagest", "mux", "Almagest " + protocol + " to sing-box", client_port, 20540)
        probe("almagest", "mux", "Padded sing-box " + protocol + " to shared Almagest inbound", server_port, 20541)
    sing_client.outbound("unpadded", "vless", server=LOOPBACK, server_port=20541, uuid=identity,
                         multiplex={"enabled": True, "protocol": "smux", "max_connections": 1})
    sing_client.socks(20551, "unpadded")
    probe("almagest", "mux-rejected", "Unpadded sing-box to padding-required Almagest", 20551, "unpadded")
    probe("almagest", "mux-unknown", "Unknown sing-box mux protocol to Almagest", 20541, identity)

    udp_egress = "Matrix UDP egress"
    # Mark unconnected graph sockets so the target can distinguish native UDP
    # from XUDP at the Almagest listener without inspecting the secure carrier.
    node(udp_egress, "Remapper", ["Network -> [Transport] Network"],
         rules=f"LISTEN\nUDP\nAND\nREMAP SRC ADDR {PACKET_LISTEN_IP}")
    additional_mux_and_udp(partial(graph, add_node=carrier_node), partial(graph_socks, add_node=carrier_node),
                           probe, identity, stream, keys, sing_tls, udp_egress)
    encryption, decryption = keys["encryption"]
    graph_encryption = keys["graph-encryption"]
    dec_profile = "mlkem768x25519plus.native.0s"
    xray_in(xray_server, 20560, [{"id": identity}], decryption=decryption)
    xray_out(xray_client, "udp-encryption", 20560, identity, encryption=encryption)
    xray_client.socks(20561, "udp-encryption", udp=True)
    probe("reference", "encrypted-udp", "Xray UDP with VLESS Encryption", 20561)
    graph("server", "encrypted UDP inbound", 20661, proxy=udp_egress, tlsEnabled=False, udpEnabled=True,
          decryption=dec_profile, decryptionSecret="decrypt-key")
    for tag, socks, key in (("encrypted-udp-graph", 20662, graph_encryption),
                            ("encrypted-udp-wrong-key", 20666, encryption)):
        xray_out(xray_client, tag, 20661, identity, encryption=key)
        xray_client.socks(socks, tag, udp=True)
    for label, encoding, socks, key in (("native UDP", "native", 20663, encryption),
                                      ("XUDP", "xudp", 20664, encryption),
                                      ("wrong key", "native", 20665, graph_encryption)):
        label = f"encrypted {label}"
        client = graph("client", label, 20560, tlsEnabled=False, udpEnabled=True,
                       packetEncoding=encoding, encryption=key)
        graph_socks("Matrix SOCKS " + label, socks, client, udp=True)
    probe("almagest", "encrypted-udp", "Almagest native UDP and XUDP to Xray with Encryption", 20663, 20664)
    probe("almagest", "graph-udp-commands", "Xray native UDP and XUDP to Almagest with Encryption", 20662, [53])
    probe("almagest", "udp-rejected", "Almagest to Xray with the wrong Encryption key", 20665, True)
    probe("almagest", "udp-rejected", "Xray to Almagest with the wrong Encryption key", 20666, False)

    client_tls, server_tls = sing_tls
    sing_server.inbound("vless", 20562, users=[{"uuid": identity}], tls=server_tls, transport={"type": "quic"})
    sing_client.outbound("udp-quic", "vless", server=LOOPBACK, server_port=20562, uuid=identity,
                         tls=client_tls, transport={"type": "quic"}, packet_encoding="")
    sing_client.socks(20563, "udp-quic")
    quic_log = [f"inbound/vless[in-20562]: [0] inbound packet connection to {LOOPBACK}:{port}"
                for port in (53, 20660)]
    probe("reference", "quic-udp", "sing-box native UDP over V2Ray QUIC", 20563, False, None, *quic_log)
    graph("server", "QUIC UDP inbound", 20667, proxy=udp_egress,
          network="quic", serverName="vless.test", udpEnabled=True)
    sing_client.outbound("udp-quic-graph", "vless", server=LOOPBACK, server_port=20667, uuid=identity,
                         tls=client_tls, transport={"type": "quic"}, packet_encoding="")
    sing_client.socks(20668, "udp-quic-graph")
    client = graph("client", "QUIC UDP outbound", 20562, network="quic", serverName="vless.test", udpEnabled=True)
    graph_socks("Matrix SOCKS QUIC UDP", 20669, client, udp=True)
    probe("almagest", "quic-udp", "Almagest native UDP to sing-box over V2Ray QUIC", 20669, True, None, *quic_log)
    probe("almagest", "quic-udp", "sing-box native UDP to Almagest over V2Ray QUIC", 20668, False, [])

    reality_client, reality_server = carriers("reality")
    reality_client["realitySettings"]["fingerprint"] = "chrome"
    xray_in(xray_server, 20670, [{"id": identity}], reality_server)
    xray_out(xray_client, "reality-udp", 20670, identity, reality_client)
    xray_client.socks(20671, "reality-udp", udp=True)
    probe("reference", "reality-udp", "Xray empty-flow RAW + REALITY UDP", 20671)

    graph_private, graph_public = keys["graph-reality"]
    short_id = reality_client["realitySettings"]["shortId"]
    graph_reality = graph("server", "REALITY UDP inbound", 20672, proxy=udp_egress, udpEnabled=True, security="reality",
                          realityTarget=f"{LOOPBACK}:20658", serverName="vless.test",
                          shortId=short_id, privateKeySecret="matrix-reality")
    to_graph = deepcopy(reality_client)
    to_graph["realitySettings"]["publicKey"] = graph_public
    xray_out(xray_client, "reality-udp-graph", 20672, identity, to_graph)
    xray_client.socks(20673, "reality-udp-graph", udp=True)
    for encoding, socks in (("native", 20674), ("xudp", 20675)):
        client = graph("client", f"REALITY UDP {encoding}", 20670, udpEnabled=True, packetEncoding=encoding,
                       security="reality", serverName="vless.test", shortId=short_id,
                       publicKey=keys["reality"][1], fingerprint="chrome133")
        graph_socks(f"Matrix SOCKS REALITY UDP {encoding}", socks, client, udp=True)
    probe("almagest", "reality-udp", "Almagest empty-flow RAW + REALITY UDP to Xray", 20674, 20675)
    probe("almagest", "graph-udp-commands", "Xray empty-flow RAW + REALITY UDP to Almagest", 20673, [53, 443])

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

    multi_portal = "Matrix two-bridge portal"
    allowed.append(multi_portal)
    multi_access = {}
    users = []
    for slot, (bridge_id, bridge_secret, carrier_port) in enumerate(
        ((identity, "peer", 20705), (bridge_b, "matrix-bridge", 20704))
    ):
        route = f"site-{slot}"
        bridge = f"multi-bridge-{slot}"
        access = f"multi-access-{slot}"
        access_id = str(uuid4())
        for role, secret in (("bridge", bridge_secret), ("access", access)):
            users.append({"id": f"{role}-{slot}", "uuidSecret": secret, "reverseRole": role, "reverseTag": route})
        multi_access[access] = {"Value": access_id, "Nodes": [multi_portal]}
        xray_out(xray_client, bridge, carrier_port, bridge_id, reverse=bridge)
        xray_client.outbound(bridge + "-target", "freedom", settings=local_freedom(f"{LOOPBACK}:{20708 + slot}"))
        xray_client.route(bridge, bridge + "-target")
        xray_out(xray_client, access, 20704, access_id)
        xray_client.socks(20706 + slot, access)
    node(multi_portal, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Backend] Network"],
         address=f"{LOOPBACK}:20704", tlsEnabled=False, users=users)
    probe("almagest", "reverse-isolation", "Two Xray bridge identities on one Almagest portal")

    reverse_access = str(uuid4())
    reverse_portals = []
    reverse_target = 20790
    vision = "xtls-rprx-vision"
    peer_0rtt = encryption.replace(".1rtt.", ".0rtt.")
    graph_0rtt = graph_encryption.replace(".1rtt.", ".0rtt.")
    peer_tickets = decryption.replace(".0s.", ".600s.")

    def xray_bridge(tag, port, carrier, key="none", flow="", *, udp=False):
        xray_out(xray_client, tag, port, identity, carrier, encryption=key, reverse=tag, flow=flow)
        if udp:
            xray_client.outbound(tag + "-udp", "freedom", settings=local_freedom())
            xray_client.rules.append({
                "type": "field", "inboundTag": [tag], "network": "udp", "outboundTag": tag + "-udp",
            })
        xray_client.outbound(tag + "-target", "freedom", settings=local_freedom(f"{LOOPBACK}:{reverse_target}"))
        xray_client.route(tag, tag + "-target")

    def xray_portal(peer, tag, port, socks, carrier, key="none", flow="", *, udp=False):
        account = {"id": identity, "email": tag + "@test", "reverse": {"tag": tag}}
        if flow:
            account["flow"] = flow
        xray_in(peer, port, [account], carrier, decryption=key)
        peer.socks(socks, tag, udp=udp)

    xray_portal(xray_server, "reverse-udp-reference", 20821, 20822, stream(True, "bare"), udp=True)
    xray_bridge("reverse-udp-reference", 20820, stream(False, "bare"), udp=True)
    probe("reference", "reverse-udp", "Xray RAW reverse UDP", 20822, 20820, 20821, reverse_target)

    xray_portal(reverse_reference, "reverse-encrypted-reference", 20701, 20702, stream(True, "bare"),
                peer_tickets, vision, udp=True)
    xray_bridge("reverse-encrypted-reference", 20700, stream(False, "bare"), peer_0rtt, vision, udp=True)
    probe("reference", "reverse-replace", "Xray RAW reverse with VLESS Encryption and Vision",
          20702, 20700, 20701, reverse_target, "reverse-encrypted-reference", reverse_reference.role)
    probe("reference", "reverse-udp", "Xray encrypted Vision reverse UDP", 20702, 20700, 20701, reverse_target)

    for index, name in enumerate((*CARRIERS, "raw", "encrypted-vision")):
        port = 20710 + 10 * index
        encrypted = name == "encrypted-vision"
        flow = vision if encrypted else ""
        udp = encrypted or name == "raw"
        client_stream, server_stream = carriers("bare" if udp else name)
        to_graph = deepcopy(client_stream)
        transport = {"serverName": "vless.test"}
        bridge_fields, portal_fields = {}, {}
        if name == "reality":
            transport.update(security="reality", shortId=client_stream["realitySettings"]["shortId"])
            bridge_fields.update(publicKey=keys["reality"][1], fingerprint="chrome133")
            portal_fields.update(privateKeySecret="matrix-reality", realityTarget=f"{LOOPBACK}:20658")
            to_graph["realitySettings"]["publicKey"] = keys["graph-reality"][1]
        elif encrypted:
            transport["tlsEnabled"] = False
            bridge_fields.update(encryption=peer_0rtt, flow=vision)
            portal_fields.update(decryption="mlkem768x25519plus.native.600s", decryptionSecret="decrypt-key")
        elif name == "raw":
            transport["tlsEnabled"] = False
        else:
            transport.update(network=name, host="vless.test")
            if name == "grpc":
                transport["serviceName"] = "GraphTunnel"
            else:
                transport["path"] = "/graph"

        tag = "reverse-substitute-" + name
        xray_portal(xray_server, tag, port + 1, port + 2, server_stream, peer_tickets if encrypted else "none", flow,
                    udp=udp)
        bridge = graph("client", "reverse bridge " + name, port, reverseEnabled=True, **transport, **bridge_fields)
        node("Matrix mapping " + name, "PortMapping", [f"Network -> [{bridge}] Reverse"],
             listenHost=LOOPBACK, listenPort=20644, targetHost=LOOPBACK, targetPort=reverse_target)
        if name != "raw":
            probe("almagest", "reverse-replace", f"Almagest reverse bridge over {name}",
                  port + 2, port, port + 1, reverse_target, tag)
        if udp:
            for packet_port in (53, 20660):
                node(f"Matrix UDP mapping {name} {packet_port}", "PortMapping", [f"Network -> [{bridge}] Reverse"],
                     protocol="udp", listenHost=LOOPBACK, listenPort=packet_port, targetHost=LOOPBACK,
                     targetPort=packet_port)
            probe("almagest", "reverse-udp", f"Almagest reverse UDP bridge over {name}",
                  port + 2, port, port + 1, reverse_target)

        portal = "Matrix reverse portal " + name
        reverse_portals.append(portal)
        allowed.append(portal)
        proxy = "Transport" if name == "reality" else "Backend"
        node(portal, "VlessServer", ["listen -> [Transport] Network", f"proxy -> [{proxy}] Network"],
             address=f"{LOOPBACK}:{port + 4}", udpEnabled=udp, **transport, **portal_fields, users=[
                 {"id": role, "uuidSecret": secret, "reverseRole": role, "flow": flow}
                 for role, secret in (("bridge", "peer"), ("access", "matrix-reverse-access"))
             ])
        xray_bridge(tag, port + 3, to_graph, graph_0rtt if encrypted else "none", flow, udp=udp)
        xray_out(xray_client, tag + "-access", port + 4, reverse_access, to_graph,
                 encryption=graph_0rtt if encrypted else "none", flow=flow)
        xray_client.socks(port + 5, tag + "-access", udp=udp)
        if name != "raw":
            probe("almagest", "reverse-replace", f"Almagest reverse portal over {name}",
                  port + 5, port + 3, port + 4, reverse_target)
        if udp:
            probe("almagest", "reverse-udp", f"Almagest reverse UDP portal over {name}",
                  port + 5, port + 3, port + 4, reverse_target)

        if encrypted:
            xray_bridge("reverse-wrong-key", port + 6, to_graph, peer_0rtt, vision)
            xray_bridge("reverse-wrong-flow", port + 7, to_graph, graph_0rtt, "")
            for offset, field in ((6, "key"), (7, "flow")):
                probe("almagest", "reverse-rejected", f"Almagest rejects reverse {field} mismatch",
                      port + 5, port + offset, port + 4, reverse_target)

    # Translate the same required ECH setting from the share URI into the
    # Mihomo profile. The no-key control serves the same certificate.
    ech_result = subprocess.check_output(
        ["xray-routing", "tls", "ech", "--serverName", "other.test"], text=True,
    ).splitlines()
    ech_list, ech_keys = ech_result[1], ech_result[3]
    Path("matrix-ech-keys").write_text(ech_keys)
    rotated = subprocess.check_output(
        ["xray-routing", "tls", "ech", "--serverName", "other.test"], text=True,
    ).splitlines()
    Path("matrix-ech-dns-keys").write_text(rotated[3])
    Path("matrix-ech-dns-rotated").write_text(rotated[1])
    Path("matrix-ech-dns-record").write_text(ech_list)
    ech_server = stream(True, "builtin")
    ech_server["tlsSettings"].update(echServerKeys=ech_keys, minVersion="1.3")
    xray_in(xray_server, 20650, [{"id": identity}], ech_server)
    no_ech = deepcopy(ech_server)
    del no_ech["tlsSettings"]["echServerKeys"]
    xray_in(xray_server, 20651, [{"id": identity}], no_ech)
    graph("server", "external ECH inbound", 20652, tlsEnabled=False)
    xray_server.inbound("dokodemo-door", 20653, settings={"address": LOOPBACK, "port": 20652},
                        streamSettings=ech_server)
    graph("server", "native ECH inbound", 20676, tlsEnabled=True, serverName="", echKeySecret="matrix-ech")
    for port, name in ((20677, "vless.test"), (20678, "other.test")):
        profile = deepcopy(ech_server)
        cert = profile["tlsSettings"]["certificates"][0]
        cert["certificateFile"] = str(Path(f"ech-{name}.pem").resolve())
        xray_in(xray_server, port, [{"id": identity}], profile)

    def share_link(port, **fields):
        query = urlencode({"security": "tls", "sni": "vless.test", "encryption": "none", **fields})
        return f"vless://{identity}@{LOOPBACK}:{port}?{query}"

    resolver = "config.vless.test+udp://127.0.0.1:20683"
    ech_client = stream(False, "builtin")
    ech_client["tlsSettings"].update(echConfigList=resolver, minVersion="1.3", fingerprint="unsafe")
    xray_out(xray_client, "ech-dns", 20676, identity, ech_client)
    xray_client.socks(20682, "ech-dns")
    links = {
        "ech": share_link(20650, type="tcp", ech=ech_list),
        "ech-control": share_link(20650, type="tcp"),
        "ech-native": share_link(20677, type="tcp", ech=ech_list),
        "ech-dns": share_link(20676, type="tcp", ech=resolver),
        "ech-doh": share_link(20676, type="tcp", ech="config.vless.test+https://127.0.0.1:20684/dns-query"),
        "ech-no-keys": share_link(20651, type="tcp", ech=ech_list),
        "ech-wrong-inner": share_link(20678, type="tcp", ech=ech_list),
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
            for name, socks in (("ech", 20654), ("no-keys", 20655), ("graph", 20656),
                                ("native", 20679), ("plain", 20681))
        ],
        "proxies": [{**proxy, "name": name, "port": port}
                    for name, port in (("ech", ech_uri.port), ("no-keys", 20651), ("graph", 20653), ("native", 20676))]
        + [{**proxy, "name": "plain", "port": 20676, "ech-opts": {"enable": False}}],
    }
    Path("matrix-mihomo-client.json").write_text(json.dumps(mihomo))
    probe("reference", "tcp", "Mihomo ECH to Xray", 20654)
    probe("reference", "ech-rejected", "Mihomo ECH to Xray without ECH keys", 20655)
    probe("reference", "guna", "Xray gRPC codec capability")
    probe("almagest", "tcp", "Mihomo ECH through Xray TLS termination to Almagest", 20656)
    probe("almagest", "tcp", "Mihomo ECH to the Almagest TLS listener", 20679)
    probe("almagest", "tcp-rejected", "Almagest rejects a ClientHello without ECH", 20681)
    probe("ech-client", "tcp", "Almagest ECH to Xray with an inner-name-only certificate", 20680)
    probe("ech-dns-reference", "tcp", "Xray DNS-discovered ECH to the ECH-required listener", 20682)
    probe("ech-dns-client", "tcp", "Almagest DNS-discovered ECH to the same listener", 20680)
    probe("ech-doh-client", "tcp", "Almagest ECH discovered through an authenticated DoH resolver", 20680)
    probe("ech-dns-rejected", "tcp-rejected", "Almagest rejects an unusable HTTPS answer", 20680)
    probe("ech-no-keys", "tcp-rejected", "Almagest ECH client rejects Xray without ECH keys", 20680)
    probe("ech-wrong-inner", "tcp-rejected", "Almagest ECH client rejects Xray's wrong inner certificate", 20680)
    probe("ech-key-removed", "tcp-rejected", "Mihomo to Almagest after the ECH key is removed", 20679)
    probe("ech-key-restored", "tcp", "Mihomo ECH to Almagest after the ECH key is restored", 20679)

    # The carrier Network has only the TCP mapping. The HTTPS record is
    # available through the DNS client's separate Network.
    node("Matrix ECH carrier", "MockNetwork")
    node("Matrix ECH carrier mapping", "PortMapping", ["Network -> [Matrix ECH carrier] Network"],
         protocol="tcp", listenHost=LOOPBACK, listenPort=20685, targetPort=20677)
    node("Matrix ECH bootstrap resolver", "DnsClient", ["Network -> [Transport] Network"],
         servers="udp://127.0.0.1:20683")
    bootstrap_client = "Matrix ECH bootstrap client"
    node(bootstrap_client, "VlessClient", ["out -> [Matrix ECH carrier] Network",
                                          "Bootstrap DNS -> [Matrix ECH bootstrap resolver] DNS"],
         address=f"{LOOPBACK}:20685", tlsEnabled=True, serverName="vless.test", uuidSecret="peer",
         echConfigList="config.vless.test+bootstrap-dns")
    allowed.append(bootstrap_client)
    graph_socks("Matrix ECH bootstrap SOCKS", 20686, bootstrap_client)
    probe("ech-bootstrap", "tcp", "Almagest resolves ECH on the Bootstrap DNS link and connects to Xray", 20686)
    probe("ech-bootstrap-rejected", "tcp-rejected", "Almagest rejects unusable ECH discovered through Bootstrap DNS", 20686)

    node("Matrix share client", "VlessClient", ["out -> [Transport] Network"], tlsEnabled=False)
    graph_socks("Matrix share SOCKS", 20680, "Matrix share client")
    Path("matrix-links.json").write_text(json.dumps(links))

    # A missing client route must fail instead of reaching the target directly.
    sing_client.rules.append({"action": "reject"})
    for peer in (xray_server, xray_client, reverse_reference, xhttp_server, xhttp_client, sing_server, sing_client, v2fly):
        peer.write()
    Path("matrix-checks.json").write_text(json.dumps(checks))
    return {**multi_access,
            "matrix-bridge": {"Value": bridge_b, "Nodes": [graph_bridge_b, multi_portal]},
            "matrix-reverse-access": {"Value": reverse_access, "Nodes": reverse_portals},
            "matrix-reality": {"Value": graph_private, "Nodes": [graph_reality, mux_reality_inbound,
                                                               "Matrix reverse portal reality"]}}

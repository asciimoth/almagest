"""Create one isolated graph and independent Xray configurations for each role."""
import json
import os
import subprocess
from pathlib import Path
from uuid import uuid4

identity = str(uuid4())
nodes = {}
inbounds = []
outbounds = [{"tag": "target", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}]
rules = []
allowed = []
directory = Path.cwd()


def node(name, kind, links=(), **settings):
    nodes[name] = {"Class": "almagest/" + kind, "Links": list(links), **settings}


node("Transport", "OutNetwork")
node("Backend", "MockNetwork")
node("HTTP target", "HttpServer", ["Network -> [Backend] Network"],
     host="127.0.0.1", port=18090, response="Almagest target")


def keypair():
    lines = subprocess.check_output(["xray", "x25519"], text=True).splitlines()
    private, public = (line.split(": ", 1)[1] for line in lines)
    return private, public


graph_private, graph_public = keypair()
peer_private, peer_public = keypair()
graph_decryption, graph_encryption = keypair()
peer_decryption, peer_encryption = keypair()
short_id = "9a1104"
Path("tls-target").mkdir(exist_ok=True)
Path("tls-target/large.bin").write_bytes(os.urandom(512 * 1024))
node("Graph TLS", "TlsWrapper", ["Network -> [Backend] Network"], serverName="vless.test")
node("Graph TLS target", "HttpServer", ["Network -> [Graph TLS] Network"],
     host="127.0.0.1", port=18094, response="handshake target")
node("Profile egress", "NetworkRouter", ["slot 1 -> [Backend] Network", "slot 2 -> [Transport] Network"],
     rules="DIAL\nADDR_S 127.0.0.1\nAND\nSLOT 2\n\nTRUE\nSLOT 1")


split_modes = ["stream-up", "stream-up-external", "packet-up", "packet-up-external"]


def transport_profile(mode):
    return "xhttp" if mode in split_modes else mode.removesuffix("-external")


def stream(server, mode, wrong_ca=False, download_port=None):
    if mode.startswith("reality"):
        if server:
            settings = {"dest": "127.0.0.1:18094", "serverNames": ["vless.test"],
                        "privateKey": peer_private, "shortIds": [short_id]}
        else:
            settings = {"serverName": "vless.test", "publicKey": graph_public,
                        "fingerprint": "chrome", "shortId": short_id}
        return {"network": "tcp", "security": "reality", "realitySettings": settings}
    if mode == "bare":
        return {"network": "tcp", "security": "none"}
    if server:
        cert = {"certificateFile": str(directory / "server.pem"), "keyFile": str(directory / "server.key")}
        tls = {"certificates": [cert]}
    else:
        tls = {"serverName": "vless.test", "disableSystemRoot": True}
        if not wrong_ca:
            tls["certificates"] = [{"usage": "verify", "certificateFile": str(directory / "ca.pem")}]
    profile = transport_profile(mode)
    transport = {}
    if profile in ("ws", "grpc", "xhttp"):
        tls["alpn"] = ["http/1.1" if profile == "ws" else "h2"]
        transport = {"network": profile}
        if profile == "grpc":
            transport["grpcSettings"] = {"serviceName": "GraphTunnel", "authority": "vless.test"}
        else:
            transport[profile + "Settings"] = {"host": "vless.test", "path": "/graph"}
            if profile == "xhttp":
                transport["xhttpSettings"]["mode"] = mode.removesuffix("-external") if mode in split_modes else "stream-one"
                if mode.startswith("packet-up"):
                    transport["xhttpSettings"]["scMaxEachPostBytes"] = 8192
                if mode in split_modes and not server:
                    transport["xhttpSettings"]["downloadSettings"] = {
                        "address": "127.0.0.1", "port": download_port, "network": "xhttp",
                        "security": "tls", "tlsSettings": tls,
                        "xhttpSettings": {"host": "download.test", "path": "/receive"},
                    }
    return {"network": "tcp", "security": "tls", "tlsSettings": tls, **transport}


stream_modes = ["builtin", "external", "bare", "vision", "reality", "reality-vision"]
for profile in ("ws", "grpc", "xhttp", "encrypted"):
    stream_modes.extend((profile, profile + "-external"))
packet_modes = [
    "vision-xudp", "reality-xudp", "reality-vision-xudp",
    "vision-udp443-xudp", "reality-vision-udp443-xudp",
]
stream_modes.extend(packet_modes + split_modes)
for index, mode in enumerate(stream_modes):
    base = 12000 + 10 * index + (10 if index >= 3 else 0)
    if index >= 6:
        base = 12300 + 10 * (index - 6)
    if mode in split_modes:
        base = 12500 + 10 * split_modes.index(mode)
    packets = mode in packet_modes
    if packets:
        base = 12400 + 10 * packet_modes.index(mode)
    profile = transport_profile(mode)
    flow = "xtls-rprx-vision" if "vision" in mode else ""
    client_flow = flow + "-udp443" if "udp443" in mode else flow
    builtin = mode not in ("external", "bare") and not mode.endswith("-external")
    reality = {"security": "reality", "shortId": short_id} if mode.startswith("reality") else {}
    client_security = dict(reality, publicKey=peer_public, fingerprint="firefox120" if flow else "chrome120") if reality else {}
    server_security = dict(reality, privateKeySecret="reality-key",
                           realityTarget="handshake.graph.test:18094", serverName="vless.test") if reality else {}
    if profile in ("ws", "grpc", "xhttp"):
        fields = {"network": profile, "host": "vless.test"}
        if profile == "grpc":
            fields["serviceName"] = "GraphTunnel"
        else:
            fields["path"] = "/graph"
        if profile == "xhttp":
            fields["xhttpMode"] = mode.removesuffix("-external") if mode in split_modes else "stream-one"
            if mode.startswith("packet-up"):
                fields["scMaxEachPostBytes"] = 8192
            if mode in split_modes:
                server_security.update(downloadHost="download.test", downloadPath="/receive")
                client_security["downloadAddress"] = f"127.0.0.1:{base+6}"
        client_security.update(fields)
        server_security.update(fields)
    if packets:
        client_security.update(udpEnabled=True, packetEncoding="xudp")
        server_security.update(udpEnabled=True, packetEncoding="xudp")
    if profile == "encrypted":
        client_security["encryption"] = "mlkem768x25519plus.native.1rtt." + peer_encryption
        server_security.update(decryption="mlkem768x25519plus.native.0s", decryptionSecret="decrypt-key")
    client, server = "Client " + mode, "Server " + mode
    allowed.extend((client, server))
    for role, name in (("Client", client), ("Server", server)):
        network = "Transport"
        if mode == "external" or mode.endswith("-external"):
            alpn = {"ws": "http/1.1", "grpc": "h2", "xhttp": "h2"}.get(profile, "")
            network = "TLS " + name
            node(network, "TlsWrapper", ["Network -> [Transport] Network"], clientServerName="vless.test",
                 clientAlpn=alpn, serverAlpn=alpn)
        if role == "Client":
            node(name, "VlessClient", [f"out -> [{network}] Network"], address=f"127.0.0.1:{base+1}",
                 tlsEnabled=builtin, serverName="vless.test", uuidSecret="peer", flow=client_flow, **client_security)
        else:
            egress = "Profile egress" if (flow or reality) and not packets else "Backend"
            node(name, "VlessServer", [f"listen -> [{network}] Network", f"proxy -> [{egress}] Network"],
                 address=f"127.0.0.1:{base}", tlsEnabled=builtin, **server_security,
                 users=[{"id": "test", "name": "Peer", "uuidSecret": "peer", "flow": flow}])
    if packets:
        node("SOCKS " + mode, "SocksServer", ["listen -> [Transport] Network", f"proxy -> [{client}] Network"],
             socksHost="127.0.0.1", socksPort=base+2, defaultListenHost="0.0.0.0", commands={"cmdUDPAssoc": True})
    else:
        node("SOCKS " + mode, "LocalProxy", [f"proxy -> [{client}] Network"],
             socksHost="127.0.0.1", socksPort=base+2, wsHost="", wsPort=0)
    inbounds.append({"tag": server, "listen": "127.0.0.1", "port": base+1, "protocol": "vless",
                     "settings": {"decryption": "none", "clients": [{"id": identity, "flow": flow}]},
                     "streamSettings": stream(True, mode)})
    if profile == "encrypted":
        inbounds[-1]["settings"]["decryption"] = "mlkem768x25519plus.native.0s." + peer_decryption
    for wrong in ([False, True] if mode == "builtin" else [False]):
        tag = "wrong-ca" if wrong else client
        inbounds.append({"tag": tag, "listen": "127.0.0.1", "port": base+(4 if wrong else 3),
                         "protocol": "socks", "settings": {"auth": "noauth", "udp": packets}})
        outbounds.append({"tag": tag, "protocol": "vless", "settings": {"vnext": [{
            "address": "127.0.0.1", "port": base, "users": [{"id": identity, "encryption": "none", "flow": client_flow}]}]},
                          "streamSettings": stream(False, mode, wrong, download_port=base + 5)})
        if packets and not flow:
            outbounds[-1]["mux"] = {"enabled": True, "concurrency": -1, "xudpConcurrency": 1, "xudpProxyUDP443": "allow"}
        if profile == "encrypted":
            outbounds[-1]["settings"]["vnext"][0]["users"][0]["encryption"] = "mlkem768x25519plus.native.1rtt." + graph_encryption
        rules.append({"type": "field", "inboundTag": [tag], "outboundTag": tag})

# Both servers also receive clients with a single incorrect profile field.
for index, fault in enumerate(("flow", "publicKey", "shortId")):
    name = "Invalid " + fault
    allowed.append(name)
    base = 12200 + 2 * index
    client = {"security": "reality", "serverName": "vless.test", "shortId": short_id,
              "publicKey": peer_public, "flow": "xtls-rprx-vision"}
    client[fault] = {"flow": "", "publicKey": graph_public, "shortId": "ff"}[fault]
    node(name, "VlessClient", ["out -> [Transport] Network"], address="127.0.0.1:12061",
         uuidSecret="peer", **client)
    node("SOCKS " + name, "LocalProxy", [f"proxy -> [{name}] Network"], socksHost="127.0.0.1",
         socksPort=base, wsHost="", wsPort=0)
    settings = stream(False, "reality")
    user = {"id": identity, "encryption": "none", "flow": "xtls-rprx-vision"}
    if fault == "flow":
        user["flow"] = ""
    else:
        settings["realitySettings"][fault] = peer_public if fault == "publicKey" else "ff"
    inbounds.append({"tag": name, "listen": "127.0.0.1", "port": base+1, "protocol": "socks"})
    outbounds.append({"tag": name, "protocol": "vless", "streamSettings": settings,
                      "settings": {"vnext": [{"address": "127.0.0.1", "port": 12060, "users": [user]}]}})
    rules.append({"type": "field", "inboundTag": [name], "outboundTag": name})

# A separate Xray client uses a TLS endpoint outside the Almagest graph.
inbounds.append({"tag": "frontend", "listen": "127.0.0.1", "port": 12033,
                 "protocol": "socks", "settings": {"auth": "noauth"}})
outbounds.append({"tag": "frontend", "protocol": "vless", "settings": {"vnext": [{
    "address": "127.0.0.1", "port": 12030, "users": [{"id": identity, "encryption": "none"}]}]},
                  "streamSettings": stream(False, "builtin")})
rules.append({"type": "field", "inboundTag": ["frontend"], "outboundTag": "frontend"})

# Each peer sends UDP to a target reachable only through the server's proxy.
# The reverse path has a separate target on the reference peer's network.
for name, network, port in (
    ("graph", "Backend", 18100), ("peer", "Transport", 18101),
    ("graph443", "Backend", 443), ("graph2", "Backend", 18102),
):
    node("UDP target " + name, "UDPPingServer", [f"Network -> [{network}] Network"],
         network="udp4", local_host="127.0.0.1", local_port=port)

for index, encoding in enumerate(("native", "xudp")):
    base = 12100 + index * 10
    client, server = "Client " + encoding, "Server " + encoding
    allowed.extend((client, server))
    settings = {"udpEnabled": True, "packetEncoding": encoding, "tlsEnabled": False}
    node(client, "VlessClient", ["out -> [Transport] Network"], address=f"127.0.0.1:{base+1}",
         uuidSecret="peer", **settings)
    node(server, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Backend] Network"],
         address=f"127.0.0.1:{base}", users=[{"id": "peer", "uuidSecret": "peer"}], **settings)
    node("Ping " + encoding, "UDPPingClient", [f"Network -> [{client}] Network"],
         network="udp4", socket_mode="dial", local_host="0.0.0.0", local_port=0,
         remote_host="127.0.0.1", remote_port=18101, payload=encoding)
    if encoding == "native":
        Path("sing.json").write_text(json.dumps({
            "inbounds": [
                {"type": "vless", "tag": "server", "listen": "127.0.0.1", "listen_port": base+1,
                 "users": [{"uuid": identity}]},
                {"type": "direct", "tag": "forward", "network": "udp", "listen": "127.0.0.1",
                 "listen_port": base+2, "override_address": "127.0.0.1", "override_port": 18100}],
            "outbounds": [{"type": "direct", "tag": "direct"},
                          {"type": "vless", "tag": "client", "server": "127.0.0.1",
                           "server_port": base, "uuid": identity, "packet_encoding": ""}],
            "route": {"rules": [{"inbound": ["forward"], "action": "route", "outbound": "client"}]}
        }))
    else:
        node("XUDP association", "SocksServer", ["listen -> [Transport] Network", f"proxy -> [{client}] Network"],
             socksHost="127.0.0.1", socksPort=12113, wsHost="", wsPort=0,
             defaultListenHost="0.0.0.0", commands={"cmdUDPAssoc": True})
        inbounds.extend([
            {"tag": server, "listen": "127.0.0.1", "port": base+1, "protocol": "vless",
             "settings": {"decryption": "none", "clients": [{"id": identity}]}},
            {"tag": "udp-forward", "listen": "127.0.0.1", "port": base+2, "protocol": "dokodemo-door",
             "settings": {"address": "127.0.0.1", "port": 18100, "network": "udp"}}])
        outbounds.append({"tag": client, "protocol": "vless",
                          "mux": {"enabled": True, "concurrency": -1, "xudpConcurrency": 1},
                          "settings": {"vnext": [{"address": "127.0.0.1", "port": base,
                                                  "users": [{"id": identity, "encryption": "none"}]}]}})
        rules.append({"type": "field", "inboundTag": ["udp-forward"], "outboundTag": client})

protected = Path("protected_alm.hujson")
config = json.loads(protected.read_text())
config["Secrets"]["reality-key"] = {
    "Value": graph_private,
    "Nodes": ["Server " + m for m in stream_modes if m.startswith("reality")],
}
config["Secrets"]["decrypt-key"] = {"Value": graph_decryption, "Nodes": ["Server encrypted", "Server encrypted-external"]}
config["Secrets"]["peer"] = {"Value": identity, "Nodes": allowed}
config["TLS"]["BuiltinCA"] = {"PEM": Path("ca-pair.pem").read_text()}
protected.write_text(json.dumps(config))
Path("alm.hujson").write_text(json.dumps({"nodes": nodes}))
peer_config = {
    "log": {"loglevel": "info"},
    "inbounds": inbounds, "outbounds": outbounds, "routing": {"rules": rules},
    "dns": {"hosts": {"target.xray.test": "127.0.0.1", "vless.test": "127.0.0.1"}, "servers": ["localhost"]},
}


def uses_new_peer(tag):
    return "encrypted" in tag or any(tag.endswith(" " + mode) for mode in packet_modes + split_modes)


for newer, name in ((False, "xray.json"), (True, "encryption.json")):
    profile = dict(peer_config)
    profile["inbounds"] = [i for i in inbounds if uses_new_peer(i["tag"]) == newer]
    profile["outbounds"] = [o for o in outbounds if o["tag"] == "target" or uses_new_peer(o["tag"]) == newer]
    profile["routing"] = {"rules": [r for r in rules if uses_new_peer(r["outboundTag"]) == newer]}
    Path(name).write_text(json.dumps(profile))

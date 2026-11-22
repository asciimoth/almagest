"""Create one isolated graph and independent Xray configurations for each role."""
import json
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


def stream(server, mode, wrong_ca=False):
    if mode == "bare":
        return {"network": "tcp", "security": "none"}
    if server:
        cert = {"certificateFile": str(directory / "server.pem"), "keyFile": str(directory / "server.key")}
        tls = {"certificates": [cert]}
    else:
        tls = {"serverName": "vless.test", "disableSystemRoot": True}
        if not wrong_ca:
            tls["certificates"] = [{"usage": "verify", "certificateFile": str(directory / "ca.pem")}]
    return {"network": "tcp", "security": "tls", "tlsSettings": tls}


for index, mode in enumerate(("builtin", "external", "bare")):
    base = 12000 + 10 * index
    client, server = "Client " + mode, "Server " + mode
    allowed.extend((client, server))
    for role, name in (("Client", client), ("Server", server)):
        network = "Transport"
        if mode == "external":
            network = "TLS " + name
            node(network, "TlsWrapper", ["Network -> [Transport] Network"], clientServerName="vless.test")
        if role == "Client":
            node(name, "VlessClient", [f"out -> [{network}] Network"], address=f"127.0.0.1:{base+1}",
                 tlsEnabled=mode == "builtin", serverName="vless.test", uuidSecret="peer")
        else:
            node(name, "VlessServer", [f"listen -> [{network}] Network", "proxy -> [Backend] Network"],
                 address=f"127.0.0.1:{base}", tlsEnabled=mode == "builtin",
                 users=[{"id": "test", "name": "Peer", "uuidSecret": "peer"}])
    node("SOCKS " + mode, "LocalProxy", [f"proxy -> [{client}] Network"],
         socksHost="127.0.0.1", socksPort=base+2, wsHost="", wsPort=0)
    inbounds.append({"tag": server, "listen": "127.0.0.1", "port": base+1, "protocol": "vless",
                     "settings": {"decryption": "none", "clients": [{"id": identity}]},
                     "streamSettings": stream(True, mode)})
    for wrong in ([False, True] if mode == "builtin" else [False]):
        tag = "wrong-ca" if wrong else client
        inbounds.append({"tag": tag, "listen": "127.0.0.1", "port": base+(4 if wrong else 3),
                         "protocol": "socks", "settings": {"auth": "noauth"}})
        outbounds.append({"tag": tag, "protocol": "vless", "settings": {"vnext": [{
            "address": "127.0.0.1", "port": base, "users": [{"id": identity, "encryption": "none"}]}]},
                          "streamSettings": stream(False, mode, wrong)})
        rules.append({"type": "field", "inboundTag": [tag], "outboundTag": tag})

# A fourth Xray client uses a TLS endpoint outside the Almagest graph.
inbounds.append({"tag": "frontend", "listen": "127.0.0.1", "port": 12033,
                 "protocol": "socks", "settings": {"auth": "noauth"}})
outbounds.append({"tag": "frontend", "protocol": "vless", "settings": {"vnext": [{
    "address": "127.0.0.1", "port": 12030, "users": [{"id": identity, "encryption": "none"}]}]},
                  "streamSettings": stream(False, "builtin")})
rules.append({"type": "field", "inboundTag": ["frontend"], "outboundTag": "frontend"})

# Each peer sends UDP to a target reachable only through the server's proxy.
# The reverse path has a separate target on the reference peer's network.
for name, network, port in (("graph", "Backend", 18100), ("peer", "Transport", 18101)):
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
config["Secrets"]["peer"] = {"Value": identity, "Nodes": allowed}
config["TLS"]["BuiltinCA"] = {"PEM": Path("ca-pair.pem").read_text()}
protected.write_text(json.dumps(config))
Path("alm.hujson").write_text(json.dumps({"nodes": nodes}))
Path("xray.json").write_text(json.dumps({
    "log": {"loglevel": "info"},
    "inbounds": inbounds, "outbounds": outbounds, "routing": {"rules": rules},
    "dns": {"hosts": {"target.xray.test": "127.0.0.1"}, "servers": ["localhost"]},
}))

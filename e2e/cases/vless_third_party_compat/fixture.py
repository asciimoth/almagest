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

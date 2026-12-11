"""Create one isolated graph and independent Xray configurations for each role."""
import hashlib
import json
import os
import ssl
import subprocess
from functools import partial
from pathlib import Path
from urllib.parse import urlencode
from uuid import UUID, uuid4, uuid5

from peer_matrix import generate as generate_peer_matrix
from quic_packets import generate as generate_quic_packets

identity = str(uuid4())
nodes = {}
carrier_nodes = {}
inbounds = []
outbounds = [{"tag": "target", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}]
rules = []
allowed = []
directory = Path.cwd()

# Check both published vectors with each pinned Xray binary.
for text, mapped in (("example", "feb54431-301b-52bb-a6dd-e1e93e81bb9e"),
                     ("我爱🍉老师1314", "5783a3e7-e373-51cd-8642-c83782b807c5")):
    for binary in ("xray", "xray-encryption"):
        actual = subprocess.check_output([binary, "uuid", "-i", text], text=True).strip()
        assert actual == mapped, (binary, "custom ID mapping changed")

# Generate independent ASCII, Unicode, and 30-byte credentials. Each form is
# tested on both native nodes against the other form on the peer.
custom_ids = {
    "ascii": "custom-" + uuid4().hex[:20],
    "unicode": "我爱🍉老师" + uuid4().hex[:12],
    "limit": uuid4().hex[:30],
}
custom_profiles = {}
custom_secrets = {}
for label, text in custom_ids.items():
    mapped = str(uuid5(UUID(int=0), text))
    for form, native, peer in (("text", text, mapped), ("uuid", mapped, text)):
        mode = f"custom-id-{label}-{form}"
        custom_profiles[mode] = (mode, peer)
        custom_secrets[mode] = {"Value": native, "Nodes": ["Client " + mode, "Server " + mode]}


def node(name, kind, links=(), *, graph=None, **settings):
    if graph is None:
        graph = nodes
    graph[name] = {"Class": "almagest/" + kind, "Links": list(links), **settings}


node("Transport", "OutNetwork")
node("Backend", "MockNetwork")
node("HTTP target", "HttpServer", ["Network -> [Backend] Network"],
     host="127.0.0.1", port=18090, response="Almagest target")
node("IPv6 HTTP target", "HttpServer", ["Network -> [Backend] Network"],
     host="::1", port=18097, response="Almagest IPv6 target")


def keypair():
    lines = subprocess.check_output(["xray", "x25519"], text=True).splitlines()
    private, public = (line.split(": ", 1)[1] for line in lines)
    return private, public


def kem_pair():
    lines = subprocess.check_output(["xray-encryption", "mlkem768"], text=True).splitlines()
    fields = dict(line.split(":", 1) for line in lines)
    return fields["Seed"].strip(), fields["Client"].strip()


graph_private, graph_public = keypair()
peer_private, peer_public = keypair()
graph_decryption, graph_encryption = keypair()
peer_decryption, peer_encryption = keypair()
graph_seed, graph_kem = kem_pair()
peer_seed, peer_kem = kem_pair()
# Keep the original profiles at their existing ports.
encryption_profiles = {
    "encrypted": ("native", "1rtt", "0s", "", False),
    "encrypted-tickets": ("native", "0rtt", "30-60s", "", False),
    "encrypted-xorpub": ("xorpub", "1rtt", "0s", "", False),
    "encrypted-random": ("random", "1rtt", "0s", "", False),
    "encrypted-padding": ("native", "1rtt", "0s", ".100-35-35.100-1-1.100-50-50", False),
    "encrypted-mlkem": ("native", "1rtt", "0s", "", True),
    "encrypted-combined": ("random", "0rtt", "60s", ".100-64-128", True),
}
# Exercise both ticket negotiation outcomes for each mode and authentication
# key. Reuse the individual fixtures where they already cover a combination.
covered = {(mode, rtt, lifetime != "0s", kem) for mode, rtt, lifetime, _, kem in encryption_profiles.values()}
for appearance in ("native", "xorpub", "random"):
    for kem in (False, True):
        for rtt in ("1rtt", "0rtt"):
            for tickets in (False, True):
                if (appearance, rtt, tickets, kem) in covered:
                    continue
                lifetime = "60s" if tickets else "0s"
                key_type = "mlkem" if kem else "x25519"
                name = f"encrypted-{appearance}-{key_type}-{rtt}-{lifetime}"
                encryption_profiles[name] = (appearance, rtt, lifetime, ".100-64-128", kem)
short_id = "9a1104"
Path("tls-target").mkdir(exist_ok=True)
Path("tls-target/large.bin").write_bytes(os.urandom(512 * 1024))
node("Graph TLS", "TlsWrapper", ["Network -> [Backend] Network"], serverName="vless.test")
node("Graph TLS target", "HttpServer", ["Network -> [Graph TLS] Network"],
     host="127.0.0.1", port=18094, response="handshake target")
node("Graph h2 TLS", "TlsWrapper", ["Network -> [Backend] Network"], serverName="vless.test", serverAlpn="h2")
node("Graph h2 target", "HttpServer", ["Network -> [Graph h2 TLS] Network"],
     host="127.0.0.1", port=18095, response="handshake target")
node("Profile egress", "NetworkRouter", ["slot 1 -> [Backend] Network", "slot 2 -> [Transport] Network"],
     rules="DIAL\nADDR_S 127.0.0.1\nAND\nSLOT 2\n\nTRUE\nSLOT 1")


split_modes = ["stream-up", "stream-up-external", "packet-up", "packet-up-external", "auto"]
h3_modes = ["h3-" + mode for mode in ("stream-one", "stream-up", "packet-up", "auto")]


encrypted_carriers = {f"encrypted-{network}{flow}": network
                      for network in ("raw", "ws", "grpc", "xhttp", "stream-up", "packet-up") for flow in ("", "-vision")
                      if network != "raw" or flow}
encrypted_carriers.update({"encrypted-ws-vision-wrong-key": "ws", "encrypted-ws-vision-wrong-flow": "ws"})


grpc_paths = {"grpc-custom": "Pipe", "grpc-multi": "Batch", "grpc-wrong-path": "Wrong"}


def transport_profile(mode):
    if mode in grpc_paths:
        return "grpc"
    mode = encrypted_carriers.get(mode, mode)
    return "xhttp" if mode in split_modes + h3_modes or mode == "reality-auto" else mode.removesuffix("-external")


def xhttp_mode(mode):
    mode = encrypted_carriers.get(mode, mode)
    if mode in h3_modes:
        return mode.removeprefix("h3-")
    if mode in split_modes:
        return mode.removesuffix("-external")
    return "stream-one"


def post_limit(mode):
    # Xray 25.3.6 requires a limit greater than its 8192-byte buffer.
    return 16384 if mode in h3_modes else 8192


def stream(server, mode, wrong_ca=False, download_port=None):
    if mode.startswith("reality"):
        if server:
            settings = {"dest": "127.0.0.1:18094", "serverNames": ["vless.test"],
                        "privateKey": peer_private, "shortIds": [short_id]}
        else:
            settings = {"serverName": "vless.test", "publicKey": graph_public,
                        "fingerprint": "chrome", "shortId": short_id}
        if mode == "reality-auto":
            if server:
                settings["dest"] = "127.0.0.1:18095"
            return {"network": "xhttp", "security": "reality", "realitySettings": settings,
                    "xhttpSettings": {"mode": "stream-one" if server else "auto", "host": "vless.test", "path": "/graph"}}
        return {"network": "tcp", "security": "reality", "realitySettings": settings}
    if mode == "bare" or encrypted_carriers.get(mode) == "raw":
        return {"network": "tcp", "security": "none"}
    if server:
        cert = {"certificateFile": str(directory / "server.pem"), "keyFile": str(directory / "server.key")}
        tls = {"certificates": [cert]}
    else:
        tls = {"serverName": "vless.test", "disableSystemRoot": True}
        if not wrong_ca:
            tls["certificates"] = [{"usage": "verify", "certificateFile": str(directory / "ca.pem")}]
    if mode == "encrypted-ws-vision":
        # Vision switches on the VLESS Encryption stream inside WebSocket.
        tls["minVersion"] = tls["maxVersion"] = "1.2"
    profile = transport_profile(mode)
    transport = {}
    if profile in ("ws", "grpc", "xhttp"):
        tls["alpn"] = ["http/1.1" if profile == "ws" else "h2"]
        if mode in h3_modes:
            tls["alpn"] = ["h3"]
        transport = {"network": profile}
        if profile == "grpc":
            transport["grpcSettings"] = {"serviceName": "GraphTunnel", "authority": "vless.test"}
            if mode in grpc_paths:
                multi = mode == "grpc-multi"
                method = "Batch" if multi else "Pipe"
                path = "/graph/rpc/" + ("Pipe|Batch" if server else method)
                transport["grpcSettings"].update(serviceName=path, multiMode=multi)
        else:
            transport[profile + "Settings"] = {"host": "vless.test", "path": "/graph"}
            if profile == "xhttp":
                transport["xhttpSettings"]["mode"] = xhttp_mode(mode)
                if mode == "auto" and server:
                    transport["xhttpSettings"]["mode"] = "packet-up"
                if xhttp_mode(mode) == "packet-up":
                    transport["xhttpSettings"]["scMaxEachPostBytes"] = post_limit(mode)
                if mode in split_modes and not server and download_port is not None:
                    transport["xhttpSettings"]["downloadSettings"] = {
                        "address": "127.0.0.1", "port": download_port, "network": "xhttp",
                        "security": "tls", "tlsSettings": tls,
                        "xhttpSettings": {"host": "download.test", "path": "/receive"},
                    }
    return {"network": "tcp", "security": "tls", "tlsSettings": tls, **transport}


packet_modes = [
    "vision-xudp", "reality-xudp", "reality-vision-xudp",
    "vision-udp443-xudp", "reality-vision-udp443-xudp",
]


def tls_modes(profiles):
    return [name + suffix for name in profiles for suffix in ("", "-external")]


# Keep the existing listener ports stable for the forwarding and rejection tests.
groups = [
    (12000, ["builtin", "external", "bare"]),
    (12040, ["vision", "reality", "reality-vision"]),
    (12300, tls_modes(["ws", "grpc", "xhttp", "encrypted"])),
    (12400, packet_modes),
    (12500, split_modes),
    (12550, ["reality-auto"]),
    (12600, tls_modes(name for name in encryption_profiles if name != "encrypted")),
    (14300, list(custom_profiles)),
    (14700, h3_modes),
    (19400, list(encrypted_carriers)),
    (19800, ["grpc-custom", "grpc-multi", "grpc-wrong-path"]),
]
mode_ports = {mode: start + 10 * i for start, modes in groups for i, mode in enumerate(modes)}
Path("stream-cases").write_text("".join(
    f"{mode} {port} Xray\n" for mode, port in mode_ports.items() if mode not in packet_modes
))
for mode, base in mode_ports.items():
    selector, peer_id = custom_profiles.get(mode, ("peer", identity))
    packets = mode in packet_modes
    profile = transport_profile(mode)
    flow = "xtls-rprx-vision" if "vision" in mode else ""
    client_flow = flow + "-udp443" if "udp443" in mode else flow
    if mode == "encrypted-ws-vision-wrong-flow":
        client_flow = ""
    builtin = encrypted_carriers.get(mode) != "raw" and mode not in ("external", "bare") and not mode.endswith("-external")
    reality = {"security": "reality", "shortId": short_id} if mode.startswith("reality") else {}
    client_security = dict(reality, publicKey=peer_public, fingerprint="firefox120" if flow else "chrome120") if reality else {}
    server_security = dict(reality, privateKeySecret="reality-key",
                           realityTarget="handshake.graph.test:18094", serverName="vless.test") if reality else {}
    if profile in ("ws", "grpc", "xhttp"):
        fields = {"network": profile, "host": "vless.test"}
        if profile == "grpc":
            fields["serviceName"] = "GraphTunnel"
            if mode in grpc_paths:
                method = grpc_paths[mode]
                fields.update(serviceName="/graph/rpc/" + method, grpcMode="multi" if mode == "grpc-multi" else "gun")
        else:
            fields["path"] = "/graph"
        if profile == "xhttp":
            fields["xhttpMode"] = xhttp_mode(mode)
            if mode in h3_modes:
                fields["alpn"] = "h3"
            if xhttp_mode(mode) == "packet-up":
                fields["scMaxEachPostBytes"] = post_limit(mode)
            if mode in split_modes:
                server_security.update(downloadHost="download.test", downloadPath="/receive")
                client_security["downloadAddress"] = f"127.0.0.1:{base+6}"
        if mode == "reality-auto":
            fields["xhttpMode"] = "auto"
        if mode == "auto":
            client_security.update(downloadSecurity="tls", downloadServerName="other.test", maxConcurrency=2, cMaxReuseTimes=2, hMaxRequestTimes=3)
        client_security.update(fields)
        server_security.update(fields)
        if mode == "auto":
            server_security["xhttpMode"] = "packet-up"
        if mode == "reality-auto":
            server_security.update(xhttpMode="stream-one", realityTarget="handshake.graph.test:18095")
    if packets:
        client_security.update(udpEnabled=True, packetEncoding="xudp")
        server_security.update(udpEnabled=True)
    encryption_profile = encryption_profiles.get(profile)
    if mode in encrypted_carriers:
        encryption_profile = encryption_profiles["encrypted-combined" if mode == "encrypted-grpc-vision" else "encrypted-tickets"]
    if encryption_profile:
        appearance, rtt, lifetime, padding, kem = encryption_profile
        enc = f"mlkem768x25519plus.{appearance}.{rtt}{padding}."
        dec = f"mlkem768x25519plus.{appearance}.{lifetime}{padding}"
        client_key = peer_kem if kem else peer_encryption
        xray_client_key = graph_kem if kem else graph_encryption
        if mode == "encrypted-ws-vision-wrong-key":
            client_key, xray_client_key = xray_client_key, client_key
        client_security["encryption"] = enc + client_key
        server_security.update(decryption=dec, decryptionSecret="decrypt-seed" if kem else "decrypt-key")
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
                 tlsEnabled=builtin, serverName="vless.test", uuidSecret=selector, flow=client_flow, **client_security)
        else:
            egress = "Profile egress" if (flow or reality) and not packets else "Backend"
            node(name, "VlessServer", [f"listen -> [{network}] Network", f"proxy -> [{egress}] Network"],
                 address=f"127.0.0.1:{base}", tlsEnabled=builtin, **server_security,
                 users=[{"id": "test", "name": "Peer", "uuidSecret": selector, "flow": flow}])
    if packets:
        node("SOCKS " + mode, "SocksServer", ["listen -> [Transport] Network", f"proxy -> [{client}] Network"],
             socksHost="127.0.0.1", socksPort=base+2, defaultListenHost="0.0.0.0", commands={"cmdUDPAssoc": True})
    else:
        node("SOCKS " + mode, "LocalProxy", [f"proxy -> [{client}] Network"],
             socksHost="127.0.0.1", socksPort=base+2, wsHost="", wsPort=0)
    inbounds.append({"tag": server, "listen": "127.0.0.1", "port": base+1, "protocol": "vless",
                     "settings": {"decryption": "none", "clients": [{"id": peer_id, "flow": flow}]},
                     "streamSettings": stream(True, mode)})
    if encryption_profile:
        inbounds[-1]["settings"]["decryption"] = dec + "." + (peer_seed if kem else peer_decryption)
    for wrong in ([False, True] if mode == "builtin" else [False]):
        tag = "wrong-ca" if wrong else client
        inbounds.append({"tag": tag, "listen": "127.0.0.1", "port": base+(4 if wrong else 3),
                         "protocol": "socks", "settings": {"auth": "noauth", "udp": packets}})
        outbounds.append({"tag": tag, "protocol": "vless", "settings": {"vnext": [{
            "address": "127.0.0.1", "port": base, "users": [{"id": peer_id, "encryption": "none", "flow": client_flow}]}]},
                          "streamSettings": stream(False, mode, wrong, download_port=base + 5)})
        if packets and not flow:
            outbounds[-1]["mux"] = {"enabled": True, "concurrency": -1, "xudpConcurrency": 1, "xudpProxyUDP443": "allow"}
        if encryption_profile:
            outbounds[-1]["settings"]["vnext"][0]["users"][0]["encryption"] = enc + xray_client_key
        rules.append({"type": "field", "inboundTag": [tag], "outboundTag": tag})

# Xray sends the POSTs over HTTP/2 and the GET over HTTP/3 on the same port.
mixed_name = "Mixed HTTP versions"
allowed.append(mixed_name)
node(mixed_name, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Backend] Network"],
     address="127.0.0.1:14740", tlsEnabled=True, network="xhttp", xhttpMode="stream-up",
     host="vless.test", path="/graph", alpn="h2", downloadALPN="h3", downloadHost="download.test",
     downloadPath="/receive", users=[{"id": "test", "name": "Peer", "uuidSecret": "peer"}])
mixed_stream = stream(False, "stream-up", download_port=14740)
download = mixed_stream["xhttpSettings"]["downloadSettings"]
download["tlsSettings"] = dict(download["tlsSettings"], alpn=["h3"])
inbounds.append({"tag": mixed_name, "listen": "127.0.0.1", "port": 14743, "protocol": "socks",
                 "settings": {"auth": "noauth"}})
outbounds.append({"tag": mixed_name, "protocol": "vless", "settings": {"vnext": [{
    "address": "127.0.0.1", "port": 14740, "users": [{"id": identity, "encryption": "none"}]}]},
    "streamSettings": mixed_stream})
rules.append({"type": "field", "inboundTag": [mixed_name], "outboundTag": mixed_name})

# Both roles use Xray 26.3.27. The longer target certificate has room for
# the additional signature in the REALITY Certificate record.
def signature_pair():
    lines = subprocess.check_output(["xray-encryption", "mldsa65"], text=True).splitlines()
    fields = dict(line.split(": ", 1) for line in lines)
    return fields["Seed"], fields["Verify"]


graph_signing_seed, graph_verify = signature_pair()
peer_signing_seed, peer_verify = signature_pair()
signed_name = "Signed REALITY"
signed_vision_id = str(uuid4())
allowed.append(signed_name)
node(signed_name, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Profile egress] Network"],
     address="127.0.0.1:19200", security="reality", privateKeySecret="reality-key",
     mldsa65SeedSecret="signing-seed", serverNames=["vless.test", "other.test"], shortIds=[short_id],
     realityTarget="127.0.0.1:18096", minClientVer="26.3.27", maxClientVer="26.3.27", maxTimeDiff=60000,
     users=[{"id": "peer", "uuidSecret": "peer"},
            {"id": "vision", "uuidSecret": "signed-vision", "flow": "xtls-rprx-vision"}])
signed_inbound = stream(True, "reality")
signed_inbound["realitySettings"].update(dest="127.0.0.1:18096", serverNames=["vless.test", "other.test"],
                                        shortIds=[short_id, "ab"], mldsa65Seed=peer_signing_seed,
                                        minClientVer="1.8.4", maxClientVer="1.8.4", maxTimeDiff=60000)
inbounds.append({"tag": signed_name, "listen": "127.0.0.1", "port": 19201, "protocol": "vless",
                 "settings": {"decryption": "none", "clients": [{"id": identity},
                              {"id": signed_vision_id, "flow": "xtls-rprx-vision"}]}, "streamSettings": signed_inbound})
for i, (name, sid, wrong_key) in enumerate((
    ("vless.test", short_id, False), ("other.test", "ab", False), ("other.test", short_id, False),
    ("vless.test", "ab", False), ("unlisted.test", short_id, False),
    ("vless.test", "bb", False), ("vless.test", short_id, True), ("other.test", "ab", False),
)):
    tag = f"{signed_name} {i}"
    flow = "xtls-rprx-vision" if i == 7 else ""
    allowed.append(tag)
    node(tag, "VlessClient", ["out -> [Transport] Network"], address="127.0.0.1:19201",
         uuidSecret="signed-vision" if flow else "peer", flow=flow, security="reality", serverName=name, shortId=sid,
         publicKey=peer_public, mldsa65Verify=graph_verify if wrong_key else peer_verify)
    node("SOCKS " + tag, "LocalProxy", [f"proxy -> [{tag}] Network"], socksHost="127.0.0.1",
         socksPort=19210+i, wsHost="", wsPort=0)
    outbound = stream(False, "reality")
    outbound["realitySettings"].update(serverName=name, shortId=sid,
                                       mldsa65Verify=peer_verify if wrong_key else graph_verify)
    inbounds.append({"tag": tag, "listen": "127.0.0.1", "port": 19220+i, "protocol": "socks", "settings": {}})
    outbounds.append({"tag": tag, "protocol": "vless", "settings": {"vnext": [{
        "address": "127.0.0.1", "port": 19200, "users": [{"id": signed_vision_id if flow else identity, "flow": flow, "encryption": "none"}]}]},
        "streamSettings": outbound})
    rules.append({"type": "field", "inboundTag": [tag], "outboundTag": tag})

# The native client inherits upload TLS and opens a separate QUIC download
# connection to the same address when only the download route changes.
mixed_client = "Mixed HTTP client"
allowed.append(mixed_client)
node(mixed_client, "VlessClient", ["out -> [Transport] Network"], address="127.0.0.1:14740",
     network="xhttp", xhttpMode="stream-up", host="vless.test", path="/graph", alpn="h2",
     downloadALPN="h3", downloadHost="download.test", downloadPath="/receive",
     serverName="vless.test", uuidSecret="peer")
node("SOCKS " + mixed_client, "LocalProxy", [f"proxy -> [{mixed_client}] Network"],
     socksHost="127.0.0.1", socksPort=14742, wsHost="", wsPort=0)

# Terminate each security layer on a separate Xray TCP frontend. Both
# frontends relay the authenticated HTTP/2 carrier to one XHTTP session table.
mixed_cases = []
cert_pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path("server.pem").read_text())).hexdigest()
for index, upload in enumerate(("tls", "reality")):
    base = 14600 + 20 * index
    download = "tls" if upload == "reality" else "reality"
    mode = "stream-up" if upload == "reality" else "packet-up"
    inbound = {"listen": "127.0.0.1", "port": base, "tag": f"mixed backend {index}", "protocol": "vless",
               "settings": {"decryption": "none", "clients": [{"id": identity}]},
               "streamSettings": {"network": "xhttp", "security": "none",
                                  "xhttpSettings": {"mode": mode, "path": "/mixed", "host": "mixed.test"}}}
    inbounds.append(inbound)
    for offset, security in enumerate((upload, download), 1):
        outer = stream(True, "builtin" if security == "tls" else "reality")
        if security == "tls":
            outer["tlsSettings"]["alpn"] = ["h2"]
        else:
            outer["realitySettings"].update(dest="127.0.0.1:18096", mldsa65Seed=peer_signing_seed)
        inbounds.append({"listen": "127.0.0.1", "port": base+offset, "tag": f"mixed frontend {index}-{offset}",
                         "protocol": "vless", "settings": {"decryption": "none", "clients": [{"id": identity}],
                                                           "fallbacks": [{"dest": base}]},
                         "streamSettings": outer})
    faults = ["valid", "upload", "download", "signed", "wrong-signature-key"]
    if download == "tls":
        faults.append("verification-name")
    for offset, fault in enumerate(faults, 4):
        name = f"Mixed {upload} {fault}"
        allowed.append(name)
        settings = {
            "network": "xhttp", "xhttpMode": "auto", "host": "mixed.test", "path": "/mixed",
            "uuidSecret": "peer", "tlsEnabled": True, "serverName": "other.test" if upload == "tls" else "vless.test",
            "downloadAddress": f"127.0.0.1:{base+2}", "downloadSecurity": download,
            "downloadServerName": "sni-only.test" if download == "tls" else "vless.test",
        }
        if upload == "reality":
            settings.update(security="reality", publicKey=peer_public, shortId=short_id, fingerprint="chrome120",
                            downloadCertPins=cert_pin, downloadVerifyNames="wrong.test,other.test")
        else:
            settings.update(downloadPublicKey=peer_public, downloadShortID=short_id, downloadFingerprint="chrome120")
        if fault == "upload":
            settings["publicKey" if upload == "reality" else "serverName"] = graph_public if upload == "reality" else "wrong.test"
        if fault == "download":
            settings["downloadPublicKey" if download == "reality" else "downloadCertPins"] = graph_public if download == "reality" else "00" * 32
        if fault in ("signed", "wrong-signature-key"):
            field = "mldsa65Verify" if upload == "reality" else "downloadMldsa65Verify"
            settings[field] = peer_verify if fault == "signed" else graph_verify
        if fault == "verification-name":
            settings["downloadVerifyNames"] = "wrong.test"
        node(name, "VlessClient", ["out -> [Transport] Network"], address=f"127.0.0.1:{base+1}", **settings)
        node("SOCKS "+name, "LocalProxy", [f"proxy -> [{name}] Network"], socksHost="127.0.0.1", socksPort=base+offset, wsHost="", wsPort=0)
        mixed_cases.append(f"{base+offset} {fault} 127.0.0.1:{base+1} {name}\n")
Path("mixed-cases").write_text("".join(mixed_cases))

# Reuse the pinned Xray REALITY listeners. Change only the Almagest client.
fingerprint_cases = []
for fingerprint in ("chrome120", "edge85", "firefox120", "ios14", "safari16"):
    for mode in ("reality", "reality-vision"):
        for verification in ("valid", "wrong-key"):
            port = 14400 + len(fingerprint_cases)
            name = f"{mode}-{fingerprint}-{verification}"
            allowed.append(name)
            settings = dict(nodes["Client " + mode], fingerprint=fingerprint)
            if verification == "wrong-key":
                settings["publicKey"] = graph_public
            nodes[name] = settings
            node("SOCKS " + name, "LocalProxy", [f"proxy -> [{name}] Network"],
                 socksHost="127.0.0.1", socksPort=port, wsHost="", wsPort=0)
            fingerprint_cases.append(f"{name} {port} {verification}\n")
Path("fingerprint-cases").write_text("".join(fingerprint_cases))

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
    ("graph53", "Backend", 53), ("graph443", "Backend", 443), ("graph2", "Backend", 18102),
):
    node("UDP target " + name, "UDPPingServer", [f"Network -> [{network}] Network"],
         network="udp4", local_host="127.0.0.1", local_port=port)
for port in (18100, 18102):
    node(f"UDP target IPv6 {port}", "UDPPingServer", ["Network -> [Backend] Network"],
         network="udp6", local_host="::1", local_port=port)

sing = {"inbounds": [], "outbounds": [{"type": "direct", "tag": "direct"}], "route": {"rules": []}}
sing_server_tls = {"enabled": True, "certificate_path": str(directory / "server.pem"),
                   "key_path": str(directory / "server.key")}
sing_client_tls = {"enabled": True, "server_name": "vless.test", "certificate_path": str(directory / "ca.pem")}
packet_ports = {"native": 12100, "xudp": 12110, "packetaddr": 12120, "packetaddr-tls": 12130}
for index, transport in enumerate(("ws", "grpc", "xhttp", "stream-up", "packet-up")):
    for offset, encoding in enumerate(("native", "xudp", "packetaddr")):
        if encoding == "packetaddr" and transport not in ("ws", "grpc"):
            continue  # Neither pinned peer implements packetaddr over XHTTP.
        packet_ports[f"{encoding}-{transport}"] = 15000 + 30 * index + 10 * offset
Path("packet-cases").write_text("".join(f"{mode} {base}\n" for mode, base in packet_ports.items()))
new_xray_packet_tags = set()
for mode, base in packet_ports.items():
    encoding, _, transport = mode.partition("-")
    http = transport not in ("", "tls")
    use_sing = encoding == "packetaddr" or encoding == "native" and transport in ("", "ws", "grpc")
    tls = transport == "tls" or http and not use_sing
    client, server = "Client " + mode, "Server " + mode
    allowed.extend((client, server))
    settings = {"udpEnabled": True, "tlsEnabled": tls}
    if http:
        settings.update(network=transport_profile(transport), host="vless.test", path="/graph", serviceName="GraphTunnel")
        if settings["network"] == "xhttp":
            settings["xhttpMode"] = "stream-one" if transport == "xhttp" else transport
    node(client, "VlessClient", ["out -> [Transport] Network"], address=f"127.0.0.1:{base+1}",
         uuidSecret="peer", serverName="vless.test", packetEncoding=encoding, **settings)
    node(server, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Backend] Network"],
         address=f"127.0.0.1:{base}", users=[{"id": "peer", "uuidSecret": "peer"}], **settings)
    node("Ping " + mode, "UDPPingClient", [f"Network -> [{client}] Network"],
         network="udp4", socket_mode="dial", local_host="0.0.0.0", local_port=0,
         remote_host="127.0.0.1", remote_port=18101, payload=encoding)
    if encoding != "native":
        node("SOCKS " + client, "SocksServer", ["listen -> [Transport] Network", f"proxy -> [{client}] Network"],
             socksHost="127.0.0.1", socksPort=base+3, wsHost="", wsPort=0,
             commands={"cmdUDPAssoc": True})
    if use_sing:
        forward = "forward-" + mode
        inbound = {"type": "vless", "tag": server, "listen": "127.0.0.1", "listen_port": base+1,
                   "users": [{"uuid": identity}]}
        outbound = {"type": "vless", "tag": client, "server": "127.0.0.1", "server_port": base,
                    "uuid": identity, "packet_encoding": "" if encoding == "native" else encoding}
        if http:
            sing_transport = {"type": transport}
            if transport == "grpc":
                sing_transport["service_name"] = "GraphTunnel"
                nodes[server]["host"] = f"127.0.0.1:{base}"
            else:
                sing_transport.update(path="/graph", headers={"Host": "vless.test"})
            inbound["transport"] = outbound["transport"] = sing_transport
        if tls:
            inbound["tls"] = sing_server_tls
            outbound["tls"] = sing_client_tls
        sing["inbounds"].extend([
            inbound,
            {"type": "direct", "tag": forward, "network": "udp", "listen": "127.0.0.1",
             "listen_port": base+2, "override_address": "127.0.0.1", "override_port": 18100}])
        sing["outbounds"].append(outbound)
        sources = [forward]
        if encoding == "packetaddr":
            socks = mode + "-socks"
            sing["inbounds"].append({"type": "socks", "tag": socks, "listen": "127.0.0.1",
                                     "listen_port": base+4})
            sources.append(socks)
        sing["route"]["rules"].append({"inbound": sources, "action": "route", "outbound": client})
    else:
        forward = "forward-" + mode
        inbound = {"tag": server, "listen": "127.0.0.1", "port": base+1, "protocol": "vless",
                   "settings": {"decryption": "none", "clients": [{"id": identity}]}}
        outbound = {"tag": client, "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": base,
                                            "users": [{"id": identity, "encryption": "none"}]}]}}
        if http:
            inbound["streamSettings"] = stream(True, transport)
            outbound["streamSettings"] = stream(False, transport)
        # Xray uses native UDP for port 443 with empty flow.
        target_port = 443 if encoding == "native" else 18100
        udp_forward = {"tag": forward, "listen": "127.0.0.1", "port": base+2, "protocol": "dokodemo-door",
                       "settings": {"address": "127.0.0.1", "port": target_port, "network": "udp"}}
        inbounds.extend([inbound, udp_forward])
        outbounds.append(outbound)
        sources = [forward]
        if encoding == "xudp":
            outbound["mux"] = {"enabled": True, "concurrency": -1, "xudpConcurrency": 1}
            socks = "socks-" + mode
            inbounds.append({"tag": socks, "listen": "127.0.0.1", "port": base+4,
                             "protocol": "socks", "settings": {"auth": "noauth", "udp": True}})
            sources.append(socks)
        rules.append({"type": "field", "inboundTag": sources, "outboundTag": client})
        if http:
            new_xray_packet_tags.update([client, server, *sources])

# Each pair shares one raw VLESS carrier for simultaneous TCP destinations.
for protocol, base, mode in (
    ("xray", 14000, ""), ("yamux", 14010, ""),
    ("xray", 14020, "-tls"), ("yamux", 14030, "-tls"),
    ("h2mux", 14040, ""), ("smux", 14050, ""),
    ("yamux", 14060, "-padded"), ("h2mux", 14070, "-padded"), ("smux", 14080, "-padded"),
    ("smux", 14090, "-reject-unpadded"),
):
    tls = mode == "-tls"
    padded = mode == "-padded"
    require_padding = padded or mode == "-reject-unpadded"
    client, server = "Client mux-" + protocol + mode, "Server mux-" + protocol + mode
    allowed.extend((client, server))
    settings = {"tlsEnabled": tls, "muxProtocol": protocol, "muxMaxConnections": 1, "muxMaxStreams": 8}
    node(client, "VlessClient", ["out -> [Transport] Network"], address=f"127.0.0.1:{base+1}",
         uuidSecret="peer", serverName="vless.test", muxPadding=padded, **settings)
    node(server, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Transport] Network"],
         address=f"127.0.0.1:{base}", users=[{"id": "peer", "uuidSecret": "peer"}], muxPadding=require_padding, **settings)
    node("SOCKS " + client, "LocalProxy", [f"proxy -> [{client}] Network"],
         socksHost="127.0.0.1", socksPort=base+2, wsHost="", wsPort=0)
    if protocol == "xray":
        inbounds.extend([
            {"tag": server, "listen": "127.0.0.1", "port": base+1, "protocol": "vless",
             "settings": {"decryption": "none", "clients": [{"id": identity}]}},
            {"tag": client, "listen": "127.0.0.1", "port": base+3, "protocol": "socks"}])
        outbounds.append({"tag": client, "protocol": "vless", "mux": {"enabled": True, "concurrency": 8},
                          "settings": {"vnext": [{"address": "127.0.0.1", "port": base,
                                                  "users": [{"id": identity, "encryption": "none"}]}]}})
        if tls:
            inbounds[-2]["streamSettings"] = stream(True, "builtin")
            outbounds[-1]["streamSettings"] = stream(False, "builtin")
        rules.append({"type": "field", "inboundTag": [client], "outboundTag": client})
    else:
        sing["inbounds"].extend([
            {"type": "vless", "tag": server, "listen": "127.0.0.1", "listen_port": base+1,
             "users": [{"uuid": identity}], "multiplex": {"enabled": True, "padding": require_padding}},
            {"type": "socks", "tag": client, "listen": "127.0.0.1", "listen_port": base+3}])
        sing["outbounds"].append({"type": "vless", "tag": client, "server": "127.0.0.1",
                                  "server_port": base, "uuid": identity,
                                  "multiplex": {"enabled": True, "protocol": protocol, "padding": padded, "max_connections": 1}})
        if protocol == "h2mux" and not padded:
            del sing["outbounds"][-1]["multiplex"]["protocol"]
        if tls:
            sing["inbounds"][-2]["tls"] = sing_server_tls
            sing["outbounds"][-1]["tls"] = sing_client_tls
        sing["route"]["rules"].append({"inbound": [client], "action": "route", "outbound": client})
# HTTP/1.1 carries raw bytes after the headers. HTTP/2 carries a request body.
for i, (mode, protocol, limit, header) in enumerate((
        ("ws-zero", "ws", 0, ""), ("ws-limit", "ws", 26, "X-Early"),
        ("ws-over", "ws", 25, "Sec-WebSocket-Protocol"), ("ws-path", "ws", 12, ""),
        ("httpupgrade", "httpupgrade", 0, ""), ("http1", "http", 0, ""), ("http2", "http", 0, ""),
        ("http-wrong-path", "http", 0, ""))):
    base = 19900 + i * 10
    client, server = "Client " + mode, "Server " + mode
    allowed.extend((client, server))
    tls = mode == "http2"
    settings = {
        "network": protocol, "tlsEnabled": tls, "serverName": "vless.test", "host": "route.test",
        "path": "/transport", "maxEarlyData": limit, "earlyDataHeaderName": header, "httpMethod": "POST",
    }
    node(client, "VlessClient", ["out -> [Transport] Network"], address=f"127.0.0.1:{base+1}",
         uuidSecret="peer", requestHeaders="X-Graph: client", **settings)
    node(server, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Backend] Network"],
         address=f"127.0.0.1:{base}", users=[{"id": "peer", "uuidSecret": "peer"}], **settings)
    node("SOCKS " + mode, "LocalProxy", [f"proxy -> [{client}] Network"], socksHost="127.0.0.1",
         socksPort=base+2, wsHost="", wsPort=0)
    transport = {"type": protocol, "path": "/wrong" if mode == "http-wrong-path" else "/transport"}
    if protocol == "ws":
        transport.update(max_early_data=limit, early_data_header_name=header)
    else:
        transport["host"] = ["route.test"] if protocol == "http" else "route.test"
    if protocol == "http":
        transport["method"] = "POST"
    inbound = {"type": "vless", "tag": server, "listen": "127.0.0.1", "listen_port": base+1,
               "users": [{"uuid": identity}], "transport": transport}
    headers = {"X-Graph": "peer"}
    if protocol == "ws":
        headers["Host"] = "route.test"
    outbound = {"type": "vless", "tag": client, "server": "127.0.0.1", "server_port": base,
                "uuid": identity, "transport": dict(transport, headers=headers)}
    capture = not tls and mode != "http-wrong-path"
    if capture:
        # A capture relay checks the HTTP/1.1 handshake in each direction.
        inbound["listen_port"] = base + 5
        outbound["server_port"] = base + 4
    if tls:
        inbound["tls"], outbound["tls"] = sing_server_tls, sing_client_tls
    sing["inbounds"].extend([inbound, {"type": "socks", "tag": client, "listen": "127.0.0.1", "listen_port": base+3}])
    sing["outbounds"].append(outbound)
    sing["route"]["rules"].append({"inbound": [client], "action": "route", "outbound": client})
    with Path("stream-cases").open("a") as cases:
        cases.write(f"{mode} {base} sing-box {'capture' if capture else ''}\n")
# Port 19300 exists only on the two mock networks. Each UDP mapping
# forwards it to the independent sing-box listener on the host.
for route in ("QUIC route", "Replacement QUIC route"):
    node(route, "MockNetwork")
    node(route + " mapping", "PortMapping", [f"Network -> [{route}] Network"],
         protocol="udp", listenHost="127.0.0.1", listenPort=19300, targetPort=19301)
allowed.extend(("Client quic", "Server quic"))
node("Client quic", "VlessClient", ["out -> [QUIC route] Network"],
     network="quic", tlsEnabled=True, serverName="vless.test", address="127.0.0.1:19300", uuidSecret="peer")
# sing-box reaches the graph listener through the GOST UDP forwarder.
node("QUIC ingress", "SocksServer", ["listen -> [Transport] Network", "proxy -> [Backend] Network"],
     socksHost="127.0.0.1", socksPort=19305, wsHost="", wsPort=0, defaultListenHost="127.0.0.1", commands={"cmdGostUDPTun": True})
node("Server quic", "VlessServer", ["listen -> [Backend] Network", "proxy -> [Transport] Network"],
     network="quic", tlsEnabled=True, serverName="vless.test", address="127.0.0.1:19304",
     users=[{"id": "test", "uuidSecret": "peer"}])
node("SOCKS quic", "LocalProxy", ["proxy -> [Client quic] Network"],
     socksHost="127.0.0.1", socksPort=19302, wsHost="", wsPort=0)
sing["inbounds"].extend([
    {"type": "vless", "tag": "Server quic", "listen": "127.0.0.1", "listen_port": 19301,
     "users": [{"uuid": identity}], "tls": sing_server_tls, "transport": {"type": "quic"}},
    {"type": "socks", "tag": "quic-socks", "listen": "127.0.0.1", "listen_port": 19303}])
sing["outbounds"].append({"type": "vless", "tag": "Client quic", "server": "127.0.0.1", "server_port": 19306,
                          "uuid": identity, "tls": sing_client_tls, "transport": {"type": "quic"}})
sing["route"]["rules"].append({"inbound": ["quic-socks"], "action": "route", "outbound": "Client quic"})
Path("sing.json").write_text(json.dumps(sing))

# Exercise current peer releases while keeping the original regression pins.
routing_in, routing_rules = [], []
routing_out = [{"tag": "target", "protocol": "freedom", "settings": {"finalRules": [
    {"action": "allow", "network": "tcp", "ip": ["127.0.0.1"], "port": port}
    for port in (18091, 18094, 20190, 20340)
]}}]


def routing_client(tag, socks, port, settings, *, encryption="none", user_id=identity, flow=""):
    routing_in.append({"tag": tag, "listen": "127.0.0.1", "port": socks, "protocol": "socks"})
    routing_out.append({"tag": tag, "protocol": "vless", "settings": {
        "address": "127.0.0.1", "port": port, "id": user_id, "encryption": encryption, "flow": flow},
        "streamSettings": settings})
    routing_rules.append({"type": "field", "inboundTag": [tag], "outboundTag": tag})


def routing_server(tag, port, settings, *, decryption="none"):
    routing_in.append({"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "vless",
                       "settings": {"clients": [{"id": identity}], "decryption": decryption},
                       "streamSettings": settings})


sequence_client = "mlkem768x25519plus.native.0rtt.100-35-35."
sequence_server = "mlkem768x25519plus.native.60-60s.100-35-35"
node("Server encryption sequence", "VlessServer",
     ["listen -> [Transport] Network", "proxy -> [Transport] Network"],
     address="127.0.0.1:20330", tlsEnabled=False, decryption=sequence_server,
     decryptionSecret="decrypt-sequence", users=[{"id": "peer", "uuidSecret": "peer"}])
allowed.append("Server encryption sequence")
routing_server("encryption sequence", 20331, {"network": "raw"},
               decryption=f"{sequence_server}.{peer_decryption}.{peer_seed}")


def sequence_clients(tag, graph_socks, xray_socks, graph_keys, xray_keys):
    name = "Client encryption sequence " + tag
    node(name, "VlessClient", ["out -> [Transport] Network"], address="127.0.0.1:20334",
         tlsEnabled=False, uuidSecret="peer", encryption=sequence_client + graph_keys)
    allowed.append(name)
    node(f"SOCKS {name}", "LocalProxy", [f"proxy -> [{name}] Network"],
         socksHost="127.0.0.1", socksPort=graph_socks, wsHost="", wsPort=0)
    routing_client("encryption sequence " + tag, xray_socks, 20335, {"network": "raw"},
                   encryption=sequence_client + xray_keys)


sequence_clients("valid", 20332, 20333,
                 f"{peer_encryption}.{peer_kem}", f"{graph_encryption}.{graph_kem}")
for i, (label, graph_keys, xray_keys) in enumerate((
    ("missing", peer_encryption, graph_encryption),
    ("incorrect", f"{peer_encryption}.{graph_kem}", f"{graph_encryption}.{peer_kem}"),
    ("reordered", f"{peer_kem}.{peer_encryption}", f"{graph_kem}.{graph_encryption}"),
)):
    sequence_clients(label, 20341 + i, 20344 + i, graph_keys, xray_keys)


routing_client("keyed HTTPUpgrade", 20003, 20004, {
    "network": "httpupgrade", "httpupgradeSettings": {"host": "route.test", "path": "/transport"},
})
new_upgrade = {"type": "httpupgrade", "host": "route.test", "path": "/transport"}
new_sing = {
    "inbounds": [
        {"type": "socks", "tag": "keyless", "listen": "127.0.0.1", "listen_port": 20005},
        {"type": "vless", "listen": "127.0.0.1", "listen_port": 20011, "users": [{"uuid": identity}],
         "transport": dict(new_upgrade, path="/escape/part")},
    ],
    "outbounds": [{"type": "direct", "tag": "direct"},
                  {"type": "vless", "tag": "upgrade", "server": "127.0.0.1", "server_port": 20006,
                   "uuid": identity, "transport": new_upgrade}],
    "route": {"rules": [{"inbound": "keyless", "action": "route", "outbound": "upgrade"}]},
}

# Capture the VLESS requests from all three peers before they reach the same
# graph listener.
udp_selection = "Server UDP encoding selection"
allowed.append(udp_selection)
node(udp_selection, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Backend] Network"],
     address="127.0.0.1:20300", tlsEnabled=False, udpEnabled=True, muxProtocol="xray",
     users=[{"id": "peer", "uuidSecret": "peer"}])
udp_selection_sources = []
for port, target in ((20302, 53), (20303, 443), (20304, 18100)):
    tag = f"select-udp-{target}"
    udp_selection_sources.append(tag)
    routing_in.append({"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
                       "settings": {"address": "127.0.0.1", "port": target, "network": "udp"}})
routing_out.append({"tag": "select-udp", "protocol": "vless", "settings": {
    "address": "127.0.0.1", "port": 20301, "id": identity, "encryption": "none"}})
routing_rules.append({"type": "field", "inboundTag": udp_selection_sources, "outboundTag": "select-udp"})

recovery_server = "Server XUDP recovery"
allowed.append(recovery_server)
node(recovery_server, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Transport] Network"],
     address="127.0.0.1:20310", tlsEnabled=False, udpEnabled=True,
     users=[{"id": "peer", "uuidSecret": "peer"}])
# SOCKS supplies the packet destination that makes Xray emit a global ID.
# Two listeners give Xray independent carriers for one client source.
recovery_sources = []
for port in (20312, 20313):
    tag = f"recover-udp-{port}"
    recovery_sources.append(tag)
    routing_in.append({"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "socks",
                       "settings": {"auth": "noauth", "udp": True}})
routing_out.append({"tag": "recover-udp", "protocol": "vless", "settings": {
    "address": "127.0.0.1", "port": 20311, "id": identity, "encryption": "none"}})
routing_rules.append({"type": "field", "inboundTag": recovery_sources, "outboundTag": "recover-udp"})

recovery_client = "Client XUDP recovery"
allowed.append(recovery_client)
node(recovery_client, "VlessClient", ["out -> [Transport] Network"],
     address="127.0.0.1:20315", tlsEnabled=False, udpEnabled=True, packetEncoding="xudp", uuidSecret="peer")
node("SOCKS XUDP recovery", "SocksServer", ["listen -> [Transport] Network", f"proxy -> [{recovery_client}] Network"],
     socksHost="127.0.0.1", socksPort=20317, commands={"cmdUDPAssoc": True})
routing_in.append({"tag": recovery_client, "listen": "127.0.0.1", "port": 20316, "protocol": "vless",
                   "settings": {"decryption": "none", "clients": [{"id": identity}]}})
routing_out.append({"tag": "recover-udp-target", "protocol": "freedom", "settings": {"finalRules": [
    {"action": "allow", "network": "udp", "ip": ["127.0.0.1"], "port": 20314},
]}})
routing_rules.append({"type": "field", "inboundTag": [recovery_client], "outboundTag": "recover-udp-target"})

new_sing["inbounds"].append({"type": "socks", "tag": "packetaddr", "listen": "127.0.0.1", "listen_port": 20305})
new_sing["outbounds"].append({"type": "vless", "tag": "packetaddr", "server": "127.0.0.1", "server_port": 20301,
                             "uuid": identity, "packet_encoding": "packetaddr"})
new_sing["route"]["rules"].append({"inbound": "packetaddr", "action": "route", "outbound": "packetaddr"})
# The probe forwards each mux carrier through a socket it can close on demand.
for protocol, base in (("h2mux", 14110), ("smux", 14120), ("yamux", 14130)):
    client, server = f"Client UDP mux {protocol}", f"Server UDP mux {protocol}"
    allowed.extend((client, server))
    settings = {
        "tlsEnabled": False, "udpEnabled": True, "muxProtocol": protocol,
        "muxMaxConnections": 1, "muxMaxStreams": 2,
    }
    node(client, "VlessClient", ["out -> [Transport] Network"], address=f"127.0.0.1:{base+4}",
         uuidSecret="peer", **settings)
    node(server, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Transport] Network"],
         address=f"127.0.0.1:{base}", users=[{"id": "peer", "uuidSecret": "peer"}], **settings)
    node("SOCKS " + client, "LocalProxy", [f"proxy -> [{client}] Network"], socksHost="127.0.0.1",
         socksPort=base+2, wsHost="", wsPort=0, commands={"cmdUDPAssoc": True})
    new_sing["inbounds"].extend([
        {"type": "vless", "tag": server, "listen": "127.0.0.1", "listen_port": base+1,
         "users": [{"uuid": identity}], "multiplex": {"enabled": True}},
        {"type": "socks", "tag": client, "listen": "127.0.0.1", "listen_port": base+3},
    ])
    new_sing["outbounds"].append({
        "type": "vless", "tag": client, "server": "127.0.0.1", "server_port": base+5, "uuid": identity,
        "multiplex": {"enabled": True, "protocol": protocol, "max_connections": 1},
    })
    new_sing["route"]["rules"].append({"inbound": client, "action": "route", "outbound": client})
Path("sing-routing.json").write_text(json.dumps(new_sing))
Path("v2fly-packetaddr.json").write_text(json.dumps({
    "log": {"loglevel": "info"},
    "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": 20306,
                  "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1", "packetEncoding": "Packet"}}],
    "outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "127.0.0.1", "port": 20301,
                   "users": [{"id": identity, "encryption": "none"}]}]}}],
}))


def import_fixture(tag, socks, peer, *, user_id=identity, **fields):
    node("Import " + tag, "VlessClient", ["out -> [Transport] Network"], tlsEnabled=False)
    node("SOCKS import " + tag, "LocalProxy", [f"proxy -> [Import {tag}] Network"],
         socksHost="127.0.0.1", socksPort=socks, wsHost="", wsPort=0)
    return f"vless://{user_id}@127.0.0.1:{peer}?" + urlencode(dict(encryption="none", **fields))


share_links = {
    "upgrade": import_fixture("upgrade", 20012, 20010, type="httpupgrade", security="none",
                              host="route.test", path="/escape%2Fpart?z=%2f&a=plus+sign"),
    "reality": import_fixture("reality", 20042, mode_ports["reality"] + 1, type="tcp", security="reality",
                               sni="vless.test", fp="chrome", pbk=peer_public, sid=short_id, spx="/fallback?q=%2F"),
    "vision": import_fixture("vision", 20052, mode_ports["vision"] + 1, type="tcp", security="tls",
                              sni="vless.test", pcs=cert_pin, flow="xtls-rprx-vision"),
}

def raw_header(*paths):
    return {"network": "raw", "rawSettings": {"header": {"type": "http", "request": {
        "path": list(paths), "headers": {"Host": ["route.test"]},
    }}}}


allowed.append("Server RAW HTTP")
node("Server RAW HTTP", "VlessServer", ["listen -> [Transport] Network", "proxy -> [Backend] Network"],
     address="127.0.0.1:20320", tlsEnabled=False, network="raw", headerType="http",
     host="route.test", rawHttpPaths="/raw-header\n/raw-alt", rawHttpMethod="PUT",
     rawHttpRequestHeaders="X-Raw-Request: xray", rawHttpStatus=202, rawHttpResponseHeaders="X-Raw-Response: almagest",
     users=[{"id": "peer", "uuidSecret": "peer"}])
for name, socks, paths in (
    ("RAW HTTP client", 20323, ("/raw-header", "/raw-alt")),
    ("RAW HTTP wrong path", 20326, ("/outside",)),
):
    settings = raw_header(*paths)
    request = settings["rawSettings"]["header"]["request"]
    request["method"] = "PUT"
    request["headers"]["X-Raw-Request"] = ["xray"]
    routing_client(name, socks, 20324, settings)
# Accept both paths at the backend so the wrong-path check tests the frontend.
routing_server("RAW HTTP backend", 20322, raw_header("/raw-header", "/wrong"))
routing_server("RAW HTTP fallback", 20321, {
    "network": "raw", "security": "tls", "tlsSettings": {"alpn": ["http/1.1"], "certificates": [
        {"certificateFile": str(directory / "server.pem"), "keyFile": str(directory / "server.key")},
    ]},
})
# The front listener must send this path to the RAW HTTP backend. Its own
# credential is independent of the one in the tunneled VLESS request.
routing_in[-1]["settings"].update(clients=[{"id": str(uuid4())}], fallbacks=[{"path": "/raw-header", "dest": 20322}])
share_links["raw-header"] = import_fixture("raw-header", 20325, 20321,
    type="tcp", headerType="http", host="route.test", path="/raw-header", security="tls",
    sni="vless.test", alpn="http/1.1", fp="unsafe", pcs=cert_pin)

settings = raw_header("/raw-peer")
settings["rawSettings"]["header"]["response"] = {
    "status": "202", "reason": "Accepted", "headers": {"X-Raw-Response": ["xray"]},
}
routing_server("RAW HTTP configured status", 20327, settings)
name = "Client RAW HTTP configured status"
allowed.append(name)
node(name, "VlessClient", ["out -> [Transport] Network"], address="127.0.0.1:20328",
     network="raw", headerType="http", tlsEnabled=False, uuidSecret="peer", host="route.test",
     rawHttpPaths="/raw-peer", rawHttpMethod="PATCH", rawHttpRequestHeaders="X-Raw-Request: almagest",
     rawHttpStatus=202, rawHttpResponseHeaders="X-Raw-Response: xray")
node("SOCKS RAW HTTP configured status", "LocalProxy", [f"proxy -> [{name}] Network"],
     socksHost="127.0.0.1", socksPort=20329, wsHost="", wsPort=0)

for label, service, base in (("empty", "", 20020), ("escaped", "graph/雪", 20030)):
    name = "Server routing " + label
    allowed.append(name)
    node(name, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Backend] Network"],
         address=f"127.0.0.1:{base}", tlsEnabled=False, network="grpc", serviceName=service, host="route.test",
         users=[{"id": "peer", "uuidSecret": "peer"}])
    settings = {"network": "grpc", "grpcSettings": {"serviceName": service, "authority": "route.test"}}
    cert_file = "server.pem"
    pin, fp = cert_pin, "chrome"
    if label == "escaped":
        cert_file = "server-chain.pem"
        Path(cert_file).write_bytes(Path("server.pem").read_bytes() + Path("ca.pem").read_bytes())
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path("ca.pem").read_text())).hexdigest()
        fp = "firefox"
    routing_client("gRPC " + label, base + 3, base, settings)
    routing_server("gRPC peer " + label, base + 1, {
        **settings, "security": "tls", "tlsSettings": {"certificates": [
            {"certificateFile": str(directory / cert_file), "keyFile": str(directory / "server.key")},
        ]},
    })
    share_links[label] = import_fixture(label, base + 2, base + 1, type="grpc", security="tls", fp=fp,
                                       sni="routing.test", pcs=pin, vcn="missing.test,vless.test",
                                       authority="route.test", serviceName=service)

for base, service, unknown in (
    (20112, "graph", "/graph/Unknown"),
    (20116, "/graph/rpc/Pipe|Batch", "/graph/rpc/Unknown"),
):
    name = f"Server dual-mode gRPC {service}"
    allowed.append(name)
    node(name, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Transport] Network"],
         address=f"127.0.0.1:{base}", tlsEnabled=False, network="grpc", serviceName=service, host="route.test",
         users=[{"id": "peer", "uuidSecret": "peer"}])
    for offset, method, multi in ((1, service, False), (2, service, True), (3, unknown, False)):
        routing_client(f"dual-mode gRPC {base + offset}", base + offset, base, {
            "network": "grpc", "grpcSettings": {"authority": "route.test", "serviceName": method, "multiMode": multi},
        })

# Use the published gRPC/REALITY profile with local targets and generated keys.
# The example leaves both the authority and service name unset.
grpc_reality_server = "Server reality-grpc"
node(grpc_reality_server, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Profile egress] Network"],
     address="127.0.0.1:20100", network="grpc", host="127.0.0.1:20100", security="reality",
     serverNames="vless.test\nother.test", shortId=short_id, privateKeySecret="reality-key",
     realityTarget="handshake.graph.test:18095", users=[{"id": "peer", "uuidSecret": "peer"}])
allowed.append(grpc_reality_server)
for port, minimum in ((20101, "1.8.4"), (20105, "1.8.5")):
    versions = {"minClientVer": minimum}
    if port == 20101:
        versions["maxClientVer"] = minimum
    routing_server(f"gRPC REALITY minimum {minimum}", port, {
        "network": "grpc", "security": "reality", "grpcSettings": {"serviceName": ""},
        "realitySettings": {"dest": "127.0.0.1:18095", "serverNames": ["vless.test", "other.test"],
                            "privateKey": peer_private, "shortIds": [short_id], **versions},
    })
for socks, peer, service, key in (
    (20103, 20100, "", graph_public),
    (20104, 20100, "wrong", graph_public),
    (20106, 20100, "", peer_public),
    (20111, 20105, "", peer_public),
):
    routing_client(f"gRPC REALITY client {socks}", socks, peer, {
        "network": "grpc", "security": "reality", "grpcSettings": {"serviceName": service, "multiMode": False},
        "realitySettings": {"serverName": "vless.test", "shortId": short_id, "fingerprint": "chrome", "publicKey": key},
    })
for label, socks, peer, service, key, fp in (
    ("reality-grpc", 20102, 20101, "", peer_public, "chrome"),
    ("reality-grpc-key", 20107, 20101, "", graph_public, "chrome"),
    ("reality-grpc-route", 20108, 20101, "wrong", peer_public, "chrome"),
    ("reality-grpc-version", 20109, 20105, "", peer_public, "chrome"),
    ("reality-grpc-key-share", 20110, 20101, "", peer_public, "hellochrome_120"),
):
    share_links[label] = import_fixture(label, socks, peer, type="grpc", serviceName=service, security="reality",
                                       sni="vless.test", sid=short_id, fp=fp, pbk=key)

for base, mode, security, variant in (
    (20200, "packet-up", "cleartext", ""), (20210, "packet-up", "tls", ""), (20220, "packet-up", "proxy", ""),
    (20230, "stream-up", "cleartext", ""), (20240, "stream-up", "tls", ""),
    (21000, "stream-one", "cleartext", ""), (21010, "stream-one", "tls", ""),
    (21020, "stream-up", "cleartext", "default-keepalive"), (21030, "stream-up", "tls", "default-keepalive"),
):
    name = " ".join(filter(None, (mode, security, variant)))
    tls = security == "tls"
    xhttp = {"mode": mode, "host": "vless.test", "path": "/packet"}
    if mode == "packet-up":
        xhttp["scMaxEachPostBytes"] = 1024
    transport = {"network": "xhttp", "xhttpSettings": xhttp}
    xhttp_client = dict(transport)
    if tls or security == "proxy":
        xhttp_client.update(security="tls", tlsSettings={
            "serverName": "vless.test", "alpn": ["http/1.1"],
            "certificates": [{"certificateFile": str(directory / "ca.pem"), "usage": "verify"}],
        })
    routing_client(f"XHTTP HTTP/1.1 {name} client", base + 3, base + (4 if security == "proxy" else 0), xhttp_client)
    fields = {
        "network": "xhttp", "alpn": "http/1.1", "host": "vless.test", "path": "/packet",
        "scMaxEachPostBytes": 1024, "tlsEnabled": tls, "serverName": "vless.test",
    }
    server = f"Server XHTTP HTTP/1.1 {name}"
    allowed.append(server)
    listener_mode = mode if mode == "stream-one" and tls or base == 21030 else "auto"
    node(server, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Profile egress] Network"],
         address=f"127.0.0.1:{base}", xhttpMode=listener_mode,
         users=[{"id": "peer", "uuidSecret": "peer"}], **fields)
    if base == 21030:
        single = dict(xhttp_client, xhttpSettings=dict(xhttp, mode="stream-one"))
        routing_client("XHTTP stream-one to Almagest stream-up", 21045, base, single)
        routing_client("XHTTP stream-one to Xray stream-up", 21046, base + 1, single)
    if security == "proxy":
        continue
    xhttp_server = dict(transport)
    if mode == "stream-up" and not variant:
        # Keep the stage 25 fixture with upload response padding disabled.
        xhttp_server["xhttpSettings"] = dict(xhttp, scStreamUpServerSecs=-1)
    if tls:
        xhttp_server.update(security="tls", tlsSettings={"alpn": ["http/1.1"], "certificates": [{
            "certificateFile": str(directory / "server.pem"), "keyFile": str(directory / "server.key"),
        }]})
    routing_server(f"XHTTP HTTP/1.1 {name} server", base + 1, xhttp_server)
    if mode == "packet-up":
        link_fields = {"extra": json.dumps({"scMaxEachPostBytes": "768-1024", "scMinPostsIntervalMs": "5-15"})}
        if tls:
            link_fields = {"sni": "vless.test", "pcs": cert_pin, "alpn": "http/1.1",
                           "extra": json.dumps({"scMaxEachPostBytes": 1024})}
        share_links[f"xhttp1-{security}"] = import_fixture(
            f"xhttp1-{security}", base + 2, base + (1 if tls else 4), type="xhttp", host="vless.test", path="/packet",
            mode=mode, security="tls" if tls else "none", **link_fields)
        continue
    client = f"Client XHTTP HTTP/1.1 {name}"
    allowed.append(client)
    node(client, "VlessClient", ["out -> [Transport] Network"], address=f"127.0.0.1:{base + 1}",
         uuidSecret="peer", xhttpMode=mode, **fields)
    node(f"SOCKS XHTTP HTTP/1.1 {name}", "LocalProxy", [f"proxy -> [{client}] Network"],
         socksHost="127.0.0.1", socksPort=base + 2, wsHost="", wsPort=0)

# Inspect the HTTP wire format in front of the pinned receiver in each direction.
layout_peers = []
for placement, base in (("header", 20250), ("cookie", 20270)):
    name = f"xhttp-{placement}-layout"
    path = f"/layout-{placement}"
    method = "GET" if placement == "header" else "PUT"
    upload = {
        "headers": {"X-Layout": placement}, "uplinkHTTPMethod": method,
        "sessionIDPlacement": "header" if placement == "header" else "query",
        "seqPlacement": "query" if placement == "header" else "cookie",
        "sessionIDTable": "hex", "sessionIDLength": 12,
        "uplinkDataPlacement": placement, "uplinkChunkSize": 128,
        "xPaddingObfsMode": True, "xPaddingBytes": "211-229", "xPaddingPlacement": placement,
    }
    download = upload
    download_path = path
    if placement == "header":
        download = {
            "headers": {"X-Layout": "download"}, "sessionIDPlacement": "cookie", "sessionIDKey": "link",
            "seqPlacement": "query", "xPaddingObfsMode": True, "xPaddingBytes": 241, "xPaddingPlacement": "query",
        }
        download_path = "/layout-download"
    layout = {"network": "xhttp", "xhttpSettings": dict(upload, host="vless.test", path=path, mode="packet-up",
                                                       scMaxEachPostBytes=1024)}
    graph_extra = {} if download == upload else {
        "downloadPath": download_path, "downloadXhttpLayout": json.dumps(download)}
    peer_extra = {} if download == upload else {"downloadSettings": {
        "address": "127.0.0.1", "port": base + 5, "network": "xhttp",
        "xhttpSettings": dict(download, host="vless.test", path=download_path)}}
    routing_client(f"Client {name}", base + 3, base + 5, {
        "network": "xhttp", "xhttpSettings": dict(layout["xhttpSettings"], **peer_extra)})
    routing_server(f"Server {name}", base + 1, layout)
    node(f"Server {name}", "VlessServer", ["listen -> [Transport] Network", "proxy -> [Profile egress] Network"],
         address=f"127.0.0.1:{base}", network="xhttp", xhttpMode="packet-up", alpn="http/1.1", tlsEnabled=False,
         host="vless.test", path=path, scMaxEachPostBytes=1024, xhttpLayout=json.dumps(upload),
         users=[{"id": "peer", "uuidSecret": "peer"}], **graph_extra)
    allowed.append(f"Server {name}")
    share_links[name] = import_fixture(name, base + 2, base + 4, type="xhttp", security="none",
                                       alpn="http/1.1", host="vless.test", path=path, mode="packet-up",
                                       extra=json.dumps(dict(upload, scMaxEachPostBytes=1024)))
    for offset, receive, down, down_path in (
        (4, base + 1, upload, path), (5, base, download, download_path)
    ):
        Path(f"xhttp-layout-{base + offset}.json").write_text(json.dumps({
            "backend": receive, "upload": dict(upload, path=path), "download": dict(down, path=down_path),
        }))
    if placement == "cookie":
        Path("xhttp-layout-20277.json").write_text(json.dumps({
            "backend": base, "upload": dict(upload, path=path), "download": dict(download, path=download_path),
        }))
        layout_peers.append({
            "name": "vless-layout", "type": "vless", "server": "127.0.0.1", "port": 20277, "uuid": identity,
            "tls": False, "alpn": ["http/1.1"], "network": "xhttp", "xhttp-opts": {
                "mode": "packet-up", "path": path, "host": "vless.test", "headers": upload["headers"],
                "uplink-http-method": method, "session-placement": "query", "seq-placement": "cookie",
                "session-table": "hex", "session-length": "12", "uplink-data-placement": "cookie",
                "uplink-data-key": "x_data", "uplink-chunk-size": "128",
                "x-padding-obfs-mode": True, "x-padding-bytes": "211-229", "x-padding-key": "x_padding",
                "x-padding-placement": "cookie", "sc-max-each-post-bytes": "1024",
            },
        })
Path("mihomo-layout.json").write_text(json.dumps({
    "socks-port": 20276, "bind-address": "127.0.0.1", "mode": "rule", "log-level": "warning",
    "proxies": layout_peers, "rules": ["MATCH,vless-layout"],
}))

route_values = (1, 14514)
route_identity = UUID(identity).bytes
route_ids = [str(UUID(bytes=route_identity[:6] + value.to_bytes(2, "big") + route_identity[8:]))
             for value in route_values]
changed_id = str(UUID(int=UUID(route_ids[0]).int ^ 1))
for value in route_values:
    node(f"Backend UUID route {value}", "MockNetwork")
    node(f"HTTP UUID route {value}", "HttpServer", [f"Network -> [Backend UUID route {value}] Network"],
         host="127.0.0.1", port=18090, response=f"UUID route {value}")

for tag, port, tls, flow, socks in (
    ("UUID routes", 20400, False, "", 20410),
    ("UUID routes Vision", 20401, True, "xtls-rprx-vision", 20412),
):
    graph_links = ["listen -> [Transport] Network", "proxy -> [Backend] Network"]
    graph_links.extend(f"route {value} -> [Backend UUID route {value}] Network" for value in route_values)
    fallbacks = []
    if tls:
        graph_links.append("fallback -> [Backend] Network")
        fallbacks.append({"id": "default", "dest": 18090})
    node(tag, "VlessServer", graph_links,
         address=f"127.0.0.1:{port}", tlsEnabled=tls, serverName="vless.test",
         vlessRoute=True, routes="\n".join(map(str, route_values)), fallbacks=fallbacks,
         users=[{"id": "peer", "uuidSecret": "peer", "flow": flow}])
    allowed.append(tag)
    for offset, user_id in enumerate(route_ids):
        routing_client(f"{tag} {offset}", socks + offset, port, stream(False, "vision" if tls else "bare"),
                       user_id=user_id, flow=flow)

routing_client("UUID route wrong account", 20414, 20400, {"network": "raw"}, user_id=changed_id)
node("UUID exact", "VlessServer", ["listen -> [Transport] Network", "proxy -> [Backend] Network"],
     address="127.0.0.1:20402", tlsEnabled=False, users=[{"id": "peer", "uuidSecret": "peer"}])
allowed.append("UUID exact")
routing_client("UUID exact mismatch", 20415, 20402, {"network": "raw"}, user_id=route_ids[0])
routing_client("UUID exact match", 20416, 20402, {"network": "raw"})
routing_client("UUID route unlisted", 20418, 20400, {"network": "raw"})

routing_server("UUID route on Xray", 20403, {"network": "raw"})
routing_out.append({"tag": "UUID route denied", "protocol": "blackhole"})
routing_rules += [
    {"type": "field", "inboundTag": ["UUID route on Xray"], "vlessRoute": 14514, "outboundTag": "target"},
    {"type": "field", "inboundTag": ["UUID route on Xray"], "outboundTag": "UUID route denied"},
]
share_links["uuid-route"] = import_fixture("uuid-route", 20417, 20403, user_id=route_ids[1],
                                          type="tcp", security="none")

Path("routing-links.json").write_text(json.dumps(share_links))
Path("xray-routing.json").write_text(json.dumps({"log": {"loglevel": "info"}, "inbounds": routing_in,
                                               "outbounds": routing_out, "routing": {"rules": routing_rules}}))

# Fallback rules run on the same listener as an authenticated Xray client.
fallback_rules = [
    {"dest": 18120},
    {"path": "/path", "type": "tcp", "dest": "127.0.0.1:18121"},
    {"name": "less.test", "dest": "127.0.0.1:18121"},
    {"name": "vless.test", "dest": "127.0.0.1:18122"},
    {"name": "vless.test", "alpn": "http/1.1", "dest": "127.0.0.1:18123"},
    {"name": "vless.test", "path": "/path", "dest": "127.0.0.1:18124"},
    {"name": "vless.test", "alpn": "http/1.1", "path": "/path", "dest": "127.0.0.1:18125"},
    {"path": "/proxy1", "dest": "127.0.0.1:18120", "xver": 1},
    {"path": "/proxy2", "dest": "127.0.0.1:18120", "xver": 2},
    {"path": "/graph-only", "dest": "target.almagest.test:18090"},
]
# Bind the same address on two separate Networks. The response identifies
# which server port (proxy or fallback) made the dial.
node("Fallback backend", "MockNetwork")
node("Fallback HTTP target", "HttpServer", ["Network -> [Fallback backend] Network"],
     host="127.0.0.1", port=18090, response="Fallback target")
node("Fallback egress", "NetworkRouter", ["slot 1 -> [Fallback backend] Network", "slot 2 -> [Transport] Network"],
     rules="DIAL\nADDR_S 127.0.0.1\nAND\nSLOT 2\n\nTRUE\nSLOT 1")
node("Server fallback", "VlessServer", ["listen -> [Transport] Network", "proxy -> [Backend] Network",
     "fallback -> [Fallback egress] Network"], address="127.0.0.1:14100", alpn="http/1.1\nh2",
     users=[{"id": "peer", "uuidSecret": "peer"}],
     fallbacks=[dict(rule, id=f"fallback-{i}") for i, rule in enumerate(fallback_rules)])
allowed.append("Server fallback")
peer_fallbacks = [dict(rule) for rule in fallback_rules]
peer_fallbacks[-1]["dest"] = "127.0.0.1:18091"
settings = stream(True, "builtin")
settings["tlsSettings"]["alpn"] = ["http/1.1", "h2"]
inbounds.extend([
    {"tag": "Server fallback", "listen": "127.0.0.1", "port": 14101, "protocol": "vless",
     "settings": {"decryption": "none", "clients": [{"id": identity}], "fallbacks": peer_fallbacks},
     "streamSettings": settings},
    {"tag": "Client fallback", "listen": "127.0.0.1", "port": 14103, "protocol": "socks"},
])
outbounds.append({"tag": "Client fallback", "protocol": "vless",
                  "settings": {"vnext": [{"address": "127.0.0.1", "port": 14100,
                                           "users": [{"id": identity, "encryption": "none"}]}]},
                  "streamSettings": stream(False, "builtin")})
rules.append({"type": "field", "inboundTag": ["Client fallback"], "outboundTag": "Client fallback"})
# Recheck existing authenticated protocols with fallback enabled. REALITY and
# VLESS Encryption remain separate profiles without VLESS fallback routing.
with_fallback = {"Server builtin", "Server vision", "Server vision-xudp",
                 "Server vision-udp443-xudp", "Server mux-xray-tls", "Server mux-yamux-tls"}
for name in with_fallback:
    nodes[name]["fallbacks"] = [dict(rule, id=f"fallback-{i}") for i, rule in enumerate(fallback_rules)]
    nodes[name]["Links"].append("fallback -> [Fallback egress] Network")
for inbound in inbounds:
    if inbound["tag"] in with_fallback and inbound["protocol"] == "vless":
        inbound["settings"]["fallbacks"] = peer_fallbacks


# XTLS/Xray-examples VLESS-mKCPSeed with fixture endpoints and UUID.
mkcp_seed = "my-seed"
allowed.extend(("Server mKCP", "Client mKCP", "Client mKCP wrong seed"))
node("Server mKCP", "VlessServer", ["listen -> [Transport] Network", "proxy -> [Transport] Network"],
     address="127.0.0.1:20350", network="kcp", tlsEnabled=False, mkcpSeed=mkcp_seed,
     users=[{"id": "mkcp", "uuidSecret": "peer"}])
node("Replacement mKCP route", "OutNetwork")
for suffix, seed, port in (("", mkcp_seed, 20355), (" wrong seed", "wrong-seed", 20356)):
    name = "Client mKCP" + suffix
    node(name, "VlessClient", ["out -> [Transport] Network"], address="127.0.0.1:20353",
         network="kcp", tlsEnabled=False, mkcpSeed=seed, uuidSecret="peer")
    node("SOCKS mKCP" + suffix, "LocalProxy", [f"proxy -> [{name}] Network"],
         socksHost="127.0.0.1", socksPort=port, wsHost="", wsPort=0)


def legacy_mask(header="", value=""):
    settings = {}
    if header:
        settings["header"] = header
    if value:
        settings["value"] = value
    return {"type": "mkcp-legacy", "settings": settings}


def mkcp_stream(masks):
    stream = {"network": "kcp", "finalmask": {"udp": masks}}
    if masks[-1]["type"] == "xdns":
        mtu = 130 if masks[-1]["settings"].get("resolvers") else 900
        stream["kcpSettings"] = {"mtu": mtu, "tti": 200}
    return stream


mkcp_config = {
    "log": {"loglevel": "warning"},
    "inbounds": [
        {"protocol": "vless", "tag": "server", "listen": "127.0.0.1", "port": 20351,
         "settings": {"decryption": "none", "clients": [{"id": identity}]},
         "streamSettings": mkcp_stream([legacy_mask(value=mkcp_seed)])},
    ],
    "outbounds": [{"tag": "target", "protocol": "freedom", "settings": {"finalRules": [
        {"action": "allow", "network": "tcp", "ip": ["127.0.0.1"], "port": 20358},
    ]}}],
    "routing": {"rules": []},
}


def mkcp_xray_client(tag, socks, listener, masks, *, udp=False):
    mkcp_config["inbounds"].append(
        {"protocol": "socks", "tag": tag, "listen": "127.0.0.1", "port": socks, "settings": {"udp": udp}},
    )
    mkcp_config["outbounds"].append(
        {"protocol": "vless", "tag": tag,
         "settings": {"address": "127.0.0.1", "port": listener, "id": identity, "encryption": "none"},
         "streamSettings": mkcp_stream(masks)},
    )
    mkcp_config["routing"]["rules"].append({"type": "field", "inboundTag": [tag], "outboundTag": tag})


def mkcp_graph_client(label, socks, listener, masks):
    client = "Client mKCP masks " + label
    allowed.append(client)
    mask_fields = {"mkcpMasks": json.dumps(masks)} if masks is not None else {}
    node(client, "VlessClient", ["out -> [Transport] Network"], address=f"127.0.0.1:{listener}",
         network="kcp", tlsEnabled=False, uuidSecret="peer", **mask_fields)
    node("SOCKS mKCP masks " + label, "LocalProxy", [f"proxy -> [{client}] Network"],
         socksHost="127.0.0.1", socksPort=socks, wsHost="", wsPort=0)


mkcp_xray_client("client", 20354, 20352, [legacy_mask(value=mkcp_seed)], udp=True)
mkcp_xray_client("wrong", 20357, 20352, [legacy_mask(value="wrong-seed")], udp=True)

mask_profiles = {"unseeded": [legacy_mask()]}
for header in ("dns", "dtls", "srtp", "utp", "wechat", "wireguard"):
    mask_profiles[header] = [legacy_mask(header, "carrier.test" if header == "dns" else "")]
mask_profiles["stack"] = [legacy_mask("dns", "stack.test"), legacy_mask(value=mkcp_seed)]

mask_port_base = 21100
mask_listeners = {}
mask_socks = {}
for i, (label, masks) in enumerate(mask_profiles.items()):
    base = mask_port_base + 4 * i
    mask_listeners[label] = base
    server = "Server mKCP masks " + label
    allowed.append(server)
    node(server, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Transport] Network"],
         address=f"127.0.0.1:{base}", network="kcp", tlsEnabled=False,
         mkcpMasks=json.dumps(masks), users=[{"id": "mkcp", "uuidSecret": "peer"}])
    mkcp_config["inbounds"].append(
        {"protocol": "vless", "tag": "server-" + label, "listen": "127.0.0.1", "port": base + 1,
         "settings": {"decryption": "none", "clients": [{"id": identity}]},
         "streamSettings": mkcp_stream(masks)},
    )
    mkcp_xray_client("client-" + label, base + 2, base, masks)
    mkcp_graph_client(label, base + 3, base + 1, masks)
    mask_socks[label] = [base + 2, base + 3]

mask_reject_port = mask_port_base + 4 * len(mask_profiles)
mask_failures = {}
for i, (label, server, masks) in enumerate((
    ("wrong-format", mask_listeners["unseeded"], mask_profiles["dtls"]),
    ("reversed-stack", mask_listeners["stack"], mask_profiles["stack"][::-1]),
)):
    socks = mask_reject_port + 2 * i
    mkcp_xray_client(label, socks, server, masks)
    mkcp_graph_client(label, socks + 1, server + 1, masks)
    mask_failures[label] = [socks, socks + 1]

reimport_socks = mask_reject_port + 2 * len(mask_failures)
mkcp_graph_client("reimport", reimport_socks, mask_listeners["stack"] + 1, None)
Path("mkcp-masks.json").write_text(json.dumps({
    "socks": mask_socks, "reject": mask_failures, "stack": mask_profiles["stack"],
    "reimportSocks": reimport_socks,
}))
Path("xray-mkcp.json").write_text(json.dumps(mkcp_config))

mkcp_config = {
    "log": mkcp_config["log"],
    "inbounds": [],
    "outbounds": mkcp_config["outbounds"][:1],
    "routing": {"rules": []},
}
additional_masks = {}
for label, base in (("salamander", 21200), ("xdns", 21220)):
    client_address, almagest_address = base + 1, base
    if label == "salamander":
        server_masks = [{"type": label, "settings": {"password": "stage 46 + 雪"}}]
        client_masks = almagest_masks = server_masks
    else:
        server_masks = [{"type": label, "settings": {
            "domains": [{"names": ["xdns.carrier.test"], "types": [16], "edns0": 1232}],
        }}]
        # The two resolver listeners delegate the test zone to different servers.
        # The VLESS outbound's nominal address is unused by the DNS exchange.
        def via(port):
            settings = {**server_masks[0]["settings"], "resolvers": [{"addrs": [f"udp://127.0.0.1:{port}"]}]}
            return [{"type": label, "settings": settings}]

        client_masks = via(base + 8)
        almagest_masks = via(base + 9)
        client_address = almagest_address = 1

    server = "Server mKCP masks " + label
    allowed.append(server)
    node(server, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Transport] Network"],
         address=f"127.0.0.1:{base}", network="kcp", tlsEnabled=False,
         mkcpMasks=json.dumps(server_masks), users=[{"id": "mkcp", "uuidSecret": "peer"}])
    mkcp_config["inbounds"].append(
        {"protocol": "vless", "tag": "server-" + label, "listen": "127.0.0.1", "port": base + 1,
         "settings": {"decryption": "none", "clients": [{"id": identity}]},
         "streamSettings": mkcp_stream(server_masks)},
    )
    mkcp_xray_client("reference-" + label, base + 2, client_address, client_masks)
    mkcp_xray_client("client-" + label, base + 3, almagest_address, almagest_masks)
    mkcp_graph_client(label, base + 4, client_address, client_masks)
    # The imported endpoint changes too, so the test can wait for the node
    # to apply the profile before it opens a SOCKS stream.
    mkcp_graph_client(label + " reimport", base + 5, 2, None)
    additional_masks[label] = {
        "reference": base + 2, "socks": [base + 3, base + 4],
        "reimport": base + 5, "udp": client_masks,
    }

wrong_password = [{"type": "salamander", "settings": {"password": "wrong password"}}]
mkcp_xray_client("wrong-salamander", 21206, 21200, wrong_password)
mkcp_graph_client("wrong-salamander", 21207, 21201, wrong_password)
Path("mkcp-additional-masks.json").write_text(json.dumps(additional_masks))
Path("xray-mkcp-additional.json").write_text(json.dumps(mkcp_config))


# The two portals use separate credentials for registration and service access.
access_id = str(uuid4())
reverse_in = []
reverse_out = [outbounds[0]]
reverse_rules = []
reverse_portals = []
for mode, base in (("builtin", 14200), ("bare", 14210)):
    bridge, portal = "Reverse bridge " + mode, "Reverse portal " + mode
    allowed.extend((bridge, portal))
    reverse_portals.append(portal)
    node(bridge, "VlessClient", ["out -> [Transport] Network"],
         address=f"127.0.0.1:{base+1}", serverName="vless.test", tlsEnabled=mode == "builtin",
         uuidSecret="peer", reverseEnabled=True)
    node("Reverse HTTP " + mode, "HttpServer", [f"Network -> [{bridge}] Reverse"],
         host="target.almagest.test", port=18090, response="Reverse service")
    node("Reverse mapping " + mode, "PortMapping", [f"Network -> [{bridge}] Reverse"],
         listenHost="mapped.test", listenPort=18090, targetHost="127.0.0.1", targetPort=18091)
    node(portal, "VlessServer", ["listen -> [Transport] Network", "proxy -> [Backend] Network"],
         address=f"127.0.0.1:{base}", tlsEnabled=mode == "builtin",
         users=[{"id": "bridge", "uuidSecret": "peer", "reverseRole": "bridge"},
                {"id": "access", "uuidSecret": "access", "reverseRole": "access"}])
    route = "to-graph-" + mode
    reverse_in.append({
        "tag": portal, "protocol": "vless", "port": base+1, "listen": "127.0.0.1",
        "settings": {"decryption": "none", "clients": [{"id": identity, "email": "bridge@test",
                                                        "reverse": {"tag": route}}]},
        "streamSettings": stream(True, mode),
    })
    for port, outbound in ((base+2, route), (base+3, "access-" + mode)):
        tag = f"socks-{port}"
        reverse_in.append({"tag": tag, "protocol": "socks", "port": port, "listen": "127.0.0.1"})
        reverse_rules.append({"type": "field", "inboundTag": [tag], "outboundTag": outbound})
    for role, user_id in (("bridge", identity), ("access", access_id)):
        account = {"address": "127.0.0.1", "port": base, "id": user_id, "encryption": "none"}
        if role == "bridge":
            account["reverse"] = {"tag": "from-graph-" + mode}
        reverse_out.append({"tag": role + "-" + mode, "protocol": "vless", "settings": account,
                            "streamSettings": stream(False, mode)})
Path("reverse.json").write_text(json.dumps({
    "log": {"loglevel": "info"}, "inbounds": reverse_in, "outbounds": reverse_out,
    "routing": {"rules": reverse_rules},
    "dns": {"hosts": {"target.xray.test": "127.0.0.1"}, "servers": ["localhost"]},
}))

custom_secrets.update(generate_peer_matrix(
    node, allowed, identity, stream,
    {"reality": (peer_private, peer_public),
     "graph-reality": (graph_private, graph_public),
     "graph-encryption": "mlkem768x25519plus.native.1rtt." + graph_encryption,
     "encryption": ("mlkem768x25519plus.native.1rtt." + peer_encryption,
                    "mlkem768x25519plus.native.0s." + peer_decryption)},
    (sing_client_tls, sing_server_tls),
    partial(node, graph=carrier_nodes),
))

generate_quic_packets(node, allowed, identity, directory)

protected = Path("protected_alm.hujson")
config = json.loads(protected.read_text())
config["Secrets"]["reality-key"] = {
    "Value": graph_private,
    "Nodes": [signed_name, grpc_reality_server] + ["Server " + m for m in mode_ports if m.startswith("reality")],
}
config["Secrets"]["signed-vision"] = {"Value": signed_vision_id, "Nodes": [signed_name, signed_name + " 7"]}
config["Secrets"]["signing-seed"] = {"Value": graph_signing_seed, "Nodes": [signed_name]}
for selector, key in (
    ("decrypt-key", graph_decryption),
    ("decrypt-seed", graph_seed),
    ("decrypt-sequence", f"{graph_decryption}.{graph_seed}"),
):
    config["Secrets"][selector] = {"Value": key, "Nodes": [name for name, cfg in nodes.items() if cfg.get("decryptionSecret") == selector]}
config["Secrets"]["access"] = {"Value": access_id, "Nodes": reverse_portals}
config["Secrets"]["peer"] = {"Value": identity, "Nodes": [name for name in allowed if name not in carrier_nodes]}
config["Secrets"].update(custom_secrets)
config["TLS"]["BuiltinCA"] = {"PEM": Path("ca-pair.pem").read_text()}
protected.write_text(json.dumps(config))
Path("alm.hujson").write_text(json.dumps({"nodes": nodes}))

carrier_secrets = {
    "peer": {"Value": identity, "Nodes": [name for name in allowed if name in carrier_nodes]},
    "decrypt-key": {"Value": graph_decryption, "Nodes": [
        name for name, cfg in carrier_nodes.items() if cfg.get("decryptionSecret") == "decrypt-key"
    ]},
}
carrier_nodes.update({name: nodes[name] for name in ("Transport", "Matrix UDP egress")})
carrier_config = Path("carrier-config")
carrier_config.mkdir()
(carrier_config / protected.name).write_text(json.dumps({**config, "Secrets": carrier_secrets}))
(carrier_config / "alm.hujson").write_text(json.dumps({"nodes": carrier_nodes}))
peer_config = {
    "log": {"loglevel": "info"},
    "inbounds": inbounds, "outbounds": outbounds, "routing": {"rules": rules},
    "dns": {"hosts": {"target.xray.test": "127.0.0.1", "vless.test": "127.0.0.1"}, "servers": ["localhost"]},
}


def uses_new_peer(tag):
    return (tag.startswith(("mixed ", signed_name)) or "encrypted" in tag or tag in new_xray_packet_tags
            or any(tag.endswith(" " + mode) for mode in packet_modes + split_modes))


for newer, name in ((False, "xray.json"), (True, "encryption.json")):
    profile = dict(peer_config)
    profile["inbounds"] = [i for i in inbounds if uses_new_peer(i["tag"]) == newer]
    profile["outbounds"] = [o for o in outbounds if o["tag"] == "target" or uses_new_peer(o["tag"]) == newer]
    profile["routing"] = {"rules": [r for r in rules if uses_new_peer(r["outboundTag"]) == newer]}
    Path(name).write_text(json.dumps(profile))

"""TLS front end for the two managed Amnezia service fixtures.

The wgo gateway serves a static AWG profile. VLESS needs a dynamic response
because wgo checks that the returned UUID matches the one it just generated.
Run a real Xray listener with only that user's credentials before replying.
"""

import base64
import hashlib
import http.client
import http.server
import json
import signal
import socket
import ssl
import subprocess
import sys
import time
import uuid
from contextlib import closing
from pathlib import Path

root = Path(sys.argv[1])
host, dns, name, upstream = sys.argv[2:6]
cert, key = root / "gateway.pem", root / "gateway.key"
access_log = Path(sys.argv[6]) if len(sys.argv) > 6 else root / "xray-access.log"
pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
port = 18491
peer = None
previous_identity = None


def stop_peer():
    global peer
    if peer:
        peer.terminate()
        peer.wait(timeout=5)
        peer = None


def vless_profile(identity):
    global peer, previous_identity
    identity = uuid.UUID(identity)
    if identity == previous_identity:
        raise RuntimeError("VLESS registration reused the previous UUID")
    previous_identity = identity
    user = {"id": str(identity), "flow": "xtls-rprx-vision"}
    # Only the current registration's traffic can satisfy the assertions.
    access_log.unlink(missing_ok=True)
    server = {
        "log": {"access": str(access_log)},
        "inbounds": [
            {
                "listen": host,
                "port": port,
                "protocol": "vless",
                "settings": {"clients": [user], "decryption": "none"},
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [
                            {"certificateFile": str(cert), "keyFile": str(key)}
                        ],
                    },
                },
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }
    peer = subprocess.Popen(["xray", "run", "-config", "stdin:"], stdin=subprocess.PIPE)
    peer.stdin.write(json.dumps(server).encode())
    peer.stdin.close()
    for _ in range(100):
        if peer.poll() is not None:
            raise RuntimeError("Xray exited during startup")
        try:
            with socket.create_connection((host, port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.05)
    else:
        raise RuntimeError("Xray did not start")

    outbound = {
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [dict(user, encryption="none")],
                }
            ]
        },
        "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {
                "serverName": name,
                "pinnedPeerCertSha256": pin,
            },
        },
    }
    document = {
        "name": "Amnezia Xray fixture",
        "dns1": dns,
        "containers": [
            {
                "container": "amnezia-xray",
                "xray": {"last_config": {"outbounds": [outbound]}},
            }
        ],
    }
    return "vpn://" + base64.urlsafe_b64encode(json.dumps(document).encode()).decode()


def gateway_request(body):
    envelope = json.loads(body)
    material = json.loads(
        subprocess.check_output(
            ["openssl", "pkeyutl", "-decrypt", "-inkey", root / "gateway-private.pem"],
            input=base64.b64decode(envelope["key_payload"]),
        )
    )
    cipher = [
        "openssl",
        "enc",
        "-aes-256-cbc",
        "-K",
        base64.b64decode(material["aes_key"]).hex(),
        "-iv",
        base64.b64decode(material["aes_iv"])[:16].hex(),
    ]
    request = json.loads(
        subprocess.check_output(
            cipher + ["-d"], input=base64.b64decode(envelope["api_payload"])
        )
    )
    return request, cipher


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.forward(b"")

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        request, cipher = gateway_request(body)
        protocol = request["service_protocol"]
        with (root / "gateway-requests.log").open("a") as log:
            print(protocol, file=log)
        stop_peer()
        if protocol == "awg":
            self.forward(body)
        elif protocol == "vless":
            profile = vless_profile(request["public_key"])
            response = json.dumps({"config": profile}).encode()
            self.reply(
                200,
                "application/octet-stream",
                subprocess.check_output(cipher, input=response),
            )
        else:
            self.send_error(400)

    def forward(self, body):
        with closing(
            http.client.HTTPConnection("127.0.0.1", int(upstream), timeout=15)
        ) as conn:
            conn.request(self.command, self.path, body=body, headers=dict(self.headers))
            response = conn.getresponse()
            self.reply(
                response.status, response.getheader("Content-Type"), response.read()
            )

    def reply(self, status, content_type, data):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
try:
    with http.server.HTTPServer((host, 18490), Handler) as server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()
finally:
    stop_peer()

## Connect with a `vless://` link

Use the VLESS client to send application traffic through your provider's server.
Keep the share link private. Anyone who has the link can use your account.

1. Add a **VLESS client**. To reach the server through the daemon host, connect
   [out](@port/right/out) to
   [System outbound network](@docs/node/almagest/OutNetwork). You can also use
   any other Network that can reach the server.
1. Select **Import share link** and paste the complete `vless://` URL. Leave the
   optional address blank unless the client must connect to a
   [TLS wrapper](@docs/node/almagest/TlsWrapper) or forwarder that you already
   configured.
1. Select **Preview**. Compare the server address, transport, flow and security
   settings with the provider's profile. If both `security` and `encryption` are
   `none`, a direct connection can expose your UUID and unencrypted traffic.
   Check with your provider before you continue.
1. Select **Apply to this client**. Almagest replaces the client settings and
   saves your account ID (UUID) in [Secrets](@panel/sec).
1. Connect the **Network** port of a
   [Debug HTTP client](@docs/node/almagest/HttpClient) to the VLESS client's
   [Network](@port/left/Network) port. Enter an HTTPS URL that the proxy can
   reach. Select **Send request** and check the response. The displayed server
   address alone does not confirm a connection.

To use VLESS in a browser on the daemon host, connect the **proxy** port of
[Local proxy](@docs/node/almagest/LocalProxy) to the same **Network** port. Keep
the listener on the loopback interface. With the default settings, set the
browser's SOCKS5 proxy to `127.0.0.1:1080`. To let the VLESS server resolve
destination names, enable remote DNS in the browser. Only applications that use
this route send traffic through VLESS.

```graph
{
  "HTTP Client": {
    "Class": "almagest/HttpClient",
    "Pos": "{\"x\":0,\"y\":0}",
    "Links": [
      "Network -> [VLESS Client] Network"
    ]
  },
  "LocalProxy": {
    "Class": "almagest/LocalProxy",
    "Pos": "{\"x\":0,\"y\":116}",
    "Links": [
      "proxy -> [VLESS Client] Network"
    ]
  },
  "VLESS Client": {
    "Class": "almagest/VlessClient",
    "Pos": "{\"x\":215,\"y\":48}",
    "Links": [
      "out -> [Host network] Network"
    ]
  },
  "Host network": {
    "Class": "almagest/OutNetwork",
    "Pos": "{\"x\":440,\"y\":48}"
  }
}
```

## Enter a provider's settings manually

Use the settings for one server. **Import share link** accepts one `vless://`
link at a time. If you have a subscription URL, ask your provider for an
individual link or enter the settings manually. For an Xray profile, see the
[Xray VLESS outbound reference](https://xtls.github.io/en/config/outbounds/vless.html).

1. Connect **out** to a Network that can reach the server. In **Server
   address**, enter the host and port together, for example `proxy.example:443`
   or `[2001:db8::1]:443`.
1. In [Secrets](@panel/sec), create a secret with the provider's UUID (`id`) as
   its value. If the provider uses a custom ID, enter it exactly, including case
   and spaces. A custom ID must contain 1–30 UTF-8 bytes.
1. Allow this VLESS client to read the secret. Select the secret in **UUID
   secret**.
1. Select **Stream transport** and **Transport security** to show the fields for
   your profile. Select **Show advanced options** for flow, encryption and other
   optional settings. Copy only the values your provider specifies.
1. Apply the settings. Test the connection with the Debug HTTP client.

For example, suppose the provider lists `address=192.0.2.10`, `port=443`,
`network=ws` and `security=tls`. Enter `192.0.2.10:443` in **Server address**
and select `ws` and `tls`. The same profile can specify two different names and
a path.

- For `serverName=proxy.example`, enter `proxy.example` in **Server name
  (SNI)**.
- For `host=web.example`, enter `web.example` in **HTTP host**.
- For `path=/vpn`, enter `/vpn` in **HTTP path and query**.

### Match the provider's profile

| Provider field                      | What to enter                                                                                                                                                            |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Transport (`type` or `network`)     | Set **Stream transport**. Choose `raw` for TCP, `ws` for WebSocket or `xhttp` for SplitHTTP.                                                                             |
| Security (`security`)               | Select **Transport security** (`tls`, `reality` or `none`). A new node defaults to TLS. If the link omits `security`, import sets it to `none`.                          |
| Server name (`sni` or `serverName`) | Enter the name the client sends during the handshake in **Server name (SNI)**, even for an IP address. For TLS, the default is usually the host from **Server address**. |
| Flow (`flow`)                       | Leave **VLESS flow** empty unless the account uses Vision. Then choose `xtls-rprx-vision`.                                                                               |
| Encryption (`encryption`)           | Copy the entire **VLESS encryption** value, including any keys in order. The usual value `none` leaves TLS or REALITY in effect if selected.                             |
| Fingerprint (`fp`)                  | Select the browser profile in **TLS client fingerprint** or **REALITY client fingerprint**. This controls how the client starts the handshake.                           |
| Application protocols (`alpn`)      | In **ALPN**, list the protocols the client offers to the server. Enter one per line in the supplied order.                                                               |

For REALITY, copy the public key (`pbk`), short ID (`sid`) and, if supplied,
**ML-DSA-65 verification key** (`pqv`). Use the supplied DNS name for SNI. For
`fp=chrome`, choose `chrome120` or, for gRPC, `chrome133` unless the provider
specifies a version.

### Transport details

- For WebSocket, HTTPUpgrade and HTTP, copy **HTTP host** and **HTTP path and
  query**. Keep the leading slash and any query string. The HTTP host can differ
  from both the server address and SNI. Enter one `Name: value` per line in
  **HTTP request headers**. If the provider specifies a WebSocket early data
  limit and header or an HTTP method, copy those values too.
- For gRPC, enter the authority in **HTTP host**. Copy **gRPC service name** and
  **gRPC mode** (`gun` or `multi`).
- For TCP with `headerType=http`, set **RAW header type** to `http` and copy the
  HTTP settings.
- For XHTTP, copy the host, path, **XHTTP mode** and any request layout. If the
  provider specifies a separate download route, copy its settings into the
  **Download** fields. Otherwise, leave these fields empty.
- For QUIC, use built-in TLS. Copy any packet security, key and header settings.
- For mKCP (`kcp`), use a trusted route or protect it separately. Anyone who
  knows the legacy seed can read the traffic. Set **Transport security** to
  `none`. Enter a single seed in **mKCP seed** or paste the `finalmask.udp`
  array into **mKCP UDP masks (JSON)**. Keep the original order.

## Settings you can choose locally

### Generate a dedicated HWID

Open **Show advanced options** and select **Generate dedicated HWID**. Almagest
saves the device ID in this node's `hwid` setting and shows it in the menu. The
setting is optional. VLESS connections continue to authenticate with the account
UUID.

### Enable UDP for applications

**Enable UDP** controls whether applications can send UDP traffic through the
proxy. Leave it off for TCP-only applications. QUIC, mKCP and XHTTP over HTTP/3
(`h3`) still require a Network that supports UDP on **out**.

If your applications need UDP and your provider supports it, turn on **Enable
UDP**. Choose a **Packet encoding** that the server accepts.

- Use `native` (the default) for one destination per connection.
- Use `xudp` for multiple destinations on one socket. Vision requires `xudp`.
  REALITY also requires `xudp` unless you use raw TCP with no HTTP header and an
  empty flow.
- If the provider requires `packetaddr`, use IPv4 or IPv6 addresses without a
  zone. This encoding does not accept hostnames.

The client flow `xtls-rprx-vision` blocks UDP to port 443. If you need this port
for HTTP/3 or another application, enable UDP, choose `xudp` and select
`xtls-rprx-vision-udp443` on the client. Keep `xtls-rprx-vision` on the server.

### Verify the server

Start with the default **TLS verification policy**. If the provider uses a
private certificate authority (CA), confirm its public certificate with the
provider. In [TLS](@panel/tls), add the certificate and create a policy that
trusts it for the server name. Select that policy on this client. For separate
XHTTP download TLS, also check **Download TLS policy**. The
[Almagest TLS guide](@docs/almagest/tls) explains how to scope trust anchors and
certificate pins.

If the provider supplies certificate fingerprints (`pcs`) or verification names
(`vcn`), enter each list with commas between values.

- A certificate fingerprint (pin) limits which certificates the client accepts.
  With the default policy, a pin can also establish trust in a private server.
  Get pins from a trusted source. If you select a named TLS policy, that policy
  must also trust the certificate.
- Verification names let the client check the certificate against a name that
  differs from the name it sends in SNI.

If verification fails, check the name, certificate and policy with the provider.
Keep
[server identity checks](https://www.rfc-editor.org/rfc/rfc9525.html#section-6.6)
enabled.

For ordinary TLS over TCP, imported links default to the `chrome` client
fingerprint. Leave **TLS client fingerprint** empty for native TLS if your local
policy requires it and the provider allows it.

### Choose a DNS route for ECH

Encrypted ClientHello (ECH) hides the inner server name during the TLS
handshake. If your provider uses ECH, copy the **ECH config list** and enter the
inner DNS name in **Server name (SNI)**. Your TLS policy must permit TLS 1.3 and
verify the certificate.

- For `bootstrap-dns` or `name+bootstrap-dns`, connect
  [Bootstrap DNS](@port/right/Bootstrap%20DNS) to a
  [DNS client](@docs/node/almagest/DnsClient) that can query `HTTPS` records
  without this VLESS connection. Use an encrypted resolver such as DNS over
  HTTPS to keep the lookup private.
- If you enter a resolver URL, the client uses **out** for the lookup. A static
  base64 list needs no lookup. In both cases, leave **Bootstrap DNS**
  disconnected.

For example, connect both **out** and the DNS client's **Network** to System
outbound network. The DNS client can then fetch the ECH configuration before the
VLESS connection opens.

```graph
{
  "VLESS Client": {
    "Class": "almagest/VlessClient",
    "Pos": "{\"x\":0,\"y\":0}",
    "Links": [
      "out -> [Host network] Network",
      "Bootstrap DNS -> [DNS Client] DNS"
    ]
  },
  "DNS Client": {
    "Class": "almagest/DnsClient",
    "Pos": "{\"x\":240,\"y\":102}",
    "Links": [
      "Network -> [Host network] Network"
    ]
  },
  "Host network": {
    "Class": "almagest/OutNetwork",
    "Pos": "{\"x\":480,\"y\":41}"
  }
}
```

### Share connections with mux

Multiplexing (mux) lets several application connections share one connection to
the provider. Leave **Mux protocol** at `none` unless the server supports mux
and **VLESS flow** is empty. Choose the agreed protocol (`xray`, `h2mux`, `smux`
or `yamux`). Match any **Sing-box mux padding** requirement. With `h2mux`,
`smux` or `yamux`, UDP shares the same limits and **Packet encoding** is hidden.

- **Maximum mux connections** limits connections to the provider (1–256, default
  4). Lower it to use fewer connections.
- **Maximum streams per mux connection** limits simultaneous streams sharing
  each connection (1–64, default 8). Lower it to reduce how many streams a
  single disconnect interrupts.

The defaults allow up to 32 simultaneous mux streams. If you see
`mux capacity reached`, raise one limit within the provider's allowance or
reduce the number of simultaneous connections.

### Tune XHTTP connection reuse

Start with the provider's settings. If all reuse controls are zero, XHTTP allows
one session at a time on each connection. It selects a request limit of 600–900
and a lifetime of 1,800–3,000 seconds. Changing a reuse control replaces these
defaults. A separate download route keeps its own defaults. XHTTP reuse is
independent of **Mux protocol**.

- To share an HTTP/2 or HTTP/3 connection among more sessions, increase
  **Concurrent XHTTP sessions per connection**. To spread sessions over a target
  number of connections, set **XHTTP connection count**. Set only one of these
  two limits. HTTP/1.1 allows one session per connection.
- To retire connections sooner, limit **Total sessions per connection**, **HTTP
  requests per connection** or **Connection reuse lifetime (seconds)**. The
  count and lifetime fields accept a number or an inclusive range such as `2-4`.
- If the network drops idle connections, try a shorter **XHTTP keepalive period
  (seconds)**. Zero uses 45 seconds. A negative value disables pings.
- In `packet-up` mode, reduce **Maximum bytes per POST** if a proxy limits
  upload size. Increase **Minimum POST interval (ms)** to send requests less
  frequently at the cost of upload speed. A zero byte limit selects 1,000,000
  bytes. A zero interval selects 30 ms.

### Reconnect with VLESS Encryption

If you use **VLESS encryption**, keep the mode and public keys from your
provider. If the server supports session tickets, `0rtt` can speed up repeat
connections. If the first request after a server restart often fails, choose
`1rtt` to start fresh each time. Leave padding at its default unless you need a
specific profile. Extra padding uses more data and optional delays add latency.
The [server guide](@docs/node/almagest/VlessServer) lists the padding format and
limits.

## If the connection fails

| Symptom                     | What to check                                                                                                                         |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Preview rejects the link    | Paste one complete URL. Ask for a compatible profile if the dialog reports an unsupported option, such as gRPC `guna`.                |
| `waiting for out`           | Check that the Network connected to **out** is ready and can reach the provider independently.                                        |
| `UUID secret unavailable`   | Check **UUID secret**, the ID format and this node's access in **Secrets**.                                                           |
| `waiting for Bootstrap DNS` | Check the DNS connection described above.                                                                                             |
| `connecting reverse bridge` | For ordinary proxy use, confirm that the provider gave you a forward account and turn off **Reverse bridge**.                         |
| Requests fail after import  | Check the address, port, transport, SNI and flow against the original profile. Verify that any required local TLS policy is selected. |

## Export a share link

Under **Show advanced options**, use **Share label** to name the profile and
**Export share link** to copy it to another client. The link includes your UUID
and may include headers, seeds and keys. The link omits graph connections. You
cannot export a link if you select a named TLS policy for verification or
downloads. If a wrapper handles TLS, select `tls` for **Endpoint security** and
enter the public endpoint, server name and any required ALPN.

For the URL fields used by other clients, see the
[VLESS share-link proposal in Xray-core](https://github.com/XTLS/Xray-core/discussions/716).

## Publish a service through a reverse bridge

A reverse bridge lets other users reach a service on your side of the
connection. Use **Reverse bridge** only with a bridge account on a
[VLESS server](@docs/node/almagest/VlessServer). The server acts as the portal
for users with access accounts.

1. Keep **out** connected to the Network that reaches the portal. Turn on
   **Reverse bridge**, turn off **Enable UDP** and set **Mux protocol** to
   `none`.
1. Connect a TCP or UDP service to [Reverse](@port/left/Reverse). If the service
   runs outside Almagest, connect
   [Port mapping](@docs/node/almagest/PortMapping) to **Reverse** and set the
   local service as its target.
1. Give access users the address and port of the listener on **Reverse**. For a
   UDP service, enable UDP on the server and the access client. Leave it off on
   the bridge client.

For example, configure Port mapping to listen on `web.private:8080` on
**Reverse**. Forward TCP connections to `127.0.0.1:3000` on the bridge host.
Access users request `web.private:8080` through the portal.

```graph
{
  "PortMapping": {
    "Class": "almagest/PortMapping",
    "Pos": "{\"x\":0,\"y\":20}",
    "Links": [
      "Network -> [VLESS Client] Reverse"
    ]
  },
  "VLESS Client": {
    "Class": "almagest/VlessClient",
    "Pos": "{\"x\":215,\"y\":0}",
    "Links": [
      "out -> [Host network] Network"
    ]
  },
  "Host network": {
    "Class": "almagest/OutNetwork",
    "Pos": "{\"x\":440,\"y\":0}"
  }
}
```

> [!WARNING]
> The VLESS server is a work in progress.

## Set up a TCP proxy with built-in TLS

This setup gives each user a separate credential for VLESS version 0 over TLS.
Use it if you can give clients the public certificate of the server's built-in
certificate authority (CA). Replace the example addresses with your own.

1. Add a **VLESS server**. Connect [listen](@port/right/listen) to the Network
   that accepts client connections. To listen on the daemon host, use
   [System outbound network](@docs/node/almagest/OutNetwork).
1. Connect [proxy](@port/right/proxy) to the Network that can reach the
   destinations you want to allow. Every user with an ordinary proxy account can
   request destinations on this Network. System outbound network can give users
   access to the host and its private networks. To limit access, use a
   restricted Network.
1. Set **Listen address** to a local address and port, for example
   `192.0.2.10:8443`. On System outbound network, the default `127.0.0.1:8443`
   accepts only local clients. Allow incoming TCP connections from the intended
   clients on the selected port.
1. Keep **Stream transport** at `raw` and **Transport security** at `tls`. Set
   **Certificate name** to the name clients will verify, for example
   `proxy.example`. Leave **Enable UDP** off and **VLESS decryption** at `none`.
   TLS protects the connection.
1. Under **Users**, add a row and enter a **Display name**. Leave **UUID
   secret**, **VLESS flow** and **Reverse role** empty. Apply the changes.
1. Select **Generate UUID** on the saved row. Almagest saves the UUID in
   [Secrets](@panel/sec) and selects it for this user.
1. Check that the node shows the address it listens on. If you see
   `no usable UUID secrets`, check the user row. If you see `waiting for listen`
   or `waiting for proxy`, check that the Network on that port is ready.

### Connect the first client

1. Select **Export share link** on the saved user row. Enter the public address
   and port the client can reach, such as `proxy.example:8443`. If you forward a
   port, use the external port here. Leave **Endpoint security** at `built-in`
   and select **Export credential-bearing link**.
1. In [TLS](@panel/tls) under **Built-in CA**, select **Download PEM**. Send the
   public CA certificate and the user's link over a private, authenticated
   channel. Keep the CA private key on the server.
1. Import the link on the [VLESS client](@docs/node/almagest/VlessClient). The
   link does not install the server's CA.
1. If the client runs on a separate Almagest installation, add the public CA
   certificate under **TLS** there. Create a policy that trusts this CA for
   `proxy.example`. Select the policy in the client's **TLS verification
   policy**.
1. Connect a [Debug HTTP client](@docs/node/almagest/HttpClient) to the client's
   **Network** port. Send a request to an allowed HTTPS destination and check
   the response. If you get a certificate error, check the client's server name
   and trust policy. If only one destination fails, check name resolution and
   access through **proxy**.

### Test on mock networks

Use a test installation. Restoring an example replaces the active graph and
data. Keep the demo UUID out of deployed configurations.

1. In [Snapshots](@panel/snapshots), open **Examples**.
1. Restore **VLESS with built-in TLS** or **VLESS with external TLS**.
1. On **HTTP Client**, select **Send request**. Check that the response is
   `VLESS example response`.

In the built-in TLS example, the HTTP client requests
`http://service.vless.test:8080/` through the VLESS client. The client's **out**
and the server's **listen** share the **Transport** network. The server uses
**proxy** to reach the HTTP server on a separate **Target** network.

```graph
{
  "HTTP Client": {
    "Class": "almagest/HttpClient",
    "Pos": "{\"x\":0,\"y\":0}",
    "Links": [
      "Network -> [VLESS Client] Network"
    ]
  },
  "VLESS Client": {
    "Class": "almagest/VlessClient",
    "Pos": "{\"x\":250,\"y\":0}",
    "Links": [
      "out -> [Transport] Network"
    ]
  },
  "VLESS Server": {
    "Class": "almagest/VlessServer",
    "Pos": "{\"x\":250,\"y\":200}",
    "Links": [
      "listen -> [Transport] Network",
      "proxy -> [Target] Network"
    ]
  },
  "Transport": {
    "Class": "almagest/MockNetwork",
    "Pos": "{\"x\":850,\"y\":100}"
  },
  "Target": {
    "Class": "almagest/MockNetwork",
    "Pos": "{\"x\":650,\"y\":450}"
  },
  "HTTP Server": {
    "Class": "almagest/HttpServer",
    "Pos": "{\"x\":250,\"y\":450}",
    "Links": [
      "Network -> [Target] Network"
    ]
  }
}
```

## Control network access

To accept connections on only one interface, enter its address and port in
**Listen address**. To let the server choose an address, use a wildcard such as
`0.0.0.0:8443`, `[::]:8443` or `:8443`. If you omit the host, the server uses
the IPv4 wildcard. The server uses a matching address from the **listen**
Network's address hints when available. Otherwise, the Network handles the
wildcard. Set the port to `0` to let the Network choose an available port.

For the default raw TCP listener, allow only TCP on the listening port. mKCP,
V2Ray QUIC and HTTP/3 require UDP on **listen**. **Enable UDP** controls whether
clients can send UDP traffic to destinations through the proxy. It does not
change the listener protocol.

Choose the Network on **proxy** according to the access users need.

- For direct access through the daemon host, use System outbound network. Users
  can reach services available to the daemon, including local and internal
  services.
- For a private service, use an isolated Network that contains only the intended
  services.
- To filter requests, configure
  [Network firewall](@docs/node/almagest/NetworkFirewall). By default, it
  permits outgoing traffic. Set and test rules for both hostnames and IP
  addresses. Hostname rules alone let users connect directly to an IP address.

TLS on **listen** protects the client-to-server connection. Applications still
need their own encryption, such as HTTPS, for privacy beyond the server.

## Manage users and revoke access

When moving accounts from Xray, see its
[VLESS inbound reference](https://xtls.github.io/en/config/inbounds/vless.html)
for the `users`, `flow`, and `decryption` fields.

Give each person or device a separate generated UUID so you can revoke access
individually. A share link includes that credential. Anyone with a copy can
authenticate as that user.

- To add a user, save a new row and select **Generate UUID**. If Almagest cannot
  finish saving the UUID, select **Generate UUID** again on the same row to
  recover it.
- To revoke access, remove the row and apply the change. You can also remove the
  server's permission to read the secret.
- If a credential leaks, clear **UUID secret** and apply the change immediately.
  Generate a new UUID on that row and export a new link. Old links remain valid
  until you replace or revoke the UUID. See
  [OWASP's guidance on exposed secrets](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html).
- To reuse a credential, grant the server access to the secret and select it in
  the user row. Use a standard 36-character UUID or a custom ID of 1–30 UTF-8
  bytes. Preserve case and spaces. Like Xray, Almagest converts a custom ID to a
  version 5 UUID with the zero namespace. Share links contain the resulting
  UUID.

If a credential is invalid or unavailable, the server disables that row. If two
rows use the same UUID, the server disables all matching rows. This includes a
custom ID and its corresponding UUID. The listener stops if no valid users
remain.

Changing credentials for ordinary proxy users (forward users) closes active
sessions before the new credentials take effect. Changing reverse credentials
closes the affected reverse sessions.

When you copy a server, the copy keeps the user rows and security mode. Select
the UUID secrets and required private keys again. Protect
[snapshot archives](@docs/almagest/snapshots), which can contain mutable secrets
and CA keys.

## Choose transport security

Use **Show advanced options** for ECH, ALPN, VLESS decryption, mux, routing and
transport-specific controls.

### Built-in TLS and certificate names

With **Transport security** set to `tls`, the server accepts TLS 1.2 or later by
default. The client can send the server name in the TLS handshake (SNI). The
[built-in CA](@docs/almagest/tls) signs a certificate for that name.

If the client omits SNI, the server uses **Certificate name**. The server also
uses this name in exported TLS links. Clients can still request other names.
Limit each client's trust in the CA to the intended server name.

- If clients connect by IP address without SNI, set **Certificate name** to the
  IP address they verify.
- If clients connect by IP address but verify a DNS name, enter that DNS name in
  **Server name (SNI)** on each client.

In **ALPN**, list the application protocols that clients can negotiate during
the TLS handshake. Enter one protocol per line.

### Require Encrypted ClientHello

Encrypted ClientHello (ECH) hides the inner server name in the TLS handshake.
Enable ECH only if all clients support it. The listener then requires TLS 1.3
and a successful ECH handshake with an inner server name.

1. Store the base64 ECH Server Keys from
   [`xray tls ech`](https://xtls.github.io/en/config/transports/tls.html) in
   **Secrets**. Grant the server access to the secret.
1. Set **Transport security** to `tls` and select the secret in **ECH key
   secret**.
1. Give clients the public ECH config list and the inner DNS name. Exported
   share links include the public list.

If an external TLS endpoint terminates ECH, clear **ECH key secret**, set
**Transport security** to `none`, and use a private link for the decrypted
stream.

### External TLS

If clients cannot install your CA, use an external endpoint that accepts TLS
connections with a certificate the clients already trust. Set **Transport
security** to `none` on the VLESS node and connect **listen** to a private
Network from that endpoint. Restrict access to the decrypted listener to the TLS
endpoint.

To handle TLS in a separate Almagest node, connect **listen** to a
[TLS wrapper](@docs/node/almagest/TlsWrapper). The wrapper still uses Almagest's
built-in CA for incoming connections.

If **VLESS decryption** is `none`, anyone who can read traffic between the TLS
endpoint and the VLESS server can see the UUID and any unencrypted application
data. VLESS Encryption still leaves HTTP transport headers visible on this
connection.

When exporting, select **Endpoint security** `tls` and specify the public
address, external TLS server name and any required ALPN. Match the forwarder's
protocol to the node, for example `http/1.1` for WebSocket or `h2` for gRPC.
External termination cannot supply REALITY or the direct TLS connection required
by Vision without VLESS Encryption.

### REALITY

If clients use a REALITY public key, set **Transport security** to `reality`.
The key authenticates the server. Each user still needs a UUID.

1. Store the X25519 private key in unpadded base64url in **Secrets**. Grant this
   server access and select it in **REALITY private key secret**.
1. Set **REALITY handshake target (proxy Network)** to the host and port of a
   TLS 1.3 service reachable through **proxy**. The server connects to this
   target for each handshake.
1. Enter one DNS name per line in **REALITY server names** and one short ID per
   line in **REALITY short IDs**. Use up to eight bytes per ID, encoded as pairs
   of hexadecimal digits. Enter `""` to allow an empty ID. Any listed name can
   pair with any listed ID.
1. Export each user with **Endpoint security** set to `reality`. Choose the name
   and short ID if there are several. Leave a field blank to use its sole
   configured value, or enter `""` for the empty ID. The link carries the public
   key and any public signature verification key.

To rotate a short ID, add the new ID, update the clients, then remove the old
ID. Applying a changed list restarts the listener and closes open sessions. Use
UUID revocation to remove an individual user's access.

Almagest clients send version `1.8.4` in the REALITY handshake. To restrict
which versions the server accepts, set **Minimum REALITY client version** or
**Maximum REALITY client version**. Both limits include the specified version.
Use `major.minor.patch` with each number in the range 0–255. Leave a field empty
to omit that limit.

Use **Maximum clock difference (ms)** to limit how far the client clock can run
ahead of or behind the server clock. Set it to zero to disable the check.

For an additional certificate signature, generate a key pair with
`xray mldsa65`. Put the unpadded base64url **Seed** in Secrets, grant the node
access, and select it in **ML-DSA-65 seed secret**. Use a seed independent of
the X25519 key. The target must send a TLS certificate record large enough for
the additional 3309-byte signature. Revoking seed access stops the listener.
Clients use the public **Verify** value.

For gRPC over REALITY, use an HTTP/2 handshake target, set VLESS decryption to
`none`, and use empty user flows. For a client using the `//Tun` route, leave
the gRPC service name empty and set **HTTP host** to the address and port that
the Xray client dials. If the client sets an authority, use that value for
**HTTP host**. With the standard method names, the gRPC listener accepts both
`Tun` and `TunMulti`.

For XHTTP over REALITY, use HTTP/2. For UDP on raw REALITY with no HTTP header
and an empty flow, use `native` or `xudp`. Other REALITY profiles require `xudp`
on Almagest clients.

## Configure Vision and VLESS Encryption

### Vision flow

For each user who needs Vision, set **VLESS flow** to `xtls-rprx-vision` on the
server. Disable mux. For raw TCP without an HTTP header, use built-in TLS 1.3,
REALITY or VLESS Encryption. For HTTP transports, Vision requires VLESS
Encryption.

Vision clients must use `xudp` for UDP. Both client flow options match the same
server setting. On the client, `xtls-rprx-vision` blocks UDP to port 443 and
`xtls-rprx-vision-udp443` allows it. To block UDP to port 443 for all clients,
enforce the restriction on the outbound Network.

### Decryption keys and tickets

Leave **VLESS decryption** at `none` for ordinary TLS profiles. To enable VLESS
Encryption, set it to `mlkem768x25519plus.MODE.LIFETIME`, for example
`mlkem768x25519plus.native.0s`.

1. Choose a mode supported by both peers (`native`, `xorpub` or `random`).
1. Store an X25519 private key or an ML-KEM-768 seed in unpadded base64url in
   one secret. For multiple keys, separate them with dots. Grant this server
   access and select **VLESS decryption key secret**.
1. Export the user's link to supply the matching public keys in order. Manual
   clients use `mlkem768x25519plus.MODE.RTT.PUBLIC_KEY` with any further public
   keys separated by dots. Key changes close existing connections and clear
   server tickets.

Session tickets let clients resume a previous session. Choose a ticket lifetime
in seconds, up to 65,535 seconds.

- Use `0s` to disable tickets. Exported links select `1rtt` for a full handshake
  on each connection.
- Use a range such as `30-60s` to enable tickets. A single value such as `60s`
  selects a lifetime between half that value and the full value. For exactly 60
  seconds, use `60-60s`.

With tickets enabled, exported links select `0rtt` for resumption. Clients can
still use `1rtt` for every connection.

For TCP destinations with VLESS Encryption, use raw TCP, WebSocket, gRPC or
XHTTP. For UDP, use WebSocket or raw TCP without an HTTP header. With mux, only
`xray` on raw TCP without an HTTP header is supported. With Vision, Almagest
continues encrypting writes after Vision padding ends.

### Optional encryption padding

Each endpoint can choose its own padding. Omit padding blocks for the defaults.
Append blocks after the server lifetime, for example
`mlkem768x25519plus.random.60s.100-64-128`. On a client, put them between the
RTT and the first public key.

Use `percent-low-high` for each block. The percentage sets the chance that the
endpoint applies the block. Alternate lengths in bytes and delays in
milliseconds. Start and end with a length.

For example, `100-64-128.50-0-10.100-35-64` adds 64–127 bytes, then has a 50%
chance of a 0–9 ms delay. The last block adds 35–63 bytes.

- The upper bound is exclusive. To specify a fixed value, set both bounds to
  that value.
- The first block requires 100% and at least 35 bytes. Zero percent skips a
  later block.
- Use at most 19 characters per block. The sum of the upper bounds must not
  exceed 65,553 bytes for lengths or 1,000 ms for delays.

## Multiplexing and UDP

### Mux protocols and limits

Multiplexing (mux) lets several streams share one connection between the client
and server. This shared connection is called a carrier. Leave **Mux protocol**
at `none` unless clients need mux. To enable mux, clear **VLESS flow** on every
user row.

- For Xray Mux.Cool, select `xray`. Use raw TCP, WebSocket, gRPC or HTTP/2 XHTTP
  `stream-one`. With REALITY or VLESS Encryption, use raw TCP with **RAW header
  type** `none`. On Xray clients at revision `35805f9`, set
  `settings.multiplex.concurrency` above zero for TCP mux over XHTTP.
- For
  [sing-box multiplexing](https://sing-box.sagernet.org/en/docs/configuration/shared/multiplex/),
  select `h2mux`, `smux` or `yamux`. Select `sing-auto` to accept all three on
  one listener. Links exported in this mode leave mux off. Use raw TCP, TLS
  WebSocket or TLS gRPC. Enable **Sing-box mux padding** to require padded
  carriers. Otherwise the listener accepts both kinds.

Set the limits for all users of the listener combined.

- **Maximum mux connections** limits the number of carriers to 1–256. The
  default is 4. The server closes carriers that have no streams for one minute.
- **Maximum streams per mux connection** limits simultaneous streams on each
  carrier to 1–64. The default is 8.

Choose `yamux` if an application must stop sending data and still read a reply.
H2mux, smux and Xray close both directions together. With smux, a slow stream
can fill the shared receive buffer and stall other streams. With Xray, the
server closes only the stream whose receive queue fills. After a normal Xray
stream close, the destination has up to five seconds to accept pending data.

### UDP destinations

If users need UDP, select **Enable UDP**. Check that **proxy** and any UUID
routes allow the intended UDP destinations. Clients can use different encodings
on the same listener. The server reads the encoding from each authenticated
request.

- `native` sends traffic to one destination per stream.
- `xudp` can send datagrams to multiple destinations. Vision requires this
  encoding.
- `packetaddr` accepts IPv4 and IPv6 addresses. If a send fails for one
  destination, the client may still be able to reach other destinations on the
  same UDP association.

With `xudp` and `packetaddr`, replies include the source address and port. The
server drops replies that require an IPv6 zone or exceed the frame size.

With Xray mux and UDP enabled, one Mux.Cool carrier can carry both TCP streams
and UDP associations.

To share TCP and UDP on an Xray client, use the settings for its version.

- In the
  [Xray VLESS outbound](https://xtls.github.io/en/config/outbounds/vless.html),
  set `settings.multiplex.maxInnerConns` to a positive value and
  `settings.multiplex.xudpMaxInnerConns` to `0`.
- With the legacy `mux` object tested on Xray 26.11.9, set `mux.enabled` to
  `true`, `mux.concurrency` to a positive value, and `mux.xudpConcurrency` to
  `0`.

### Limits and XUDP recovery

For forward UDP traffic, the server uses **proxy** or the selected UUID route to
resolve names and send datagrams. It closes each UDP association after one
minute of inactivity.

The listener accepts up to 256 carriers. The limits for each carrier depend on
how the client sends UDP traffic.

- A dedicated XUDP carrier supports up to 16 associations. Dedicated XUDP
  clients that start with session ID zero count toward the listener's general
  connection limit.
- On a shared Xray Mux.Cool carrier, TCP streams and UDP associations count
  toward the same stream limit.
- With sing-box mux, **Enable UDP** allows UDP streams. Each stream counts
  toward the same limit as TCP. A stream can use one fixed destination or
  specify a destination per datagram.

XUDP recovery lets a client keep its UDP source port after a normal session end
or a carrier disconnect. Recovery applies only to forward traffic. The client
must supply a nonzero global ID and reconnect within one minute. Use the same
ID, user, listener and route. A second carrier cannot use the ID while the first
session is active.

Each listener supports up to 256 recoverable associations, including active
ones. Stopping the listener or replacing its route closes the associated
sockets.

If you load an older server profile, the server ignores **Packet encoding** and
removes the field when you save the profile.

## Stream transports

Keep `raw` with **RAW header type** `none` for a standard TCP listener. If
clients require a different **Stream transport**, match it on both ends. For
HTTP transports, set **HTTP host** to the host name the client sends. Include
the port if the client sends it. Set **HTTP path and query** for the route, or
**gRPC service name** for gRPC. Leave user flows empty unless you use VLESS
Encryption.

When matching an Xray client, see the
[Xray transport reference](https://xtls.github.io/en/config/transport.html) for
the fields in `streamSettings`.

### RAW HTTP headers

For clients with `headerType=http`, select `raw`, set **RAW header type** to
`http`, and leave each user's flow empty. Match the client's **HTTP host** and
**HTTP path and query**. To accept several paths, enter one per line in **RAW
HTTP paths**. This list replaces the single path. The server ignores case in
hostnames and compares paths after decoding them. If you specify a query string,
it must match the request exactly. A fallback listener requires **RAW header
type** `none`.

The server accepts request headers up to 8192 bytes. Leave **RAW HTTP method**
empty to accept any method, or specify the required method. The server checks
**RAW HTTP request headers** and sends **RAW HTTP response headers** with the
VLESS reply. Enter one `Name: value` per line. **RAW HTTP response status**
accepts 100–599. Zero selects the default `200`.

### WebSocket, gRPC and HTTP

For WebSocket (`ws`), use HTTP/1.1. To enable early data, set **Maximum
WebSocket early bytes** on both peers. Zero disables early data. The largest
supported limit is 16384 bytes. Set **Early data header name** to the peer's
header, or leave it empty to carry the bytes in the request path. The remaining
bytes use binary WebSocket frames.

For `grpc`, use HTTP/2. If the client sends a port in **HTTP host**, include it,
for example `vless.test:443` with sing-box 1.14.4. Use the same **gRPC service
name** on both ends. The listener matches the escaped RPC path.

- With a plain service name, the listener accepts both standard methods. The
  default mode `gun` uses `/SERVICE/Tun`. Select `multi` for
  `/SERVICE/TunMulti`.
- With an empty service name, the listener accepts `//Tun` and `//TunMulti`.
- For a custom method, enter the full path, for example `/graph/rpc/Batch`. For
  a paired Xray path such as `/graph/rpc/Pipe|Batch`, `gun` selects `Pipe` and
  `multi` selects `Batch`.

For `httpupgrade`, match the HTTP host and path. The same listener accepts the
keyed Xray handshake and the keyless sing-box handshake. Both carry raw bytes
after the HTTP upgrade. If a route has a query, the listener checks the request
against that query.

For sing-box `http`, also match **HTTP method** (default `PUT`). Built-in TLS
defaults to HTTP/2. External TLS defaults to HTTP/1.1. If the forwarder sends
HTTP/2 to this node, set **ALPN** to `h2`.

### XHTTP modes and limits

Select `xhttp` and match the client path and **XHTTP mode**. HTTP/2 is the
default. Use `auto` to accept the modes supported for the HTTP version. For
`packetaddr` over XHTTP use Almagest at both ends.

| Mode         | Requests to route to this listener                                              |
| ------------ | ------------------------------------------------------------------------------- |
| `stream-one` | One streaming POST carries both directions.                                     |
| `stream-up`  | A streaming upload and a download GET. This listener also accepts `stream-one`. |
| `packet-up`  | Numbered upload requests and a download GET.                                    |

For split modes, route both directions to the same node. Set **Download HTTP
host** and **Download HTTP path** when the GET uses a different route. An
Almagest client on `auto` selects `packet-up` for ordinary or external TLS. With
REALITY it selects `stream-one`, or `stream-up` with a separate download
endpoint.

In `packet-up` mode, the server accepts numbered uploads before the download GET
arrives. It acknowledges each upload when it queues the request and delivers
uploads in sequence. Uploads expire after 30 seconds without a matching GET.

- Set **Maximum bytes per POST** to the client's packet size limit. The default
  and maximum are both 1,000,000 bytes.
- Use **Maximum pending POSTs per session** to limit how many out-of-order
  requests can wait. The default is 30.

The listener accepts up to 256 carriers, 256 active HTTP requests and 256 split
sessions.

Set **XHTTP request layout (JSON)** to match the peer's upload method, session
and sequence fields, upload data placement, and padding. Use Xray's layout keys
from `extra`. The default upload method is POST and the default padding range is
100–1000 bytes. Select `packet-up` for GET uploads or to receive upload data in
headers or cookies.

Set **XHTTP download request layout (JSON)** if the download uses different
metadata or padding. Leave it empty to use the upload layout, or enter `{}` for
independent Xray defaults.

### XHTTP versions and reverse proxies

For XHTTP over HTTP/1.1, set **ALPN** to `http/1.1`. Use this for built-in TLS
or an HTTP/1.1 connection from a trusted reverse proxy. With a proxy that
terminates TLS, set **Transport security** to `none` on the node and enable
streaming of responses on the proxy. Use `packet-up` or `stream-up` with Xray
26.11.9. With HTTP/1.1, `auto` accepts both of these modes. A packet-up proxy
must forward the numbered uploads and the chunked download to the same node.

For XHTTP over HTTP/3, use built-in TLS and set **ALPN** to `h3`. The Network on
**listen** must support UDP. To use different HTTP versions in a split profile,
set **Download ALPN** to the version for GET requests (`http/1.1`, `h2`, or
`h3`). If one direction uses HTTP/3 and the other uses TCP, allow both TCP and
UDP on the same port. Both listeners share the same limits.

### V2Ray QUIC

Select `quic`, enable built-in TLS and connect **listen** to a Network that
supports UDP. The default ALPN is `h3`. Leave each user's VLESS flow empty and
use `none` for **VLESS decryption** and **Mux protocol**.

For sing-box, set `transport.type` to `quic` on the outbound. For native VLESS
UDP, select **Enable UDP** on this server and set `packet_encoding` to `""` on
the sing-box outbound. Each TCP connection or native UDP association uses its
own bidirectional stream on the shared QUIC connection.

For a V2Fly peer, match **QUIC packet security** (`none`, `aes-128-gcm`, or
`chacha20-poly1305`) and **QUIC packet header** (`none`, `srtp`, `utp`,
`wechat-video`, `dtls`, or `wireguard`). For either cipher, enter the peer's
**QUIC packet key**. The node configuration and exported share link include the
key. Leave these packet settings empty for sing-box.

### Xray mKCP

Use a trusted or separately protected route. Unseeded legacy packets can expose
the UUID and payload, and anyone who knows the seed can decode seeded legacy
traffic.

Select `kcp` and connect **listen** to a Network that supports UDP. Set
**Transport security**, VLESS decryption, and **Mux protocol** to `none`. Leave
each user's VLESS flow empty. Select **Enable UDP** to accept native UDP and
XUDP. Each TCP connection or UDP association uses its own mKCP stream. Shutdown
closes both directions of the stream.

Match the client's mKCP settings.

- For unseeded legacy packets, leave both mKCP fields empty.
- For one seeded `mkcp-legacy` mask, set **mKCP seed** to the client's
  `settings.value`.
- For multiple masks, paste the client's `finalmask.udp` array into **mKCP UDP
  masks (JSON)**. Keep the original order. The array overrides **mKCP seed**.

Legacy headers include `dns`, `dtls`, `srtp`, `utp`, `wechat`, and `wireguard`.
The `salamander` mask requires a password of at least four bytes. Put `xdns`
last and use TXT records for a delegated domain. Route queries for that domain
to this listener.

To export a share link, select `none` for **Endpoint security**. The node
configuration and the exported `fm` field include any seed or mask password.

## Route by UUID

If users need different access permissions, use separate listeners with separate
credentials and Networks. With UUID routing enabled, any authenticated forward
user can request any route value.

By default, the server checks the full UUID. If you enable **Xray UUID routing**
(`vlessRoute`), the third UUID group selects the route. For example, the
hexadecimal group `38b2` selects decimal route `14514`. The server checks the
other 14 bytes to identify the user and applies that user's permissions. It
rejects accounts that differ only in the third group.

1. In **VLESS route values** (`routes`), enter one decimal value per line. Use
   values from 0 to 65535.
1. Connect each **route N** port to the Network that can reach the intended
   destinations.

Unlisted values use **proxy**. A listed value requires a ready Network on its
route port. The node shows `waiting for route` until the connected Network is
ready.

Route selection applies to forward TCP, UDP and mux requests. To recover an XUDP
association, request the same route value. Reverse access still uses the user's
assigned bridge.

## Fallback routing

Use fallback rules to share a TLS listener with a website or another TCP
service. The service can receive decrypted traffic from unauthenticated clients,
including clients with unknown UUIDs. Choose a service suitable for those
clients. Use a trusted, isolated Network and avoid logging raw requests.

1. Use `raw` transport with built-in TLS. Set **RAW header type** and **VLESS
   decryption** to `none`. Fallback rules do not work with external TLS,
   REALITY, HTTP transports or VLESS Encryption. The REALITY handshake target is
   a separate setting.
1. Connect [fallback](@port/right/fallback) to the Network that can resolve the
   service name and reach the service.
1. Add up to 64 **Fallback rules**. Enter a fixed destination host and port for
   each rule. A port alone means `127.0.0.1:PORT` on the fallback Network. The
   server does not support Unix sockets.
1. For a default rule, leave SNI, ALPN and path empty. For a website, set the
   listener's **ALPN** to `http/1.1`. Add `h2` only if the service accepts
   HTTP/2.

The server keeps the previous valid configuration if an edit introduces
incompatible settings. If rules exist and the fallback Network is missing, the
listener stops. Removing or replacing that Network closes active sessions.

The server checks the VLESS request after the TLS handshake. An unknown version
or UUID sends the connection to fallback. For a known UUID, the server closes
the connection on a malformed request or a flow error. Only authenticated
requests can use **proxy**.

If the first byte specifies the VLESS version, the server waits for the UUID and
addon length, even across TLS records. If the client ends the stream or the
setup timeout expires before these fields arrive, the server closes the
connection.

The server selects a fallback rule in this order.

1. For SNI, it selects an exact name or the longest name contained in the
   requested name. Name and ALPN comparisons ignore case.
1. For the negotiated ALPN, each name group inherits missing paths from its
   empty ALPN group. Each named group then inherits missing paths from the same
   ALPN group under the empty name.
1. For an HTTP/1 path, the server checks only the first 64 bytes of the first
   application data block, as in Xray 25.3.6. It ignores the query string. It
   cannot match HTTP/2 paths or wait for the rest of a path split across blocks.

If several rules have identical match fields, the last row wins. If no rule
matches and there is no default, the server closes the connection.

Fallback sessions share the server's 256-connection limit and 10-second setup
timeout. The service can stop sending data while it continues to read the
upload.

Set **PROXY protocol version** to `1` or `2` only if the service accepts that
protocol. It adds the client's source and listener address before the
application bytes. The default `0` adds no header.

## Reverse proxy

To publish services behind a client, use this server as the portal. For example,
to let one user reach `web.private:8080` on a remote bridge, create two users
with distinct UUIDs.

1. Set **Reverse role** to `bridge` on the service host's user row. Apply the
   changes, export its link and import it on the host's
   [VLESS client](@docs/node/almagest/VlessClient). The link enables **Reverse
   bridge**. Connect the service or a
   [Port mapping](@docs/node/almagest/PortMapping) to the client's **Reverse**
   port and listen on `web.private:8080`.
1. Set **Reverse role** to `access` on the second row. Apply the changes and
   export the access link for the user who will request `web.private:8080`
   through their client's **Network**. Give each additional access user a
   separate UUID.

With multiple bridges, give each bridge a unique **Reverse tag** (`reverseTag`).
Set the same tag on each access row for that bridge. With one bridge, an empty
access tag selects that bridge. The tag is local to this server.

The access client connects through **listen**. The server uses the access UUID
to select the bridge. This lets two bridges serve the same address.

Disconnecting a bridge, removing its row, or revoking its credential closes its
active access streams. New requests to its tag fail until a bridge with that tag
connects. Other bridges continue to serve their access users. Users with an
empty role use **proxy** or the selected UUID route.

Choose a reverse profile for the listener.

- With VLESS decryption `none`, leave the flow empty on bridge and access rows.
  Use raw TCP with built-in TLS, external TLS, or REALITY. For REALITY, set
  **RAW header type** to `none`. Use bare TCP only on a trusted path. With
  built-in TLS, you can also use WebSocket, gRPC, or HTTP/2 XHTTP `stream-one`.
- With VLESS Encryption, use raw TCP and set **Transport security** and **RAW
  header type** to `none`. Each bridge or access row can use empty flow or
  `xtls-rprx-vision`. Match the flow on the corresponding client.

Each bridge connection supports up to 64 simultaneous service streams. TCP and
UDP share this limit. When the connection closes, its UDP associations also
close.

For a UDP service, configure all three nodes.

1. On the server, select **Enable UDP**.
1. On the bridge client, leave **Enable UDP** off. Connect a UDP service or a
   UDP Port mapping node to **Reverse**.
1. On the access client, turn on **Enable UDP** after you import the link. Links
   exported from access rows leave UDP off. For an empty flow, choose `native`,
   `xudp` or `packetaddr`. With REALITY, choose `native` or `xudp`. Vision
   requires `xudp`.

An Xray bridge can register with the same server by setting `reverse.tag` on its
VLESS outbound.

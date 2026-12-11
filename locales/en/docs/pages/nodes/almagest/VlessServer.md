# VLESS server

Connect [listen](@port/right/listen) to the Network that accepts clients.
Connect [proxy](@port/right/proxy) to the Network that reaches destinations. The
node publishes its bound address after the listener opens. By default, it
accepts VLESS version 0 TCP connections with decryption `none`.

In **Listen address**, use `0.0.0.0:8443`, `[::]:8443`, or `:8443` to select a
bind host from the **listen** Network's address hints. An omitted host uses the
IPv4 wildcard. With no suitable hint, the Network handles the wildcard itself.
Set the port to `0` to let the Network allocate an available port.

For clients with `headerType=http`, select `raw` and set **RAW header type** to
`http`. Set **HTTP host** and **HTTP path and query** to match the client's
request. The server compares the host without regard to case and compares the
decoded path. If you enter a query, it also checks the query as sent. The server
accepts headers up to 8192 bytes and sends an HTTP `200` header with the VLESS
reply. Use empty VLESS flow. A VLESS fallback listener uses the RAW header type
`none`.

To share a carrier, select **Mux protocol** on both peers. Select `xray` for
Xray Mux.Cool. For sing-box, select a specific protocol or select `sing-auto` to
accept `h2mux`, `smux`, and `yamux` on the same listener. Enable **Sing-box mux
padding** to require padded carriers. With padding off, the server accepts both
padded and unpadded carriers. Sing-box mux uses raw transport, TLS WebSocket, or
TLS gRPC. Set **HTTP host** to the authority the client sends. For the sing-box
1.14.4 gRPC client, include the port, for example `vless.test:443`. Xray mux
uses raw transport, raw with REALITY, WebSocket, gRPC, or HTTP/2 XHTTP
stream-one. On Xray clients at revision `35805f9`, set
`settings.multiplex.concurrency` to a positive value to enable TCP mux over
XHTTP. Use empty flow. To use VLESS Encryption with mux, select `xray` and raw
TCP with header type `none`. The default protocol is `none`. Set the maximum
number of mux connections (1 to 256, default 4) and streams per connection (1 to
64, default 8). An empty carrier closes after one minute. Yamux supports closing
the write side of a stream while reading the reply. H2mux, smux, and Xray
support a full stream close. Smux shares a receive buffer across streams. If one
stream fills the buffer, reads on the other streams can stall. If an Xray reader
falls behind and fills its receive queue, that stream closes. Other streams can
continue. After a clean Xray stream close, the server gives the destination up
to five seconds to accept pending data.

To accept datagrams, select **Enable UDP**. The server reads the encoding from
each authenticated request. One listener accepts `native` for one destination
per stream, `xudp` for addressed datagrams, and `packetaddr` for IPv4 and IPv6
destinations. A Vision user must use XUDP for UDP traffic. With Xray mux and UDP
enabled, one Mux.Cool carrier can relay both TCP streams and UDP associations.
Xray clients share the carrier when `mux.concurrency` is positive and
`mux.xudpConcurrency` is `0`. Dedicated XUDP clients that open with session ID
zero use the listener's general connection limit. With `packetaddr`, a send
failure for one destination can leave the association available for other
destinations. Replies in `xudp` and `packetaddr` carry the source address and
port. The server drops replies that need an IPv6 zone or exceed the frame size.
mKCP, HTTP/3, and V2Ray QUIC use UDP on **listen**. Other transports use TCP.
The server uses **proxy** for UDP traffic to destinations and for destination
lookups. The server closes idle packet associations after one minute. It accepts
up to 256 carrier connections, with up to 16 XUDP associations per carrier.

For clients that send a nonzero XUDP global ID, the server can retain the UDP
socket after a normal XUDP session end or carrier closure. Reconnect within one
minute with the same ID and authenticated user on the same listener route to
keep the source port. A second carrier cannot use an ID while the original
session is active. Each listener supports up to 256 recoverable associations,
including those with an active carrier. Stopping the listener or replacing its
route closes these sockets.

With `h2mux`, `smux`, `yamux`, or `sing-auto`, **Enable UDP** also accepts UDP
substreams. Each substream counts against the same stream limit as TCP.
Fixed-destination substreams use the address in the request. Addressed
substreams carry a destination per datagram and the source address and port on
each reply.

The server ignores **Packet encoding** in older server profiles and removes it
when it saves the profile.

Add one row per user under **Users**. Enter a display name and select a secret
containing a canonical UUID or a custom ID of 1 to 30 UTF-8 bytes. A custom ID
uses Xray's UUIDv5 mapping with the zero namespace. Case, spaces, and UTF-8
bytes must match exactly. Grant this node access to each secret. Unavailable,
invalid, or duplicate IDs disable the affected rows. Duplicate checks use the
mapped UUID: a custom ID and its mapped UUID cannot occupy separate rows. The
listener stops when no valid users remain. Forward credential changes close
current sessions before the new user table takes effect. Reverse credential
changes close the affected reverse sessions.

Enable **Xray UUID routing** (`vlessRoute`) to use the third UUID group as a
route value. In this mode, the server authenticates the other 14 bytes and
applies the permissions of the matched user. For example, the group `38b2`
selects decimal route `14514`. Any authenticated forward user can request any
route value. The server rejects accounts that differ only in this group. With
the option off, the server matches the full UUID.

Enter the decimal values in **VLESS route values** (`routes`), one per line.
Connect each **route N** port to the Network that reaches its destinations. An
unlisted value uses **proxy**. A listed value needs a ready Network on its route
port. The node shows `waiting for route` while a linked route Network is coming
up. This selection applies to TCP, UDP, and forward mux requests. XUDP recovery
also requires the same requested value. Reverse access continues to use its
authenticated bridge.

To generate a credential, apply a user row with an empty UUID selector, then
select **Generate UUID** on that row. If a save is interrupted, use the same
action to recover the pending UUID. To replace a credential, clear its selector
and apply the change first.

Select **Export share link** on a saved row to share that user's profile. Enter
the public server address and port that the client can reach. For external TLS,
supply the settings from the external endpoint. The share link uses the mapped
UUID for a custom ID and preserves the user's authentication identity. A link
exported for a bridge user selects bridge mode when imported by Almagest.
Connect the client's **Reverse** port to the services it will publish.

When you copy a server, the copy keeps its user rows and security mode. Select
UUID secrets and any required private key on the pasted server.

Built-in TLS uses the engine's local CA to issue a certificate for the client's
SNI, or the fallback certificate name if the client omits SNI. Both the default
listen host and the default fallback name are `127.0.0.1`. For a client that
connects by IP without SNI, set the fallback name to that IP address. Give
external clients the CA's public certificate. Set ALPN to match the client.
Listener TLS applies only to the connection from the client.

A TLS endpoint can terminate ECH and forward the decrypted stream to this node.
Set **Transport security** to `none` and use a private link to that endpoint.

For Vision, select `xtls-rprx-vision` in the user row. Each client must send the
flow from its own row. On raw TCP, Vision requires built-in TLS 1.3 or VLESS
Encryption. On an HTTP transport, Vision requires VLESS Encryption.

For REALITY, select `reality` in **Transport security**. Enter one DNS name per
line in **REALITY server names** and one short ID per line in **REALITY short
IDs**. A client can use any listed name with any listed ID. Enter up to eight
hexadecimal bytes per ID. Enter `""` to allow the empty ID. Saved profiles with
a single name or ID still work. To rotate an ID, add the new ID, update the
clients, then remove the old ID. Applying a changed list restarts the listener
and closes open sessions.

Select a secret that holds the X25519 private key in unpadded base64url. Grant
this node access. Set **REALITY handshake target** to a TLS 1.3 service
reachable through **proxy**. The server connects to this target for each
handshake.

For gRPC over REALITY, use an HTTP/2 handshake target, set VLESS decryption to
`none`, and use empty user flows. Almagest completes REALITY before it reads the
HTTP/2 preface. For the published Xray example, leave the gRPC service name
empty and set **HTTP host** to the address and port that the Xray client dials.
If the client sets an authority, use that value for **HTTP host**. With the
standard method names, the gRPC listener accepts both `Tun` and `TunMulti`.

Set **Minimum REALITY client version** and **Maximum REALITY client version** to
limit the accepted handshake versions. The bounds are inclusive. Each component
of `major.minor.patch` is 0 to 255. Leave either bound empty to omit it.
**Maximum clock difference (ms)** applies to clocks ahead of or behind the
server. Zero disables this check. Almagest clients send version `1.8.4`.

For an additional certificate signature, generate a key pair with
`xray mldsa65`. Put the unpadded base64url **Seed** in Secrets, grant the node
access, and select it in **ML-DSA-65 seed secret**. Use a seed independent of
the X25519 key. The target must send a TLS certificate record large enough for
the additional 3309-byte signature. Revoking seed access stops the listener.
Clients use the public **Verify** value.

To export a user from a listener with multiple choices, select **REALITY** in
the export dialog and enter the name and short ID for that client. Enter `""` to
select the empty ID. Leave a field blank to use its only configured value. The
link includes the verification key when signing is enabled.

Enable UDP to accept native UDP and XUDP on a raw REALITY stream with empty
flow. Vision users use XUDP. Use the server user flow `xtls-rprx-vision` for
both Vision client flows. The client controls whether it sends datagrams to UDP
port 443.

To terminate TLS elsewhere, set **Transport security** to `none` and connect
**listen** to a [TLS wrapper](@docs/node/almagest/TlsWrapper), or use a trusted
private link from an external TLS endpoint. With VLESS decryption set to `none`,
this link carries the UUID and payload in cleartext. External termination cannot
support features that need direct TLS access, such as REALITY and Vision with
decryption set to `none`. See the
[VLESS client example setup](@docs/node/almagest/VlessClient).

## Xray mKCP

Select `kcp` and connect **listen** to a Network that supports UDP. Set **mKCP
seed** to the exact `settings.value` in the peer's `mkcp-legacy` UDP mask. Use
the transport defaults. Set **Transport security** to `none`, leave each user's
VLESS flow empty, and set VLESS decryption and **Mux protocol** to `none`.
Select **Enable UDP** to accept native UDP and XUDP. Each TCP connection or UDP
association uses its own mKCP stream. mKCP shutdown closes both directions of
the stream. Use this profile on a trusted route. Anyone who knows the seed can
decode the mKCP traffic.

To export a user's share link, select **Plain stream** for endpoint security.
The node config stores the seed and the exported link includes it in `fm`.

## V2Ray QUIC

Set `transport.type` to `quic` on the sing-box peer. On this node, select
**quic**, enable built-in TLS, and connect **listen** to a Network that supports
UDP. The default ALPN is `h3`. Leave each user's VLESS flow empty and use `none`
for VLESS decryption and TCP mux. Select **Enable UDP** for UDP destinations. On
sing-box, set `packet_encoding` to `""` for native VLESS UDP. Each TCP
connection or native UDP association uses its own bidirectional stream on the
shared QUIC connection.

## HTTP transports and VLESS Encryption

For WebSocket early data, set **Maximum WebSocket early bytes** on both peers.
Zero disables early data. The largest supported limit is 16384 bytes. Set
**Early data header name** to the peer's header, or leave it empty to carry the
bytes in the request path. The remaining bytes use binary WebSocket frames.

The gRPC mode `gun` uses `/SERVICE/Tun` by default. Select `multi` for
`/SERVICE/TunMulti`. To use a custom method, enter the full path in **gRPC
service name**, for example `/graph/rpc/Batch`. If you copy a paired Xray path
such as `/graph/rpc/Pipe|Batch`, `gun` selects `Pipe` and `multi` selects
`Batch`. An empty service name accepts `//Tun` or `//TunMulti`. Use the same
service name on both peers. The listener matches the escaped RPC path.

For `httpupgrade`, match the HTTP host and path. The same listener accepts the
keyed Xray handshake and the keyless sing-box handshake. Both carry raw bytes
after the HTTP upgrade. If a route has a query, the listener checks the request
against that query. For sing-box `http`, also match **HTTP method** (default
`PUT`). Built-in TLS defaults to HTTP/2. External TLS defaults to HTTP/1.1. If
the forwarder sends HTTP/2 to this node, set **ALPN** to `h2`.

Match the client's **Stream transport** and **HTTP host**. For WebSocket, set
the request path. For gRPC, set the service name. For XHTTP, match the client
mode and path, or select `auto` to accept the modes for the HTTP version. XHTTP
supports built-in TLS and REALITY on the listener. With decryption set to
`none`, use empty user flows. For UDP destinations, enable UDP on both peers.
For XHTTP with `packetaddr`, use Almagest at both ends. The server completes
TLS, checks the HTTP request, then authenticates VLESS on that stream. For XHTTP
`stream-up` or `packet-up`, route the upload requests and the download GET to
the same node. Set **Download HTTP host** and **Download HTTP path** when the
GET uses a different route. A `stream-up` listener also accepts `stream-one`.
The listener acknowledges numbered uploads when it queues them, including
uploads that arrive before the GET, and delivers them in sequence. Set **Maximum
bytes per POST** to the peer's packet size limit (up to 1,000,000 bytes, also
the default). Uploads without a matching GET expire after 30 seconds. Set
**Maximum pending POSTs per session** to bound the queue for out-of-order
requests (default 30). The listener accepts up to 256 carriers, 256 active HTTP
requests, and 256 split sessions.

Set **XHTTP request layout (JSON)** to match the peer's upload method, session
and sequence fields, upload data placement, and padding. Use Xray's layout keys
from `extra`. The default upload method is POST and the default padding range is
100–1000 bytes. Select `packet-up` for GET uploads or to receive upload data in
headers or cookies. Set **XHTTP download request layout (JSON)** if the download
uses different metadata or padding. Leave it empty to use the upload layout, or
enter `{}` for independent Xray defaults.

For XHTTP over HTTP/1.1, set **ALPN** to `http/1.1`. Use this setting for a
direct cleartext connection, built-in TLS, or an HTTP/1.1 connection from a
reverse proxy. With a proxy that terminates TLS, set **Transport security** to
`none` on the node and enable streaming of responses on the proxy. Use
`packet-up` or `stream-up` with Xray 26.11.9. With HTTP/1.1, `auto` accepts both
of these modes. A packet-up proxy must forward the numbered uploads and the
chunked download to the same node.

For XHTTP over HTTP/3, use built-in TLS and set **ALPN** to `h3`. The **listen**
network must support UDP. To use different HTTP versions in a split profile, set
**Download ALPN** to the version for GET requests (`http/1.1`, `h2`, or `h3`).
When one leg uses HTTP/3 and the other uses TCP, the server listens on the same
port over TCP and UDP and shares the limits across both listeners.

VLESS Encryption supports TCP destinations over raw TCP, WebSocket, gRPC, or
XHTTP. To accept UDP destinations, use WebSocket or raw TCP without an HTTP
header and select **Enable UDP**. The tested Xray profiles use empty flow,
`native` encryption mode, and a `0s` ticket lifetime. The listener identifies
native UDP and XUDP from the authenticated request.

For TCP destinations, leave the flow empty or select `xtls-rprx-vision` on both
endpoints. Almagest ends Vision padding inside the protected carrier and keeps
encrypting its writes. A compatible Vision peer can use direct transfer in its
own direction. Set **VLESS decryption** to `mlkem768x25519plus.MODE.LIFETIME`.
Both endpoints must use the same mode (`native`, `xorpub`, or `random`). Each
key can be an X25519 private key or an ML-KEM-768 seed in unpadded base64url.
Store the key or dot-separated sequence in one secret. Grant the node access and
select it in **VLESS decryption key secret**. Give the client the corresponding
public keys in the same order. A key change closes existing connections and
clears server tickets.

Use `0s` to disable tickets. Set a lifetime range in seconds, for example
`30-60s`, to allow session resumption. The maximum is 65535 seconds. A single
positive value such as `60s` selects a lifetime between half that value and the
specified limit. Use `60-60s` for exactly 60 seconds.

To set server padding, append padding blocks to the lifetime, for example
`mlkem768x25519plus.random.60s.100-64-128`. Use the same padding syntax and
bounds as the [client](@docs/node/almagest/VlessClient). Each endpoint selects
its own padding. Set decryption to `none` for ordinary VLESS.

## Fallback routing

To share the TLS listener with a website or another TCP service, connect
[fallback](@port/right/fallback) to the Network that reaches that service. Add
**Fallback rules** with a fixed destination host and port. A port alone means
`127.0.0.1:PORT` on the fallback Network. The node resolves and dials the
service through **fallback**. It accepts up to 64 rules. Unix sockets are not
supported.

Use raw transport, built-in TLS, and decryption `none`. Fallback is separate
from the REALITY handshake target. External TLS, REALITY, HTTP transports, and
VLESS Encryption cannot use these rules. An incompatible edit keeps the previous
valid configuration. A missing fallback Network stops the listener while rules
are configured. Removing or replacing this Network closes active sessions.

Leave the SNI, ALPN, and path matches empty for a default rule. More specific
rules select a TLS SNI name, a negotiated ALPN, and an HTTP/1 path, in that
order. SNI selects an exact name or the longest contained name. Name and ALPN
matches ignore case. Within each name, an ALPN group inherits missing paths from
the empty ALPN group. Then each named group inherits missing paths from the same
ALPN group under the empty name. The last row wins when match fields are
identical. With no matching rule or default, the connection closes.

Path matching reads only the first application block and checks at most its
first 64 bytes, as in Xray 25.3.6. It removes the query string. It does not
parse HTTP/2 paths or wait for a request path split across blocks. Set listener
ALPN to `http/1.1` for a website, or add `h2` when the fallback service accepts
HTTP/2.

After TLS, traffic that starts with the VLESS version byte is read through the
UUID and addon length, even when that prefix spans multiple TLS records. An
incomplete prefix closes at EOF or at the setup timeout. An unrecognized version
or unknown UUID goes to fallback. Use a trusted fallback service because it
receives all application bytes. For a known UUID, malformed requests and flow
errors close the connection. Only authenticated requests can use **proxy**. Each
fallback uses the destination in the selected rule. Fallback sessions share the
server's 256-connection limit and setup timeout. A service can close its write
side while it continues to read the upload.

Set **PROXY protocol version** to `1` or `2` only if the service accepts that
protocol. It adds the client's source and listener address before the
application bytes. The default `0` adds no header.

The Docker compatibility case compares these rules, malformed input, and unknown
UUIDs with Xray 25.3.6. It also uses an authenticated Xray client on the same
listener and checks a fallback destination that is reachable only through the
graph.

## Reverse proxy

Set **Reverse role** to `bridge` on each row with a UUID for a client that hosts
services. Set the role to `access` on each row that can use a bridge. Give each
access user its own UUID.

With multiple bridges, give each bridge a unique **Reverse tag** (`reverseTag`).
Set the same tag on each access row for that bridge. With one bridge, an empty
access tag selects that bridge. The tag is local to this server.

An access user sends an ordinary VLESS TCP request to the service address
through **listen**. The authenticated access UUID selects the bridge, so two
bridges can serve the same address. Disconnecting a bridge, removing its row, or
revoking its credential closes its active access streams. New requests to its
tag fail until a bridge with that tag connects. Other bridges continue to serve
their access users. Users with an empty role use **proxy**.

Use raw TCP, empty flow, and decryption `none` for the reverse profile. Each
carrier supports up to 64 TCP service streams. An Xray bridge can register with
the same server by setting `reverse.tag` on its VLESS outbound.

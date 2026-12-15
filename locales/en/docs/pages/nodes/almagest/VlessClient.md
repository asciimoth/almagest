# VLESS client

Connect applications to [Network](@port/left/Network). Connect
[out](@port/right/out) to a Network that can dial the server address. The client
sends the requested destination hostname to the server for resolution. The
default profile uses VLESS version 0 over raw TCP with built-in TLS and VLESS
encryption `none`. Turn on **Show advanced options** to configure mux, flow,
encryption, and transport options.

Select a secret that contains a UUID in the standard 36-character form or a
custom ID of 1 to 30 UTF-8 bytes. A custom ID uses Xray's UUIDv5 mapping with
the zero namespace. The custom ID and its mapped UUID authenticate as the same
user. Case, spaces, and UTF-8 bytes in a custom ID must match exactly. Grant
this node access in Secrets. Revoking the secret closes its connections.

## Multiplexing and UDP

To share a carrier, select **Mux protocol** on both peers. Select `xray` for
Xray Mux.Cool or `h2mux`, `smux`, or `yamux` for sing-box. Enable **Sing-box mux
padding** to send padded carriers. Sing-box mux uses raw transport, TLS
WebSocket, or TLS gRPC. Xray mux uses raw transport, raw with REALITY,
WebSocket, gRPC, or HTTP/2 XHTTP stream-one. For XHTTP, use an Xray server built
from revision `35805f9` or a later revision that supports TCP mux. Use empty
flow. To use VLESS Encryption with mux, select `xray` and raw TCP with header
type `none`. The default protocol is `none`. Set the maximum number of mux
connections (1 to 256, default 4) and streams per connection (1 to 64, default
8). An empty carrier closes after one minute. Yamux supports closing the write
side of a stream while reading the reply. H2mux, smux, and Xray support a full
stream close. Smux shares a receive buffer across streams. If one stream fills
the buffer, reads on the other streams can stall. If an Xray reader falls behind
and fills its receive queue, that stream closes. Other streams can continue.

Select **Enable UDP** to send datagrams. With `h2mux`, `smux`, or `yamux`, UDP
substreams share the carrier pool and stream limits with TCP. A connected UDP
socket uses one destination. An unconnected packet socket carries the
destination of each datagram and the source of each reply. The **Packet
encoding** setting is inactive with these mux protocols.

For UDP on a separate VLESS stream, choose a **Packet encoding** that the server
supports. The default encoding, `native`, uses one destination per stream.
Select `xudp` for several destinations or `packetaddr` for peers that use
addressed packets with IPv4 or IPv6 destinations. For `packetaddr`, supply an IP
address without a zone. A `packetaddr` frame can carry up to 65,528 payload
bytes for IPv4 or 65,516 for IPv6.

Each XUDP socket has its own nonzero global ID. If the carrier drops, the client
waits for the next datagram from the application before opening a replacement
with the same ID. It does not resend a failed write. An Almagest server can
preserve the source port for forward traffic if the replacement arrives within
one minute on the same route with the same user.

The transport selects the connection to the server. mKCP, HTTP/3, and V2Ray QUIC
use UDP on **out**. Other transports use TCP.

## RAW HTTP headers

For an Xray profile with `headerType=http`, select `raw`, set **RAW header
type** to `http`, and leave the flow empty. Match the peer's **HTTP host** and
**HTTP path and query**. To choose a path at random for each connection, enter
one per line in **RAW HTTP paths**. This list replaces the single path.

By default the client sends `GET` before the VLESS request and expects HTTP
`200` before the reply. Use **RAW HTTP method** and **RAW HTTP response status**
to match other values. The client sends **RAW HTTP request headers** and checks
**RAW HTTP response headers**. Enter one `Name: value` per line.

## Share links

Select **Import share link** and enter a `vless://` URI. Leave the external
address empty to use the link's TLS settings on this node. If a configured TLS
wrapper or forwarder handles TLS, enter its dial address. Select **Preview** and
check the endpoint, label, flow, transport, and security settings. Select
**Apply to this client** to replace its profile and store the UUID in Secrets.

Share-link import accepts either ID form. Export uses the mapped UUID, as
specified by the Xray share-link standard. Turn on **Show advanced options** and
select **Export share link** to show the URI with its UUID. For external TLS,
enter the public endpoint, its server name, and any required ALPN.

Use the following query fields to share additional Almagest client settings.

- `udpEnabled` and `packetEncoding` select UDP and its encoding. Specifying an
  encoding enables UDP unless the link explicitly sets `udpEnabled=false`.
- `muxProtocol`, `muxMaxConnections`, `muxMaxStreams`, and `muxPadding`
  configure multiplexing. `reverseEnabled=true` selects bridge mode.
- `requestHeaders` carries WebSocket, HTTPUpgrade, or V2Ray HTTP headers. For
  RAW HTTP, use `rawHttpMethod`, `rawHttpPaths`, `rawHttpRequestHeaders`,
  `rawHttpResponseHeaders`, and `rawHttpStatus`. Encode header and path lists
  with a newline between entries before URL-escaping them. Preview shows when
  headers are configured. The exported link includes their values.

These fields extend the
[Xray share-link proposal](https://github.com/XTLS/Xray-core/discussions/716).
Import rejects the gRPC `guna` codec. Configure graph connections and named TLS
policies in the receiving workspace. Export fails if the client uses a named
**TLS verification policy** or an independent XHTTP download uses a named
**Download TLS policy**.

## Transport security

Built-in TLS is enabled by default. Select a TLS verification policy. Set
**Server name (SNI)** if the certificate name differs from the server address.
Set **ALPN** if the peer requires a specific application protocol.

Encrypted ClientHello (ECH) requires built-in TLS 1.3 and a policy that verifies
the peer certificate. Use the inner DNS name for **Server name (SNI)**. If you
set a certificate verification name, it must match that inner name. ECH uses Go
TLS regardless of the selected fingerprint.

For ECH discovery, enter `bootstrap-dns` in **ECH config list** and connect
[Bootstrap DNS](@port/right/Bootstrap%20DNS) to a provider that answers `HTTPS`
records, such as [DNS client](@docs/node/almagest/DnsClient). The lookup uses
the TLS server name. Enter `config.example+bootstrap-dns` to look up another
name. The VLESS connection still goes through **out**. Make the DNS provider
reachable before this VLESS client connects, and use an encrypted resolver
transport such as DoH to protect the lookup name in transit.

The client waits for the DNS link to be ready and allows up to five seconds for
an ECH lookup. A failed lookup or an answer without a usable ECH config fails
the connection attempt. You can connect
[DNS fallback](@docs/node/almagest/DnsFallback) to retry DNS failures with
another provider within that time. For split XHTTP, select **Download security**
`tls` to give **Download ECH config list** its own discovery mode and lookup
name. An empty download setting inherits the upload setting.

The ECH setting also accepts a static base64 ECHConfigList or an explicit
`udp://`, `https://`, or `h2c://` resolver URL. An explicit resolver URL sends
queries through **out**, and can also use the `name+` prefix. Share links can
carry a static list, a resolver URL, or `bootstrap-dns` with an optional lookup
name. For a link that selects `bootstrap-dns`, connect the receiving node's
**Bootstrap DNS** port.

An ordinary TLS link uses a Chrome ClientHello on TCP when `fp` is omitted. Use
`fp=unsafe` to select the native Go TLS ClientHello. Existing node settings with
an empty **TLS client fingerprint** also use Go TLS. QUIC uses its own TLS
handshake. The TLS fingerprint aliases include `chrome`, `firefox`, `safari`,
`ios`, `android`, `edge`, `360`, and `qq`.

The `pcs` field lists SHA-256 fingerprints of the leaf or a CA certificate sent
by the peer. The `vcn` field lists certificate names to try. Both fields accept
comma-separated values. The client sends the configured SNI and verifies the
requested names separately. When a link specifies both fields, the certificate
must satisfy both checks. An explicit pin can establish trust in a private peer
with the default TLS policy. The daemon still applies its protected revocation
and distrust settings. If you select a named workspace policy, the policy must
also authorize the certificate. Use built-in TLS for a link with certificate
checks.

## Vision and REALITY

For Vision, set **VLESS flow** to `xtls-rprx-vision` and select the same flow on
the server user. On raw TCP, Vision requires built-in TLS 1.3 or VLESS
Encryption. On an HTTP transport, Vision requires VLESS Encryption.

For REALITY, select `reality` in **Transport security**. Enter the server's DNS
name, X25519 public key (unpadded base64url), and short ID. Select a client
fingerprint: `chrome120` (default), `chrome133`, `edge85`, `firefox120`,
`ios14`, or `safari16`. The public key verifies the server. The UUID secret
authenticates the VLESS user. The client retains a link's `spx` fallback path
for export. It closes the connection if REALITY authentication fails.

Choose one DNS name and one short ID from the server's lists. The short ID
accepts zero to eight bytes in hexadecimal. Almagest sends handshake version
`1.8.4` and the current Unix time in whole seconds. The server's version range
must include `1.8.4`.

For gRPC over REALITY, use empty flow and set VLESS encryption to `none`.
Almagest starts HTTP/2 after the REALITY handshake, as Xray does. Leave the
service name empty to use the published Xray example's `//Tun` route. For Xray
26.11.9, select `chrome133` to offer the required X25519/ML-KEM key share. A
gRPC REALITY link with `fp=chrome` selects `chrome133` by default. Adding
`support-x25519mlkem768=false` selects `chrome120`. A link with no explicit
authority uses the peer address and port as its HTTP host.

If the server signs with ML-DSA-65, enter its public **Verify** value in
**ML-DSA-65 verification key**. The client then requires both X25519
authentication and a valid signature over this handshake before it sends the
VLESS credential. A share link carries this public key in `pqv`. For an
independent REALITY download connection, use **Download ML-DSA-65 verification
key**.

For UDP destinations, select **Enable UDP**. On a raw REALITY stream with empty
flow, select `native` for one destination per stream or `xudp` for addressed
datagrams. In the tested Xray profile, ports 53 and 443 use native UDP and port
20660 uses XUDP. Select `xudp` for Vision or for UDP over other REALITY
transports. The client flow `xtls-rprx-vision` blocks datagrams to destination
port 443. Select `xtls-rprx-vision-udp443` to allow them. Both client flows use
`xtls-rprx-vision` on the server user.

## External TLS

To use external TLS, set **Transport security** to `none` and connect **out** to
a [TLS wrapper](@docs/node/almagest/TlsWrapper) that dials the server. With
VLESS encryption set to `none`, this link carries the UUID and payload in
cleartext. Use a bare stream only on an explicitly trusted path. External TLS
cannot support features that need direct access to the TLS connection, such as
REALITY and Vision with encryption set to `none`.

## Examples

Restore either VLESS example from **Snapshots → Examples**, then send a request
from **HTTP Client**. Each example includes a demo UUID in its database. Only
**VLESS Client** and **VLESS Server** can read it.

## Xray mKCP

Select `kcp` and connect **out** to a Network that supports UDP. Set **Transport
security**, VLESS encryption, and **Mux protocol** to `none`. Leave the VLESS
flow empty. For UDP destinations, select **Enable UDP** and choose `native` or
`xudp`. Each TCP connection or UDP association uses its own mKCP stream.
Shutdown closes both directions of the stream.

For one seeded `mkcp-legacy` mask, set **mKCP seed** to the peer's
`settings.value`. Leave both mKCP fields empty for unseeded legacy packets. To
use a mask stack, paste the peer's `finalmask.udp` array into **mKCP UDP masks
(JSON)** in the same order. The array overrides **mKCP seed**. Legacy headers
include `dns`, `dtls`, `srtp`, `utp`, `wechat`, and `wireguard`. The
`salamander` mask requires a password of at least four bytes. Put `xdns` last
and use TXT records for a delegated domain. The client reaches one UDP resolver
through **out**. If the mask omits the resolver, the client uses **Server
address**.

For `type=kcp` links, use `fm` with a nonempty `udp` array or use the legacy
`seed` and `headerType` fields. For unseeded legacy packets without a header,
use `headerType=none` and omit `seed`. Links may specify the mKCP defaults
`mtu=1350` and `tti=50`.

To export a share link, select `none` for **Endpoint security**. The node
configuration and the exported `fm` field include any seed or mask password. Use
a trusted route. Unseeded legacy packets can expose the UUID and payload, and
anyone who knows the seed can decode seeded legacy traffic.

## V2Ray QUIC

Set `transport.type` to `quic` on the sing-box inbound. On this node, select
`quic`, enable built-in TLS, and connect **out** to a Network that supports UDP.
The TLS policy must permit TLS 1.3. The default ALPN is `h3`. Leave the VLESS
flow empty and use `none` for VLESS encryption and **Mux protocol**. For UDP
destinations, enable UDP and select `native` on this client. Each TCP connection
or native UDP association uses its own bidirectional stream on the shared QUIC
connection.

For a V2Fly peer, match **QUIC packet security** (`none`, `aes-128-gcm`, or
`chacha20-poly1305`) and **QUIC packet header** (`none`, `srtp`, `utp`,
`wechat-video`, `dtls`, or `wireguard`). For either cipher, enter the peer's
**QUIC packet key**. The node configuration and exported share link include the
key. Leave these packet settings empty for sing-box.

## HTTP transports and VLESS Encryption

For WebSocket early data, set **Maximum WebSocket early bytes** on both peers.
Zero disables early data. The largest supported limit is 16384 bytes. Set
**Early data header name** to the peer's header, or leave it empty to carry the
bytes in the request path. The remaining bytes use binary WebSocket frames. In
share links with a positive `ed`, set `eh=` to put early bytes in the path.
Omitting `eh` uses `Sec-WebSocket-Protocol`.

The gRPC mode `gun` uses `/SERVICE/Tun` by default. Select `multi` for
`/SERVICE/TunMulti`. An Almagest listener accepts both standard methods for the
configured service. An empty service name uses `//Tun` or `//TunMulti`. The
client escapes a service name as one path segment. For custom methods, enter a
full path in **gRPC service name**. Use `/graph/rpc/Batch|BatchMulti` to give
each mode its own method, or `/graph/rpc/Batch` and match the mode on both
peers.

For `httpupgrade`, match the HTTP host and path. For sing-box `http`, also match
**HTTP method** (default `PUT`). Built-in TLS defaults to HTTP/2. External TLS
defaults to HTTP/1.1. For an external HTTP/2 forwarder, select ALPN `h2`. For
WebSocket, HTTPUpgrade, and V2Ray HTTP, enter one `Name: value` per line in
**HTTP request headers**. Enter an escaped path and optional query in **HTTP
path and query**. For example, `/graph%2Fv1?route=primary` preserves the escaped
slash and the query on the request. A WebSocket share link reserves `ed` in the
path query for early data.

Select the same **Stream transport** on both nodes. With encryption set to
`none`, use an empty flow. For UDP destinations, enable UDP on both peers. For
XHTTP with `packetaddr`, use Almagest at both ends. The client first connects
through **out**, completes TLS, then opens the HTTP stream and sends the VLESS
request. The HTTP host can differ from the dial address and certificate name.

| Transport | Peer settings                                                         |
| --------- | --------------------------------------------------------------------- |
| `ws`      | Match the host and path. Use HTTP/1.1 with binary WebSocket messages. |
| `grpc`    | Match the HTTP authority and service name. Use HTTP/2.                |
| `xhttp`   | Match the host, path, mode, and HTTP version.                         |

A manually configured XHTTP profile defaults to HTTP/2. Set **ALPN** to
`http/1.1` for an HTTP/1.1 peer. A cleartext XHTTP share link without `alpn`
imports as HTTP/1.1. Include `alpn=h2` in the link for cleartext HTTP/2.

With an HTTP/1.1 Xray 26.11.9 `stream-up` server, set `scStreamUpServerSecs` to
`-1` if you want to disable upload-response keepalives. Almagest also supports
direct HTTP/1.1 `stream-one` connections with cleartext or ordinary TLS.

For HTTP/3, set **ALPN** to `h3` and use built-in TLS. The **out** network must
support UDP to the peer. For a split profile, set **Download ALPN** to
`http/1.1`, `h2`, or `h3` to select the version for GET requests. Leave it empty
to use the upload version with inherited security, or HTTP/2 with independent
download security. An imported Xray link with separate cleartext download
settings uses HTTP/1.1 for the download. Almagest links can select cleartext
HTTP/2 with `"alpn":"h2"` in `extra.downloadSettings`.

For XHTTP, `stream-one` uses one request for both directions. In `stream-up`,
one request carries the upload and a GET carries the download. In `packet-up`,
numbered requests carry the upload. Packet-up has no upload half-close signal.
It sends one upload request at a time. **Maximum bytes per POST** and **Minimum
POST interval (ms)** map to Xray's `scMaxEachPostBytes` and
`scMinPostsIntervalMs`. Zero selects the defaults of 1,000,000 bytes and 30 ms.
The client can send smaller uploads.

**XHTTP request layout (JSON)** accepts Xray's layout keys from `extra`. For
example, `{"sessionIDPlacement":"header","xPaddingBytes":"211-229"}` sends the
session ID in `X-Session` and sets the padding range. The default upload method
is POST and the default padding range is 100–1000 bytes. Select `packet-up` for
GET uploads or to put upload data in headers or cookies. The client sends up to
4 KiB of payload per request with these two data placements.

Use `auto` to select the Xray mode. The client uses `packet-up` for ordinary TLS
and external TLS. With built-in REALITY it uses `stream-one`, or `stream-up`
when a download endpoint is configured. An XHTTP share link without a mode
selects `auto`.

Set **Download address** to route GET requests through a separate graph
connection. **Download HTTP host** and **Download HTTP path** override its HTTP
route. A download host, path, ALPN, security mode, or request layout without a
download address opens a separate connection to the upload address. Send both
routes to the same XHTTP session handler. Leave **XHTTP download request layout
(JSON)** empty to use the upload layout. Enter `{}` to use independent Xray
defaults. Saved split profiles inherit the upload security. To select
independent settings, set **Download security** to `tls`, `reality`, or `none`.
For TLS, select the certificate name and local TLS policy. You can also specify
certificate SHA-256 fingerprints or verification names as comma-separated lists.
For REALITY, set the server name, public key, short ID, and fingerprint. Share
links store the remote settings in `extra.downloadSettings`. A separate download
in a TLS or REALITY share link must state its security mode. The local TLS
policy must trust the certificate chain even when a share link includes a pin.
Local TLS policy names belong to the workspace. A missing named policy prevents
the client from opening the tunnel.

The XHTTP connection pool belongs to the current graph route and security
configuration. Set `maxConcurrency` for concurrent sessions per connection or
`maxConnections` for the pool size. Set `cMaxReuseTimes` for total session uses,
`hMaxRequestTimes` for HTTP requests per carrier, and `hMaxReusableSecs` for its
reuse lifetime in seconds. Each accepts an integer or an inclusive range such as
`2-4`. Set `hKeepAlivePeriod` in seconds. Zero uses 45 seconds and a negative
value disables pings. With all settings at zero the pool allows one session per
carrier and selects limits of 600–900 requests and 1800–3000 seconds. These
controls apply to the upload connection and any GET that shares it. A separate
download route uses its own pool with the default limits. An HTTP/1.1 split
session uses separate connections for its GET and POST requests. Each HTTP/1.1
connection serves one session at a time. When GET and POST share an HTTP/2 or
HTTP/3 connection, allow two concurrent requests per active session within the
peer's stream limit.

With external TLS, configure the wrapper's client ALPN to match the transport.
Use `http/1.1` for WebSocket or HTTP/1.1 XHTTP, or `h2` for HTTP/2.

VLESS Encryption supports TCP destinations over raw TCP, WebSocket, gRPC, or
XHTTP. For UDP destinations, use WebSocket or raw TCP without an HTTP header and
enable UDP on both endpoints. The tested Xray profiles use empty flow and
`native` encryption mode with `1rtt`. Use `native` packet encoding for one
destination or `xudp` for addressed datagrams.

For TCP destinations, leave the flow empty or select `xtls-rprx-vision` on both
endpoints. Almagest ends Vision padding inside the protected carrier and keeps
encrypting its writes. A compatible Vision peer can use direct transfer in its
own direction. Set **VLESS encryption** to
`mlkem768x25519plus.MODE.RTT.PUBLIC_KEY`. Match the server's mode (`native`,
`xorpub`, or `random`). Each key can be an X25519 public key or an ML-KEM-768
encapsulation key in unpadded base64url. Use dots between keys and keep the same
order as the server. For example, an X25519 key followed by an ML-KEM-768 key
uses `mlkem768x25519plus.native.0rtt.X25519_KEY.ML_KEM_768_KEY`. The encryption
handshake runs inside the selected transport before UUID authentication.

Use `1rtt` for a full handshake on every connection. Use `0rtt` to resume after
the first connection if the server issues a ticket. The client uses a full
handshake when the ticket expires. If the server discards a ticket or disables
tickets, the resumed request can fail. The next connection uses a full
handshake. Set encryption to `none` for ordinary VLESS.

To set client padding, insert blocks before the first public key. For example,
`mlkem768x25519plus.xorpub.0rtt.100-64-128.50-0-10.100-35-64.PUBLIC_KEY` adds
64–127 bytes of padding to the first fragment, has a 50 percent chance of adding
a delay of 0–9 ms, then sends 35–63 bytes of padding. Each block gives the
probability in percent, lower bound, and upper bound. Almagest always skips
blocks set to zero percent. Use equal bounds for a fixed value. With unequal
bounds, sampling includes the lower bound and excludes the upper bound.
Alternate length and delay blocks. Start and end with a length. The first block
requires 100 percent and a minimum of 35 bytes. Total maximum padding is 65553
bytes. Total maximum delay is 1000 ms. Omit all blocks for default padding.

## Reverse bridge

Enable **Reverse bridge** and select the UUID secret for the server's bridge
user. Connect **out** to the Network that reaches the VLESS server. Turn off
**Enable UDP** and set **Mux protocol** to `none` on the bridge. These settings
control forward traffic. The client provides **Reverse** in bridge mode and
**Network** in forward mode. On a shared Xray portal, give each bridge its own
user UUID and reverse tag.

Match the server's reverse profile.

- With VLESS encryption `none`, leave the flow empty. Use raw TCP with built-in
  TLS, external TLS, or REALITY. For REALITY, set **RAW header type** to `none`.
  Use bare TCP only on a trusted path. With built-in TLS, you can also use
  WebSocket, gRPC, or HTTP/2 XHTTP `stream-one`.
- With VLESS Encryption, use raw TCP and set **Transport security** and **RAW
  header type** to `none`. Leave the flow empty or select `xtls-rprx-vision` to
  match the bridge user.

Connect a TCP or UDP service to [Reverse](@port/left/Reverse). Each listener
publishes its host and port in the bridge's private Network. For example, set
the HttpServer host to `web.private` and the port to `8080`, then request
`web.private:8080` through the portal. An IPv4 wildcard binds to `127.0.0.1`. An
IPv6 wildcard binds to `::1`. Multiple services can listen on the same bridge.
Closing a listener withdraws its address.

For UDP, select **Enable UDP** on the VLESS server (the portal) and the access
client. Leave it off on the bridge. A UDP listener can share a host and port
with a TCP listener.

To publish a service running outside Almagest, connect a
[PortMapping](@docs/node/almagest/PortMapping) to **Reverse**. Select TCP or
UDP. Set its listen address for remote clients and its target address for the
local service. If you restore an older bridge that used `reverseTarget` and a
`services` port, connect its service to **Reverse** or publish the old target
with a PortMapping.

Listeners can bind before the bridge connects. A carrier loss closes active
streams. Bound listeners accept new streams when the client reconnects. If the
portal sends a drain request, the bridge opens a replacement while existing
streams finish. The bridge keeps at most two carriers open. If the portal stops
sending heartbeats for one minute on an active carrier, the bridge reconnects.

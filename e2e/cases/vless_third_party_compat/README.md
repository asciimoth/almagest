# VLESS compatibility

The case uses Xray 25.3.6 as the client and the server. It exchanges HTTP
requests over VLESS version 0, TCP, empty flow, and encryption `none`. Each role
runs with built-in TLS, a separate TLS wrapper, and a bare stream inside the
test container. Only the target network can resolve each destination. An
external TLS endpoint also forwards a connection over a private backend link. An
additional Xray client must reject the server when it lacks the test CA.

The `vision`, `reality`, and `reality-vision` fixtures run Xray 25.3.6 in both
roles over raw TCP. Each checks the first HTTP response and a 512 KiB file
through an inner TLS connection. The REALITY server's handshake target is on the
graph's MockNetwork. The Almagest REALITY client uses `chrome120` for empty flow
and `firefox120` for Vision. Both endpoints reject incorrect public keys, short
IDs, and flows.

The `MODE-FINGERPRINT-VERIFICATION` fixtures connect Almagest clients to the
same Xray 25.3.6 servers. MODE is `reality` (empty flow) or `reality-vision`
(`xtls-rprx-vision`). Both use raw TCP and encryption `none`. FINGERPRINT is
`chrome120`, `edge85`, `firefox120`, `ios14`, or `safari16`. Each `valid`
fixture received the expected first HTTP response and an identical 512 KiB file
over TLS. Each `wrong-key` fixture rejected the unrelated X25519 public key. The
Go test `TestRealityHandshakeCancellation` cancels each client during its
handshake.

Setup generates a UUID, four X25519 key pairs, two ML-KEM-768 key pairs, two
ML-DSA-65 key pairs, and a CA that signs the peer certificates for each run. The
daemon loads one separate test CA as its system root. The signed REALITY target
uses a larger certificate. Custom ID fixtures generate separate credentials.

## Xray UUID route values

Xray 26.11.9 sends route values `1` and `14514` in two variants of the same
UUID. Both plain RAW and Vision reach different graph Networks at the same
destination address. The Vision listener also has a fallback service. A change
outside the route bytes fails authentication, and a listener with default UUID
matching rejects a variant. An unlisted value reaches the default proxy Network.
An imported client link reaches an Xray server with a `vlessRoute` rule for
`14514`. The client preserves the UUID on export, and changing its route value
selects Xray's blackhole rule.

## Xray mKCP

The `xray-mkcp.json` and `mkcp_transfer.py` fixtures run Xray 26.11.9 in both
roles. They use the published VLESS-mKCPSeed settings with a generated UUID and
loopback endpoints. The transport uses `network=kcp`, default mKCP settings, and
one `mkcp-legacy` UDP mask with `settings.value=my-seed`. VLESS uses empty flow,
TCP destinations, and encryption and decryption `none`. TLS is disabled.
[Published Xray profiles](https://github.com/XTLS/Xray-examples/tree/main/VLESS-mKCPSeed).

Each direction checks the first response and a 192 KiB transfer each way while
the UDP relays drop and reorder data packets. Wrong seeds on both clients must
leave the target unopened. The case exports and imports the Almagest client
profile with `fm`, replaces both Almagest UDP routes while streams are open, and
checks cleanup and a new 64 KiB transfer each way. The target then shuts down
its write side. The clients must read the final 32 KiB before EOF.
`TestMKCPShareAndConfig` covers legacy `seed` links and stored profiles.
`TestMKCPGraphPacketLifetime` checks deadlines, UDP socket release, and
invalidation of an old graph output. The close tests cover a lost termination
reply, termination with missing data, and a blocked packet write during setup
cancellation. `TestMKCPWriteTimeoutCancelsSession` checks that a blocked server
write times out and cancels a handler waiting on destination I/O. Run the Go
tests with the race detector.

The compatibility case and the selected race tests passed on 2026-11-26.

The same Xray 26.11.9 fixture covers the unseeded legacy format and each legacy
header, `dns`, `dtls`, `srtp`, `utp`, `wechat`, and `wireguard`. The DNS entry
sets `settings.value` to `carrier.test`. The ordered stack lists a DNS header
for `stack.test` before the `my-seed` mask. In this Xray release the first entry
is the inner layer. Legacy header readers strip a fixed number of bytes, so
headers of the same size can interoperate.
[Xray 26.11.9 UDP mask implementation](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/finalmask/finalmask.go#L44-L46)
and
[packet read and write order](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/finalmask/finalmask.go#L282-L355).

For each format the fixture checks a first request and reply, then 64 KiB in
each direction with each endpoint in the Almagest role. It also checks that the
TCP destination stays closed when DTLS meets the unseeded format or when one
peer reverses the stack. It compares the ordered `fm.udp` settings from the
export, imports the link into a separate Almagest client, and repeats the
transfer. These checks passed with Xray 26.11.9 on 2026-11-27.

The Go tests also check the header bytes, checksum rejection, and route shutdown
with a DTLS header and a seed in one stack.

### Salamander and xdns

`xray-mkcp-additional.json` defines separate Salamander and xdns profiles for
Xray 26.11.9. The test runs each Xray reference pair, then puts Almagest in each
role in turn. Each transfer checks the first request and reply and 8 KiB in each
direction. A wrong Salamander password in either role prevents a connection to
the TCP destination. The test checks the exported `fm.udp` settings, imports
each link into a separate Almagest client, and repeats the transfer.

The Salamander profile uses password obfuscation. The xdns profile uses TXT
answers and one UDP resolver. Two dnsmasq listeners forward the delegated
`xdns.carrier.test` zone to the Xray and Almagest servers, respectively. The
clients set the nominal VLESS peer port to 1, so reaching the TCP destination
requires completing the DNS exchange through the resolver. The fixture checks
the resolver replies and sends an NS query through the resolver to check that
Almagest answers for the delegated zone. Xray uses a 130-byte client MTU, a
900-byte server MTU and a 200 ms transmission interval. Almagest chooses its
packet sizes from the DNS limits and uses the graph network for the resolver
socket.
[Xray FinalMask settings](https://xtls.github.io/en/config/transports/finalmask.html).

The reference pairs, Almagest substitutions and share-link round trips passed
with Xray 26.11.9 on 2026-11-27.

## REALITY listener policy and ML-DSA-65

The `Signed REALITY` fixtures use Xray 26.3.27 as both server and client with
independent X25519 and ML-DSA-65 keys. Ports 19210–19217 test the Almagest
client. Ports 19220–19227 test the Almagest server. The first four pairs use
each combination of two DNS names and two short IDs. The next three pairs must
reject an unlisted name, an unlisted ID, and a different verification key. The
last pair uses Vision and checks a 512 KiB transfer. After the overlap period,
the test removes the old ID from the running listener and opens new connections
with both IDs.

Both listeners set equal minimum and maximum versions and a 60000 ms clock
limit. The expected handshake versions are `1.8.4` for Almagest and `26.3.27`
for Xray. `TestRealityHandshakeBoundaries` sets the handshake and server clocks
to check inclusive boundaries and rejection one millisecond outside.
`TestRealityKeyRotationAndProxyReplacement` checks seed revocation and recovery.
`TestRealityShareSelection` checks explicit selection, empty IDs, and public key
export. The mixed XHTTP fixtures also check `mldsa65Verify` on the upload and
`downloadMldsa65Verify` on the independent download. Each route runs with the
matching key and with a different key.

The original Xray 25.3.6 fixtures exercise the scalar settings and X25519-only
authentication. The isolated compatibility case, race-enabled VLESS package
tests, panel share tests, and repository static checks passed on 2026-11-24.

## VLESS Encryption key sequences

Xray 26.11.9 and Almagest exchange TCP traffic in both roles with an X25519 key
followed by an ML-KEM-768 key. The fixture uses raw TCP, `native` mode, and a
60-second ticket lifetime. A TCP relay measures the server's reply on the first
and second connections to verify a full handshake followed by resumption. Each
role sends profiles with a missing, incorrect, or reordered key through the same
relay. The test verifies that the hello reaches the peer and that the peer
closes the connection without dialing the destination.

## VLESS Encryption with Vision and HTTP transports

Xray 26.3.27 runs in both roles for `encrypted-raw-vision`, `encrypted-ws`,
`encrypted-grpc`, `encrypted-xhttp` (stream-one), `encrypted-stream-up`, and
`encrypted-packet-up`. Each HTTP fixture also runs with the `-vision` suffix.
The raw fixture uses bare TCP. The HTTP fixtures use built-in TLS, with HTTP/1.1
for WebSocket and HTTP/2 for gRPC and all three XHTTP modes. The WebSocket
Vision pair requires TLS 1.2 on the outer connection. All pairs enable tickets.
The gRPC Vision pair uses ML-KEM-768 and random mode. The other pairs use X25519
and native mode. Each direction checks the first HTTP response and subsequent
concurrent requests. Vision fixtures also compare the complete 512 KiB inner TLS
download.

The `encrypted-ws-vision-wrong-key` and `encrypted-ws-vision-wrong-flow`
fixtures check rejection in both directions.
`TestEncryptedVisionRejectsBeforeDial` checks that neither failure opens a
destination connection. `TestEncryptedVisionKeepsCarrierProtection` checks that
both Almagest endpoints keep the carrier encrypted after Vision padding ends
during a TLS echo over gRPC, XHTTP stream-up, and XHTTP packet-up.
`TestStreamProfileReplacement` rotates the key on an active XHTTP Vision
connection and checks ticket recovery. The isolated Xray compatibility case and
the race-enabled VLESS package tests passed on 2026-11-24.

## XHTTP automatic mode

The `auto` fixture uses Xray 26.3.27 in both roles. Each client selects its mode
automatically and connects to a server that requires numbered POSTs. The
Almagest client uses a separate TLS name on the download leg. The `reality-auto`
fixture uses Xray 25.3.6 in both roles and requires `stream-one`. The
`mixed-cases` fixtures connect Almagest to Xray 26.3.27 through two
independently authenticated frontends. A REALITY upload and TLS download require
`stream-up`. The opposite combination requires `packet-up`. Each pair checks a
successful transfer and rejection of a wrong identity on either route. The TLS
download uses separate SNI and certificate verification names. It must reject
the wrong verification name even when the certificate pin matches. The original
split fixtures use inherited security.

## Custom string user IDs

The six `custom-id-LABEL-FORM` fixtures use pinned Xray 25.3.6 in both endpoint
roles. Each uses raw TCP, built-in TLS with certificate verification, empty
flow, and encryption `none`. `LABEL` is `ascii`, `unicode`, or `limit` (30 ASCII
bytes). For `FORM=text`, Almagest uses the custom ID and Xray uses its mapped
UUID. For `FORM=uuid`, Almagest uses the UUID and Xray uses the custom ID. Each
direction checks the first HTTP response and concurrent requests. These fixtures
use ports 14300 through 14353.

Setup checks the published `example` and `我爱🍉老师1314` mapping vectors with both
Xray 25.3.6 and 26.3.27. Go tests check byte limits, exact byte preservation,
duplicate rows after mapping, credential rotation and revocation, and share
import and export. Share links export the mapped UUID, as specified by the
[Xray mapping standard](https://github.com/XTLS/Xray-core/issues/158).

Validation passed on 2026-11-23 with a selected `just check` run. It included
the custom ID, credential lifecycle, and share-link Go tests with race
detection, all static checks, and `e2e:vless_third_party_compat` in isolated
mode.

## Packet and stream profiles

The TCP fixtures `bare`, `vision`, `ws-path`, `grpc-multi`, and `h3-stream-one`
also request the literal IPv6 destination `[::1]:18097` through SOCKS5 in both
roles. The peer and graph HTTP targets use the same address and port with
distinct response bodies, so the request must reach the correct egress Network.

The raw `native`, `xudp`, and `packetaddr` fixtures run in both directions over
bare TCP inside the test container. The `packetaddr-tls` fixture repeats the
`packetaddr` checks with built-in TLS and certificate verification. A peer
client sends two datagrams to a UDP target on the graph. An Almagest client
sends a ping to a target on the peer network and checks the reply.

| Almagest packet encoding | Reference peer  | Peer outbound settings                                          |
| ------------------------ | --------------- | --------------------------------------------------------------- |
| `native`                 | sing-box 1.12.0 | VLESS with explicit `"packet_encoding": ""`                     |
| `packetaddr`             | sing-box 1.12.0 | VLESS with explicit `"packet_encoding": "packetaddr"`           |
| `xudp`                   | Xray 25.3.6     | VLESS with mux enabled, `concurrency: -1`, `xudpConcurrency: 1` |

Both Almagest endpoints use `udpEnabled: true`. The case also checks that the
TCP listener leaves its UDP port available. The sing-box inbound detects
`packetaddr` from the reserved request destination. In both roles, the SOCKS5
probe sends to two destinations on one association for each IP family. It checks
the payload, source address, and source port of each reply.

The `Server UDP encoding selection` fixture uses one raw Almagest listener with
`udpEnabled: true`, `muxProtocol: xray`, and an empty-flow user. All peers run
as clients. Xray 26.11.9 uses one VLESS outbound with empty flow and the default
cone UDP behavior. The test captures its VLESS request and checks two replies at
each destination. Ports 53 and 443 use command 2 (native UDP). Port 18100 uses
command 3 with an XUDP New frame.

The same listener also accepts sing-box 1.14.4 with
`packet_encoding: packetaddr` and V2Fly 5.53.0 with `packetEncoding: Packet` on
its SOCKS inbound. The fixture checks the reserved packetaddr destination and
port in the VLESS request. Both clients send datagrams to two graph destinations
before reading replies. The fixture checks the reply source and payload for IPv4
and IPv6. Go tests cover UDP disabled, rejection of native UDP and packetaddr
for a Vision user, and concurrent UDP encodings alongside TCP mux.

Validation passed on 2026-11-25 in the isolated compatibility case and in the
selected `just check` run. The Go checks used the race detector.

The `Server XUDP recovery` fixture uses Xray 26.11.9 as a client with SOCKS5 UDP
ingress, empty VLESS flow, and cone UDP enabled. The Almagest server uses raw
TCP with UDP enabled. `xudp_recovery.py` replaces the carrier, checks the same
nonzero global ID in both requests, and verifies the source port and delivery of
a delayed reply. The probe allows one repeat of the last reply because a carrier
can close before the server gets the result of that write. The server retains a
detached association for one minute within the same authenticated UUID and
listener route. A second carrier that uses an active ID receives an XUDP error.
Each listener allows up to 256 recoverable associations. Go tests cover
expiration, simultaneous reuse, isolation by UUID and route, and cleanup when
the route stops.

The isolated compatibility case and the Go race tests passed on 2026-11-25.

The `Client XUDP recovery` fixture uses Almagest as the client and Xray 26.11.9
as the server over raw TCP. The probe holds a reply, cuts the carrier, and sends
the next datagram on the original SOCKS5 UDP association. It verifies that the
replacement request carries the same global ID, the target sees the same source
port, and the original association receives the delayed reply. A second
association uses a distinct ID and keeps exchanging traffic when the first
carrier fails. Go tests verify that closing a socket cancels a pending
replacement dial and that a client route or credential change closes its
existing sockets. Once an association has sent a datagram, a partial write
timeout discards its carrier. The next datagram uses the original association
ID. On close, the client can tell an Almagest server to free its UDP socket
immediately.

A SOCKS5 UDP association on the Almagest client sends to two sockets through the
Xray server. Both sockets receive their datagrams before either replies. The
test sends replies in reverse order and checks each source address.

The HTTP packet fixtures use the peers in the next table as both client and
server. The Xray cases use built-in TLS. The sing-box HTTP cases use cleartext
inside the isolated container.

| Transport                              | Native datagrams | XUDP         | packetaddr          |
| -------------------------------------- | ---------------- | ------------ | ------------------- |
| WebSocket and gRPC                     | sing-box 1.12.0  | Xray 26.3.27 | sing-box 1.12.0     |
| XHTTP stream-one, stream-up, packet-up | Xray 26.3.27     | Xray 26.3.27 | Almagest peers only |

The Xray native XHTTP fixture sends to graph UDP port 443 with empty flow so
Xray uses the native VLESS UDP command. The Go tests cover packetaddr over
XHTTP. The pinned sing-box peer lacks XHTTP and the pinned Xray peer lacks
packetaddr.

The secure XUDP fixtures use Xray 26.3.27 as both client and server over raw
TCP. Each Almagest node uses built-in security and `udpEnabled: true`. The
Almagest client selects `packetEncoding: xudp`. Each Vision server user has flow
`xtls-rprx-vision`.

| Fixture                      | Built-in security | Client flow               | UDP port 443 |
| ---------------------------- | ----------------- | ------------------------- | ------------ |
| `vision-xudp`                | TLS               | `xtls-rprx-vision`        | blocked      |
| `reality-xudp`               | REALITY           | empty                     | allowed      |
| `reality-vision-xudp`        | REALITY           | `xtls-rprx-vision`        | blocked      |
| `vision-udp443-xudp`         | TLS               | `xtls-rprx-vision-udp443` | allowed      |
| `reality-vision-udp443-xudp` | REALITY           | `xtls-rprx-vision-udp443` | allowed      |

The Xray client sends packets to targets on the graph's MockNetwork. The
Almagest client checks reply addresses from two sockets on the Xray side. The
REALITY fixture with empty flow sets Xray's `xudpProxyUDP443` to `allow`.

The following TCP destination fixtures run with Xray 25.3.6 in both roles. Each
row has a built-in TLS case and an `-external` case with a graph TLS wrapper.
The HTTP authority is `vless.test`. All use empty flow and TCP destinations.

| Fixture | Xray stream settings                                                                   | ALPN       |
| ------- | -------------------------------------------------------------------------------------- | ---------- |
| `ws`    | `network: ws`, host `vless.test`, path `/graph`, no early data                         | `http/1.1` |
| `grpc`  | `network: grpc`, serviceName `GraphTunnel`, authority `vless.test`, multiMode false    | `h2`       |
| `xhttp` | `network: xhttp`, mode `stream-one`, host `vless.test`, path `/graph`, default padding | `h2`       |

The `h3-*` fixtures use Xray 25.3.6 in both roles. They test XHTTP `stream-one`,
`stream-up`, `packet-up`, and `auto` with built-in TLS and ALPN `h3`. Each sends
a request larger than one QUIC packet. The packet-up request also exceeds its
16,384-byte POST limit. A separate fixture sends POSTs over HTTP/2 and the GET
over HTTP/3 to the same Almagest server port. It checks both Xray and Almagest
clients.

The `stream-up`, `stream-up-external`, `packet-up`, and `packet-up-external`
fixtures use Xray 26.3.27 in both roles. Each runs concurrent TCP requests with
empty flow over HTTP/2. Both clients use a separate TCP forwarding port for the
download. The case checks that each forwarding port carried a connection. The
Xray client uses `download.test/receive` for the GET and `vless.test/graph` for
the POST. Packet-up sends a request larger than its 8192-byte POST limit in each
direction. Built-in and external TLS both verify `vless.test` and use ALPN `h2`.
XHTTP and gRPC also support built-in REALITY. These split fixtures use empty
flow and encryption `none`.

The `encrypted` and `encrypted-external` fixtures run a separate Xray 26.3.27
process. They use raw TCP, one X25519 key pair per server, and empty flow. Xray
uses `mlkem768x25519plus.native.1rtt.PUBLIC_KEY` on its outbound and
`mlkem768x25519plus.native.0s.PRIVATE_KEY` on its inbound. Almagest stores the
private key in a node-scoped secret. TLS completes before the encryption
handshake, then VLESS authenticates the UUID. The node uses the Xray-derived
encryption package in the existing Mihomo dependency. The upstream Xray 26.3.27
encryption package also compiles with the project's Go 1.26.12.

The following encryption fixtures also run Xray 26.3.27 in both roles. Each runs
over built-in TLS and over a separate TLS wrapper (the `-external` suffix).
After the first request, both clients open two more connections concurrently. A
ticket-enabled client can reuse the ticket from its first connection.

| Fixture              | Mode   | Client | Server | Key        | Padding                     |
| -------------------- | ------ | ------ | ------ | ---------- | --------------------------- |
| `encrypted-tickets`  | native | 0rtt   | 30-60s | X25519     | default                     |
| `encrypted-xorpub`   | xorpub | 1rtt   | 0s     | X25519     | default                     |
| `encrypted-random`   | random | 1rtt   | 0s     | X25519     | default                     |
| `encrypted-padding`  | native | 1rtt   | 0s     | X25519     | 100-35-35.100-1-1.100-50-50 |
| `encrypted-mlkem`    | native | 1rtt   | 0s     | ML-KEM-768 | default                     |
| `encrypted-combined` | random | 0rtt   | 60s    | ML-KEM-768 | 100-64-128                  |

The case fills the remaining combinations of mode, key type, client RTT, and
server ticket support with fixtures named `encrypted-MODE-KEY-RTT-LIFETIME`.
These use padding `100-64-128`, with both built-in and external TLS. A `0rtt`
client can connect when the server disables tickets. A `1rtt` client can connect
when the server offers tickets.

The Go ticket lifecycle test checks which connections used a full handshake,
resumed with a ticket, or failed because the server discarded the ticket.

## Forward multiplexing

Each TCP-only fixture runs Almagest as both client and server with raw TCP,
empty flow, encryption `none`, one mux connection, and eight streams per
connection.

| Fixtures                                                   | Peer            | Peer outbound settings                                                             |
| ---------------------------------------------------------- | --------------- | ---------------------------------------------------------------------------------- |
| `mux-xray`, `mux-xray-tls`                                 | Xray 25.3.6     | mux enabled, concurrency 8                                                         |
| `mux-h2mux`, `mux-smux`, and padded h2mux, smux, and yamux | sing-box 1.12.0 | two streams per carrier in both directions, default h2mux on the unpadded outbound |
| `mux-yamux`, `mux-yamux-tls`                               | sing-box 1.12.0 | multiplex enabled, protocol yamux, max_connections 1, padding off                  |

The `-tls` fixtures use built-in TLS and verify the test CA. The others use a
bare TCP carrier. The `mux-smux-reject-unpadded` fixture checks that each server
rejects an unpadded client when it requires padding. In each successful fixture,
the client sends data to two TCP listeners at the same time. The probe counts
established connections to the VLESS listener and checks the replies in reverse
order.

The UDP mux fixtures use sing-box 1.14.4 in both roles with h2mux, smux, and
yamux. Each Almagest endpoint uses one carrier with two stream slots. The probe
keeps a TCP stream open while one UDP association sends to two destinations. It
checks that the streams share a carrier and that the UDP replies carry the
correct source addresses. It closes the association, checks that the UDP socket
closed, and sends more TCP data. It then reuses the freed slot for a new UDP
association, drops the carrier, and checks that both relays close.

## Fallback routing

The `Server fallback` fixture and a pinned Xray 25.3.6 server use equivalent
fallback rules on raw TCP with built-in TLS and decryption `none`.
`fallback_probe.py` checks default, SNI, ALPN, path, query removal, inherited
rules, longest SNI matches, and PROXY protocol versions 1 and 2. Ordinary HTTP,
short blocks, invalid versions, and unknown UUIDs must reach only the fixed
fallback services. Malformed requests with a known UUID must close. Echo
services check that the relay preserves the first application bytes. A
graph-only HTTP service checks the fallback Network route.

An Xray 25.3.6 client makes authenticated VLESS requests on the same native
listener while fallback requests run. Go tests cover cancellation during TLS,
fallback dial, and active relay, plus link removal, config replacement,
credential revocation, save/restore, and TCP half-close. The existing built-in
TLS, Vision, secure Vision XUDP, and TLS mux fixtures also run with native
fallback rules enabled. Fallback requires built-in TLS; REALITY, HTTP
transports, external TLS, and VLESS Encryption are rejected.

## Reverse proxy

`reverse.json` uses Xray 26.3.27, raw TCP with built-in TLS, empty flow, and
encryption `none`. The Xray portal on port 14201 sends requests from SOCKS port
14202 through the Almagest bridge to an HttpServer listening on its Reverse
Network. A PortMapping on a second hostname at the same port reaches a local
HTTP service. A direct request to that local service must fail. The Almagest
portal on port 14200 authenticates a separate access UUID and routes requests
from SOCKS port 14203 through an Xray bridge to its HTTP service. A request from
this access user to a service bound only on the portal's proxy Network must
fail. The same fixtures on ports 14210 through 14213 use bare TCP. The fixture
restarts Xray and repeats all four routes.

For reverse UDP, enable UDP on the Almagest portal and bind a UDP service or a
UDP PortMapping to the bridge's Reverse Network. The access UUID selects the
bridge for TCP and UDP. Vision access clients use XUDP.

## V2Ray QUIC

`Client quic` and `Server quic` use sing-box 1.12.0 in opposite roles with
`transport.type=quic`, built-in TLS, default ALPN `h3`, and TCP destinations.
The SOCKS probes keep two destinations open on one UDP carrier and compare the
first payload and full reply on each stream. The client reaches sing-box through
a UDP PortMapping on a MockNetwork. In the other direction, a GOST UDP forwarder
connects sing-box to the Almagest listener on a MockNetwork. The test disables
the client's first UDP mapping, connects the client to a replacement route, and
repeats the request. It then checks rejection with an incorrect certificate
name. The shared transport tests cover stream cancellation, carrier loss and
redial, and rejection by an HTTP/3 endpoint.

V2Fly 5.53.0 fixtures use `quicSettings` with AES-128-GCM, ChaCha20-Poly1305, or
one of the `srtp`, `utp`, `wechat-video`, `dtls`, and `wireguard` packet
headers. The peers use TLS with ALPN `h3` in each profile. The combined profile
uses AES-128-GCM and `srtp`. The tests first exchange 128 KiB in each direction
between V2Fly peers. They repeat the exchange with Almagest as the client and
then as the server. The mismatch probes forward the first UDP packets to the
listener and check that a wrong key or a different header of the same length
cannot reach the target. The tests also export and reimport the combined profile
and repeat the exchange.

## HTTP handshakes

Each fixture runs Almagest as client and server and transfers concurrent TCP
requests. The existing `ws` and `grpc` profiles cover the default handshakes.

| Fixtures                                       | Peer            | Settings and checks                                                                                                                                                                                            |
| ---------------------------------------------- | --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ws-zero`, `ws-limit`, `ws-over`, `ws-path`    | sing-box 1.12.0 | Check the host and custom request header in both directions. Send the 26-byte IPv4 VLESS header with limits of 0, 26, 25, and 12 bytes. Carry early bytes in `X-Early`, `Sec-WebSocket-Protocol`, or the path. |
| `grpc-custom`, `grpc-multi`, `grpc-wrong-path` | Xray 25.3.6     | Select the single or multi-hunk RPC under `/graph/rpc`, transfer a large request in multi mode, and reject a wrong method path.                                                                                |
| `httpupgrade`                                  | sing-box 1.12.0 | Check the GET route and transfer VLESS after the HTTP/1.1 upgrade.                                                                                                                                             |
| `http1`, `http2`, `http-wrong-path`            | sing-box 1.12.0 | Use POST on `/transport` with host `route.test` and a custom header. Exercise cleartext HTTP/1.1 and HTTP/2 with TLS. Reject a wrong route.                                                                    |

The Go tests in `lib/streamtransport` also check the raw bytes buffered with the
upgrade response, invalid responses, repeated protobuf hunks, HTTP/2 request
headers, and WebSocket writes of zero, exactly the limit, and one extra byte.
They also check cancellation and read and write deadlines during the upgrade.

The compatibility case passed in both roles on 2026-11-25. The VLESS and shared
transport Go packages also passed with the race detector.

## HTTPUpgrade, gRPC routes, and share links

| Fixture                                | Peer                             | Direction and checks                                                                                                                                                                                                               |
| -------------------------------------- | -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Keyed and keyless HTTPUpgrade          | Xray 26.11.9 and sing-box 1.14.4 | Both clients use the same Almagest listener. Check the upgrade response, the keyed client's `Sec-WebSocket-Accept`, and payload in both directions.                                                                                |
| `upgrade` share link                   | sing-box 1.14.4                  | Almagest connects to the peer. Capture `/escape%2Fpart?z=%2f&a=plus+sign` on the request line.                                                                                                                                     |
| `empty` and `escaped` gRPC share links | Xray 26.11.9                     | Use an empty or slash-and-Unicode service name in both roles. The Almagest client uses Chrome with a leaf pin and Firefox with a CA pin. It sends SNI separately from the verification names. Reject a wrong pin and a wrong name. |
| `reality` share link                   | Xray 25.3.6                      | Almagest connects to the peer. Preview and export preserve the `spx` path and query.                                                                                                                                               |
| `vision` share link                    | Xray 25.3.6                      | Almagest connects with a leaf pin and the default Chrome fingerprint. Check a long TLS transfer after reimport.                                                                                                                    |

Each share fixture imports through the admin API, transfers data, exports, and
reimports before sending a second request. `ws-path` continues to check the
sing-box WebSocket path with early bytes. Go tests also send initial raw bytes
with the upgrade request and verify escaped XHTTP paths on both split routes.
The compatibility case passed on 2026-11-25.

## Dual-mode gRPC listeners

Two cleartext Almagest listeners accept both modes from Xray 26.11.9. The
`graph` service on port 20112 accepts `Tun` and `TunMulti`. The custom
`/graph/rpc/Pipe|Batch` service on port 20116 accepts `Pipe` with gun framing
and `Batch` with multi framing. For each listener, the fixture keeps both
clients connected at the same time, checks distinct 64 KiB replies, closes the
multi stream, and checks another exchange on the gun stream. A third client
requests `Unknown` on the same service and must fail. An existing listener with
a single custom method continues to use its configured mode.

## gRPC over REALITY

The `reality-grpc` fixtures use the
[published Xray example](https://github.com/XTLS/Xray-examples/tree/main/VLESS-gRPC-REALITY)
with Xray 26.11.9 in both roles. They generate independent keys and use local
TLS 1.3 targets with HTTP/2. The Almagest listener dials its handshake target
through the graph. The example uses the Chrome fingerprint, empty flow and
service name, and the dial address as the HTTP authority. Both clients start
HTTP/2 after REALITY authentication and use the `//Tun` RPC.

Each role checks the first HTTP response and transfers a 512 KiB file over TLS
inside the VLESS stream. The Almagest client previews and imports a share link,
then exports and reimports it and repeats the request. Both roles reject a wrong
REALITY key and a wrong RPC route. Almagest uses Chrome 133 with the hybrid
X25519/ML-KEM key share. `reality-grpc-key-share` checks that Chrome 120 fails
with the same key and version range. The `reality-grpc` Xray listener sets both
version bounds to `1.8.4`. Almagest advertises `1.8.4` and transfers data
through that listener. The `reality-grpc-version` Xray listener sets its minimum
to `1.8.5`. It accepts the pinned Xray client and rejects Almagest. An existing
peer with a maximum of `1.8.3` must raise that limit to accept Almagest.

Xray 1.8.4 derives the authentication key from the X25519 share and uses a
context-bound TLS handshake. The ClientHello session ID retains the zero
reserved byte, timestamp, and short ID. Xray 1.8.4 uses the ClientHello cipher
order to select the cipher for this field. All six Almagest fingerprints select
AES-GCM, which Xray 26.11.9 uses and `TestRealityClientVersionCipherPreference`
checks on the Almagest side.
[Xray 1.8.4 client handshake](https://github.com/XTLS/Xray-core/blob/v1.8.4/transport/internet/reality/reality.go).
[Xray 26.11.9 client handshake](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/reality/reality.go).

Before the version change, a local handshake check used the Xray 1.8.3 release
with both version bounds set to `1.8.3`. All six fingerprints authenticated when
the TLS 1.3 target used X25519 only. Chrome 133 failed with the same target's
default curve list.
[Xray 1.8.3 release](https://github.com/XTLS/Xray-core/releases/tag/v1.8.3).

The dual-mode gRPC fixtures and the REALITY version checks passed on 2026-11-27.
The VLESS and stream transport packages passed with the Go race detector.
`TestRealityAuthentication` also checks a transfer with each supported
fingerprint against an Almagest listener that requires exactly `1.8.4`.

## XHTTP over HTTP/1.1

The HTTP/1.1 fixtures use Xray 26.11.9 with empty flow, host `vless.test`, and
path `/packet`. The cleartext Xray client uses its default HTTP version. The TLS
clients select `http/1.1` with ALPN. Almagest selects `http/1.1` for both
cleartext and TLS. The streaming fixtures connect directly to the peer.

| Mode and transport               | Port base    | Direction and checks                                                                                                  |
| -------------------------------- | ------------ | --------------------------------------------------------------------------------------------------------------------- |
| `packet-up`, cleartext and TLS   | 20200, 20210 | Both peer roles. The 1024-byte POST limit forces multiple numbered uploads.                                           |
| `packet-up`, TLS through a proxy | 20220        | Xray client to Almagest. The proxy selects HTTP/1.1 and checks the backend's chunked GET response and numbered POSTs. |
| `stream-up`, cleartext and TLS   | 20230, 20240 | Both peer roles. The Xray server sets `scStreamUpServerSecs` to `-1`.                                                 |
| `stream-one`, cleartext and TLS  | 21000, 21010 | Both peer roles. The Almagest server uses `auto` for cleartext and `stream-one` for TLS.                              |
| `stream-up`, cleartext and TLS   | 21020, 21030 | Both peer roles. The Xray server uses its default upload-response keepalive.                                          |

Each fixture checks the first reply with the upload still open, sends more data,
and checks both payloads byte for byte. The probe cancels an active transfer,
checks that the target connection closes, and opens another session. Almagest
`packet-up` clients repeat the transfer after importing and reimporting a share
link. The cleartext link omits ALPN and sets `scMaxEachPostBytes` to `768-1024`
and `scMinPostsIntervalMs` to `5-15`. A relay checks HTTP/1.1, numbered POSTs,
and POST sizes before and after reimport. The Go tests
`TestXHTTPPacketPostIntervalRange` and `TestShareXHTTPVersionAndPostRanges`
check interval selection, saved HTTP/2 profiles, and scalar settings.

In `stream-one`, the streaming POST carries both tunnel directions. In
`stream-up`, the client drains keepalive bytes from the POST response and reads
tunnel replies from the GET. `TestXHTTP1StreamingPeer` checks both modes with a
peer that flushes its POST response before reading the request body. Other Go
tests cover split sessions with one HTTP/2 or HTTP/3 leg and replacement of
HTTP/1.1 upload connections after a `Connection: close` response.

The Xray clients on SOCKS ports 21045 and 21046 use `stream-one` against the
Almagest and Xray TLS `stream-up` listeners, respectively. A separate probe
sends numbered uploads 1 and 0 to each cleartext listener before opening the
download. It requires both acknowledgments before sending the GET and checks
that the tunnel returns both payloads in order.

The isolated compatibility case and the VLESS and stream transport race tests
passed on 2026-11-27.

## XHTTP request layout and padding

The `xhttp-header-layout` and `xhttp-cookie-layout` fixtures use Xray 26.11.9 in
both roles with cleartext HTTP/1.1 and packet-up. The header fixture uses
numbered GET requests with a session header, a sequence query parameter, and
base64url upload chunks in headers. The cookie fixture uses PUT with a session
query parameter and carries the sequence number and upload chunks in cookies.
Mihomo 1.19.34 also runs as a client with the cookie fixture and explicitly sets
the `x_data` and `x_padding` cookie keys.

The HTTP relay checks the method, path, custom header, session ID, sequence
number, and chunk encoding before it forwards the requests. Both fixtures
require 211–229 bytes of padding. The Xray client in the header fixture opens
the download on a separate path, carries the same session ID in a cookie, and
uses 241 bytes of query padding. For each peer and direction, the relay checks
at least three numbered uploads on each of two distinct download sessions. The
target checks the echoed payload across multiple uploads and after reconnect.
Direct requests also check rejection of a session ID in the wrong field and
padding outside the download route's range.

The node's request layout fields accept Xray's layout keys as JSON. A blank
download layout inherits the upload layout. Use `{}` for independent defaults.
The default request padding is 100–1000 bytes. Header and cookie uploads use
packet-up and send at most 4 KiB of payload per request. A custom session
alphabet must use URL-safe characters and permit at least 2³¹ distinct IDs with
the selected length range. The Go tests also cover tokenish padding, an
independent Almagest download layout, header uploads over HTTP/3, and share link
import, export, and saved settings.

The isolated compatibility case and the selected Go tests passed on 2026-11-25.

## RAW TCP with an HTTP header

The RAW HTTP fixtures use Xray 26.11.9, empty flow, and encryption `none`. The
Xray client selects between `/raw-header` and `/raw-alt` and sends `PUT`,
`Host: route.test`, and `X-Raw-Request: xray` on a cleartext loopback route. The
Almagest listener accepts both paths, rejects `/outside`, and sends status 202
with `X-Raw-Response: almagest`. A relay splits the request header across writes
and sends the last byte with the VLESS request.

The `Client RAW HTTP configured status` fixture sends `PATCH /raw-peer` and
`X-Raw-Request: almagest`. It accepts the Xray listener's 202 response with
`X-Raw-Response: xray`. When the expected status changes to 200, the client
rejects the response. The relay checks the VLESS bytes immediately after the
HTTP header in each direction.

The Almagest client imports a TLS link for an Xray frontend. Xray selects the
RAW HTTP backend by `/raw-header`. The fixture transfers data, exports the link,
rejects a different path, and transfers data again after reimport. The RAW
regression fixtures exercise TCP without a header in both roles.

Use `rawHttpMethod`, `rawHttpPaths`, `rawHttpRequestHeaders`,
`rawHttpResponseHeaders`, and `rawHttpStatus` for custom node settings. A RAW
HTTP share link carries one host and path.

The isolated compatibility case and the VLESS and stream transport race tests
passed on 2026-11-27.

## Additional peer combinations

`peer_matrix.py` writes the exact per-role profiles and probes. The case runs
the reference pairs before it starts the Almagest graph. It uses Xray 26.11.9,
sing-box 1.14.4, Mihomo 1.19.34 as an ECH client, and V2Fly 5.53.0 as a
packetaddr client. Earlier fixtures keep their peer versions. Unless specified,
the VLESS flow is empty and encryption and decryption are `none`. The XHTTP mux
comparison also builds
[Xray revision 35805f9](https://github.com/XTLS/Xray-core/commit/35805f93770ca801d3c47dc931a158626124f5ac)
from November 25, 2026. The client sets `settings.multiplex.concurrency` to 8.
That pair runs the same two-stream probe over TLS and HTTP/2 XHTTP stream-one at
port 20523.

The mixed Mux.Cool fixture uses Xray 26.11.9 as the client with both an Xray
server (port 20830) and an Almagest server (port 20832). It uses bare TCP,
`mux.concurrency: 8` and `mux.xudpConcurrency: 0`. One TCP connection stays open
while the same SOCKS listener sends a UDP datagram and reads its addressed
reply. The probe checks the TCP reply again and counts one VLESS carrier in the
Xray client log for each server.

A separate TCP request to each listener includes an empty seed and an unknown
varint field in its VLESS addons message. The probe checks the version and
addons length in the response, and compares the payload in both directions.

### Reference exchanges

| Carrier and peer direction                                       | Profile and payload check                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Xray client to Xray server, forward TCP mux                      | WebSocket at 20500 uses TLS, HTTP/1.1, host `vless.test` and path `/graph`. gRPC at 20510 uses TLS, HTTP/2 and `/GraphTunnel/Tun`. RAW at 20530 uses REALITY, the Chrome fingerprint, SNI `vless.test` and short ID `9a1104`. Each sets `concurrency` to 8 and disables XUDP mux. The server must log both destinations under one mux session ID. The probe sends `stream 0` and `stream 1` through one carrier and checks a 64 KiB SHAKE-256 reply on each stream. |
| sing-box client to one sing-box inbound at 20540                 | Raw TCP without TLS. The inbound enables multiplexing. Three outbounds use h2mux, smux and yamux on separate unpadded carriers. Each repeats the two-stream probe.                                                                                                                                                                                                                                                                                                  |
| Xray client to Xray server, UDP with VLESS Encryption at 20560   | Raw TCP, X25519, native mode, 1rtt client and 0s server tickets. Port 53 uses native UDP. Port 20660 uses XUDP. The inbound log confirms both VLESS commands.                                                                                                                                                                                                                                                                                                       |
| sing-box client to sing-box server, UDP over V2Ray QUIC at 20562 | TLS with ALPN `h3`. The sing-box inbound log confirms native UDP at both ports.                                                                                                                                                                                                                                                                                                                                                                                     |
| V2Fly client to sing-box server, packetaddr at 20564             | Raw TCP without TLS and `packetEncoding: Packet` on the V2Fly SOCKS inbound. The sing-box inbound log confirms packetaddr.                                                                                                                                                                                                                                                                                                                                          |
| Xray bridges to one Xray portal per profile                      | Ports 20570, 20580, 20590, 20600 and 20610 use bare RAW, TLS WebSocket, TLS gRPC, TLS XHTTP stream-one and RAW with REALITY, respectively. Each portal has two UUIDs and two reverse tags. Both callers request `127.0.0.1:20644`. The bridges return their own HTTP bodies, `bridge-0` and `bridge-1`.                                                                                                                                                             |
| Mihomo client to Xray server, required ECH at 20650              | The `ech` link supplies the ECH config list for public name `other.test` and inner SNI `vless.test`. Mihomo verifies the test CA and requires ECH. The probe checks `matrix first upload\x00\xff` and `matrix first download\x00\xff`. With the same certificate and ECH keys removed at 20651, Mihomo reports ECH rejection and the destination stays closed.                                                                                                      |

Each UDP probe sends a DNS A query for `matrix.test` to port 53 and checks the
NXDOMAIN response with the same question and transaction ID. It sends
`matrix high port\x00\xff` to port 20660 and checks the reversed bytes. Both
replies must include the original target address and port in the SOCKS header.
The UDP client accepts replies only from the relay in the SOCKS response.

The RAW reverse reference at port 20701 uses the published Xray profile with
fixture keys. It uses Vision, native VLESS Encryption, a `0rtt` client, and
`600s` server tickets. The Xray portal log identifies the reverse command as
`v1.rvs.cool` and confirms the route through the registered bridge.
[Xray reverse profile](https://github.com/XTLS/Xray-docs-next/blob/main/docs/en/document/level-2/vless_reverse.md).
Xray 26.11.9 also exchanges reverse UDP on the encrypted Vision profile and on
bare RAW at port 20821. The probe checks DNS and high-port replies, including
their source addresses and ports, and sends more data on the same reverse TCP
stream after the UDP clients close.

### Reference limitations

- Xray 26.11.9 rejects TCP mux over XHTTP stream-one with TLS and HTTP/2 on port
  20520\. Its mux handler reports `unexpected network TCP` and does not dial the
  destination. Direct VLESS transfers the expected bytes through the same
  listener.
- The VLESS share proposal includes the raw gRPC codec `mode=guna`. The pinned
  peers provide no confirmed `guna` pair. The capability probe posts the first
  VLESS request and `matrix gRPC` to `/GraphTunnel/Tun` over TLS and HTTP/2 on
  Xray 26.11.9. The protobuf control reaches the target and returns
  `matrix RPC reply` after the VLESS response header in the decoded gRPC frames.
  The raw `application/grpc+guna` request receives gRPC status 13 and leaves the
  destination unopened.
  [Share-link proposal](https://github.com/XTLS/Xray-core/discussions/716).
  [Raw codec proposal](https://github.com/Qv2ray/gun-lite/discussions/6).

### Almagest substitutions

- Almagest and Xray run the two-stream probe in both roles over TLS WebSocket,
  TLS gRPC, RAW + REALITY, and TLS XHTTP stream-one. The probe checks for a
  single VLESS carrier in the Xray log even when the transport can carry more
  than one VLESS request over a single TCP connection.
- Almagest clients use all three sing-box mux protocols against one sing-box
  inbound. One Almagest listener with `sing-auto` accepts padded h2mux, smux,
  and yamux carriers. The rejection probes use an unpadded sing-box outbound and
  a padded request with an unknown protocol ID.
- V2Fly to Almagest and Almagest to sing-box pass the same packetaddr probe.
- Two Almagest RAW bridges register on one Xray portal with distinct UUIDs. The
  same destination returns each bridge's own response. The same two Xray bridge
  identities register on one Almagest portal at port 20704. Separate access
  UUIDs request `127.0.0.1:20644` and receive replies from their assigned
  bridges. The probe drops the first bridge's carrier while both streams are
  active. It checks that the first stream closes and that both an active and a
  new stream through the second bridge still receive replies.
- Almagest replaces the Xray bridge and then the portal over TLS WebSocket, TLS
  gRPC, TLS HTTP/2 XHTTP stream-one, RAW + REALITY, and RAW with VLESS
  Encryption and Vision. Each probe checks the first reply, transfers multiple
  writes in both directions, and opens a new stream after the relay closes and
  replaces the carrier. Xray bridges with a wrong encryption key or an empty
  flow cannot reach the service on the encrypted Vision portal.
- Almagest replaces each endpoint in the bare RAW and encrypted Vision reverse
  UDP exchanges. The bridge uses two UDP PortMapping nodes on its Reverse
  Network. The portal routes UDP from its authenticated access users.
- The Almagest ECH listener on port 20676 issues a certificate for the inner SNI
  `vless.test`. Mihomo transfers the same first bytes through that listener. A
  client without ECH cannot open the destination. Deleting the ECH key from
  Secrets stops the listener. Restoring the key brings it back. The listener
  exports its public ECH config.
- An imported `ech` link lets Almagest connect to Xray on port 20677. Xray's
  certificate has only the inner name. The client re-exports the ECH config and
  checks the same first bytes in both directions. Xray without ECH keys or with
  a certificate that has only the outer name cannot open the destination.
- Mihomo also transfers the same first bytes to Almagest on port 20652 through
  Xray ECH termination on port 20653. The Xray fixture disables TCP splicing
  with `XRAY_BUF_SPLICE=false` so both directions use TLS.
- Almagest share preview and import reject `mode=guna`. Share preview accepts
  `mode=gun`. The raw codec requires a distinct RPC message codec.
- `TestAdditionalPeerProfileLimits` checks transport compatibility in both
  endpoint roles, including the additional mux and UDP carrier profiles.

The isolated compatibility case and the two selected VLESS Go tests passed on
2026-11-26. The Go tests ran with the race detector.

The ECH discovery fixture serves an HTTPS record for `config.vless.test`. Xray
and Almagest use the same UDP resolver URL and send the first payload through
the ECH-required listener with inner SNI `vless.test`. Almagest also queries the
resolver over HTTPS using the workspace default TLS policy. The case checks the
resolver URL after share export and reimport, then rotates the ECH key and
record and reconnects after the TTL expires. The destination stays closed when
the record is missing or invalid.

The Bootstrap DNS fixture connects to the pinned Xray ECH listener through a TCP
mapping on a MockNetwork. A linked DNS client reaches the UDP resolver through
`OutNetwork`. The probe verifies the resolver query and payload in both
directions. It rejects a rotated key that Xray has yet to receive, then rejects
missing and invalid HTTPS answers and reconnects after the original record is
restored.

### Mux and UDP on additional carriers

The `matrix-carriers-*` profiles use empty VLESS flow. The `carrier-reference`
probes run the pinned upstream pairs. `carrier-almagest` repeats each exchange
with Almagest as the client and as the listener.

| Peer            | Carrier and listener ports (upstream / Almagest)       | Profile and checks                                                                                                                                                                                                                                                      |
| --------------- | ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| sing-box 1.14.4 | TLS WebSocket 21300 / 21301 and TLS gRPC 21312 / 21313 | WebSocket path `/graph`, gRPC service `GraphTunnel`, SNI `vless.test`, encryption `none`. Each of h2mux, smux, and yamux sends two independent TCP streams on one authenticated VLESS carrier. Both Almagest listeners use `sing-auto` and require padding.             |
| Xray 26.11.9    | mKCP 21330 / 21331                                     | Default mKCP settings and a `mkcp-legacy` UDP mask with seed `carrier-udp`. TLS and VLESS Encryption are off. Native UDP and XUDP each transfer a DNS query and a datagram on port 20660, with exact reply payloads and addresses.                                      |
| Xray 26.11.9    | RAW 21324 / 21325                                      | Mux.Cool with native-mode VLESS Encryption, an X25519 key, and a 1-RTT client with server tickets disabled. Both TCP streams transfer data on one mux carrier. One stream keeps transferring after the other closes.                                                    |
| Xray 26.11.9    | TLS WebSocket 21340 / 21341                            | WebSocket path `/graph` and the same VLESS Encryption settings as RAW. Native UDP and XUDP each check both destinations, payloads, and reply addresses. The upstream pair and both substitutions reject wrong keys for each encoding. The targets receive no datagrams. |

The upstream pairs passed all 11 exchanges and both wrong-key checks. Both
Almagest roles passed the same exchanges and wrong-key checks. The packet probes
disable Xray's automatic conversion of high-port UDP to XUDP and explicitly
enable XUDP on the matching outbounds. Xray logs identify the incoming wire
encoding. For Almagest listeners, the graph remaps the source of XUDP sockets so
the UDP target can distinguish them from native UDP sockets.

### IPv6 carrier endpoints

Xray 26.11.9 and Almagest listen and dial on `::1` in the `carrier-reference`
and `carrier-almagest` phases. Bare RAW at 21360 / 21361 sends native UDP. TLS
WebSocket at 21370 / 21371 sends XUDP with SNI `vless.test` and path `/graph`.
Each probe keeps an IPv4 TCP stream open while it sends a datagram to
`[::1]:20660`, checks the payload and reply source in the SOCKS header, then
exchanges more TCP data. The Xray listener logs the VLESS UDP encoding. Both
listeners reject an unknown UUID without reaching the TCP destination. Almagest
exports each client as a TCP-only profile, imports it into a fresh client, and
exchanges TCP payloads through the bracketed IPv6 authority.

### UDP with Encryption, QUIC, and empty-flow REALITY

The `peer_matrix.py` and `peer_matrix_probe.py` fixtures cover the reference
exchange and both Almagest roles. Each successful probe checks the payload at
the destination and the address and port on the reply. Port 53 returns the DNS
response described above. Ports 443 and 20660 return the reversed probe bytes.
With Almagest as the listener, the `Matrix UDP egress` node binds unconnected
UDP sockets to `127.0.0.2`. The target checks for this sender address on the
XUDP probe and for `127.0.0.1` on native UDP probes. This checks the listener's
packet dispatch separately from the source address in the reply.

- **VLESS Encryption** uses Xray 26.11.9 over raw TCP without TLS, empty flow,
  X25519, `native` encryption mode, `1rtt` on the client, and `0s` on the
  server. It sends native UDP to port 53 and XUDP to port 20660. The Xray
  listeners in the reference and Almagest-client exchanges log both commands.
  The Almagest listener accepts both encodings on port 20661. The probes repeat
  port 53 with the other server's X25519 key and check that the datagram stays
  out of the target socket in both directions.
- **V2Ray QUIC** uses sing-box 1.14.4, TLS with ALPN `h3`, empty flow, and
  `packet_encoding: ""` on the sing-box client. Native UDP to ports 53 and 20660
  uses the same listener as TCP. The probes exchange bytes over a TCP stream
  before and after the UDP associations close. The sing-box listener logs native
  UDP for both ports. `TestV2RayQUICPacketStreamClose` also counts the QUIC
  connection and the connected UDP socket at the Almagest listener. It checks
  that a packet stream with a zero-byte write timeout can send after the
  deadline is reset.
- **RAW + REALITY** uses Xray 26.11.9 with SNI `vless.test`, short ID `9a1104`,
  and the Chrome fingerprint (`chrome133` on Almagest). The empty-flow Xray
  reference at port 20670 exchanges native UDP to ports 53 and 443 and XUDP to
  port 20660. The reference and Almagest-client probes check the Xray inbound
  log for those commands. The Almagest listener at port 20672 accepts all three
  destinations with the same empty-flow user.

The same compatibility case repeats the Xray 26.3.27 Vision XUDP fixtures with
and without REALITY. It verifies both the default UDP/443 block and the
`xtls-rprx-vision-udp443` override.

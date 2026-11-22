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

Setup generates a UUID, two X25519 key pairs, a CA, and a server certificate for
each run.

The packet fixtures use separate bare TCP listeners inside the test container.
Each row runs in both directions. A peer client sends two datagrams to a UDP
target on the graph. An Almagest client sends a ping to a target on the peer
network and checks the reply.

| Almagest packet encoding | Reference peer  | Peer outbound settings                                          |
| ------------------------ | --------------- | --------------------------------------------------------------- |
| `native`                 | sing-box 1.12.0 | VLESS with explicit `"packet_encoding": ""`                     |
| `xudp`                   | Xray 25.3.6     | VLESS with mux enabled, `concurrency: -1`, `xudpConcurrency: 1` |

Both Almagest endpoints use `udpEnabled: true`. The case also checks that the
TCP listener leaves its UDP port available.

A SOCKS5 UDP association on the Almagest client sends to two sockets through the
Xray server. Both sockets receive their datagrams before either replies. The
test sends replies in reverse order and checks each source address.

# VLESS client

Connect applications to [Network](@port/left/Network). Connect
[out](@port/right/out) to a Network that can dial the server address. The client
sends the requested destination hostname to the server for resolution. It
supports VLESS version 0 over raw TCP with encryption `none`.

To send datagrams, select **Enable UDP** and match **Packet encoding** to the
server. The default encoding, `native`, sends packets to one destination per TCP
connection. Select `xudp` for a packet socket that can send to several
destinations and report the source of each reply. The client uses TCP on **out**
for both encodings.

Select a secret that contains a UUID in the standard 36-character form. Grant
this node access in Secrets. Revoking the secret closes its connections.

Built-in TLS is enabled by default. Select a TLS verification policy. Set
**Server name (SNI)** if the certificate name differs from the server address.
Set **ALPN** if the peer requires a specific application protocol.

For Vision, set **VLESS flow** to `xtls-rprx-vision` and select the same flow on
the server user. Vision requires TLS 1.3.

For REALITY, select `reality` in **Built-in security**. Enter the server's DNS
name, X25519 public key (unpadded base64url), and short ID. Select the
`chrome120` or `firefox120` fingerprint. The public key verifies the server. The
UUID secret authenticates the VLESS user.

Keep **Built-in TLS** enabled and **Enable UDP** disabled for these profiles.
The short ID accepts zero to eight bytes in hexadecimal.

To use external TLS, disable **Built-in TLS** and connect **out** to a
[TLS wrapper](@docs/node/almagest/TlsWrapper) that dials the server. The VLESS
node sends its UUID and payload in cleartext on this link. Use a bare stream
only on an explicitly trusted path. External TLS cannot support features that
need direct access to the TLS connection, such as Vision and REALITY.

Restore either VLESS example from **Snapshots → Examples**, then send a request
from **HTTP Client**. Each example includes a demo UUID in its database. Only
**VLESS Client** and **VLESS Server** can read it.

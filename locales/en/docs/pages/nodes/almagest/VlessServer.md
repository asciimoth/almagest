# VLESS server

Connect [listen](@port/right/listen) to the Network that accepts clients.
Connect [proxy](@port/right/proxy) to the Network that reaches destinations. The
node publishes its bound address after the listener opens. It accepts VLESS
version 0 TCP connections with an empty flow and decryption `none`.

To accept datagrams, select **Enable UDP** and match **Packet encoding** to the
client. Choose `native` for one destination per stream or `xudp` for addressed
datagrams. **listen** accepts TCP for both. All UDP sockets and destination
lookups use **proxy**. The server closes idle packet associations after one
minute. It accepts up to 256 carrier connections, with up to 16 XUDP
associations per carrier.

Add one row per user. Enter a display name and select a secret containing a
canonical UUID. Grant this node access to each secret. Unavailable, invalid, or
duplicate UUIDs disable the affected rows. The listener stops when no valid
users remain. Credential changes close current sessions before the new user
table takes effect.

Built-in TLS uses the engine's local CA to issue a certificate for the client's
SNI, or the fallback certificate name if the client omits SNI. Both the default
listen host and the default fallback name are `127.0.0.1`. For a client that
connects by IP without SNI, set the fallback name to that IP address. Give
external clients the CA's public certificate. Set ALPN to match the client.
Listener TLS applies only to the connection from the client.

To terminate TLS elsewhere, disable **Built-in TLS** and connect **listen** to a
[TLS wrapper](@docs/node/almagest/TlsWrapper), or use a trusted private link
from an external TLS endpoint. Protect this link because it carries the client
UUID and payload in cleartext. External termination cannot support features that
need direct TLS access, such as Vision and REALITY. See the
[VLESS client example setup](@docs/node/almagest/VlessClient).

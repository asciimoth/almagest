# obfs4 server

Connect [out](@port/right/out) to the network where clients connect. Attach a
TCP service such as a SOCKS server to [Network](@port/left/Network). The service
selects the listen address and port. Each accepted connection completes its
obfs4 handshake on the first read, write, or TCP half-close.

The server uses three node-scoped secrets. To import an existing bridge, copy
each hexadecimal value from its `obfs4_state.json` into a separate secret. Grant
the server node access and select the corresponding secret in its menu.

- **Node ID secret** uses the `node-id` value, with 40 hexadecimal characters.
- **Private key secret** uses the `private-key` value, with 64 hexadecimal
  characters.
- **DRBG seed secret** uses the `drbg-seed` value, with 48 hexadecimal
  characters.

The server generates each missing value and saves its secret name in the
workspace. Clear a selection to generate a replacement for that field. Copy
**Client certificate** to clients after changing the node ID or private key.
Changing only the seed preserves the certificate.

If the server loses access to a selected secret, it stops serving until it can
read valid values again. Older configurations with an inline identity or a
single identity secret migrate to separate secrets on load.

Use a separate identity for each server node. Each node keeps its handshake
replay history in memory across configuration changes. Restarting the node
clears that history. If the history reaches 102,400 entries, the server refuses
new handshakes until entries expire.

**IAT mode** controls outgoing inter-arrival timing. Choose 0 for disabled, 1
for standard, or 2 for paranoid timing.

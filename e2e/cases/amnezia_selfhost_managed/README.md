# Managed Amnezia self-host service

This privileged case runs a local encrypted Amnezia API-v2 gateway, an
`amneziawg-go` peer, and Xray. The `almagest/Amnezia` node uses one outgoing
Network link for the gateway HTTPS request and both tunnel protocols.

The case covers the following behavior.

- service import with a client-generated WireGuard key
- profile address and DNS propagation to VTun
- bidirectional traffic through the managed AmneziaWG tunnel
- DNS resolution through the managed AmneziaWG tunnel
- server-declared TCP and UDP pre-connect actions through the graph network
- a new client key after a secret change, network reattach, TLS recovery, and
  daemon restart
- installation UUID persistence across daemon restart
- a managed menu that omits WireGuard configuration
- a live switch to VLESS with the same activation key and installation UUID
- HTTP and DNS through a pinned TLS Vision connection, verified in the Xray
  access log
- VLESS reconnection after a daemon restart with a fresh tunnel UUID and the
  original installation UUID
- a switch back to WireGuard with a fresh key and no graph edits

The fixture disables random handshake trailers because their 65535-byte maximum
cannot fit in the 65507-byte IPv4 UDP payload limit. The dedicated WGO
compatibility case tests random-trailer interoperability.

The generated client profile uses a fixed loopback listen port. The mock server
learns the generated public key only after import, so the fixed endpoint lets it
initiate the first usable handshake without a client retransmission race.

Run it with:

```sh
E2E_DOCKER_RUN_ARGS=--privileged ./e2e/run.sh amnezia_selfhost_managed
```

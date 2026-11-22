# TorDriver WebTunnel and obfs4 bridges

The case starts a private Tor network on an internal Docker network. TorDriver
selects one WebTunnel bridge. Tor launches Lyrebird as its sandbox-approved
child. Lyrebird uses the attached outbound Network to reach a local TLS endpoint
that forwards to the reference WebTunnel server and the private bridge ORPort.

The bridge advertises a placeholder address. Its HTTPS hostname is covered by
the test certificate and its numeric server address is supplied separately. The
case first checks that TorDriver reports a denied program when the sandbox
template omits its permission. With the approved policy, the case checks
bootstrap, the HTTP response from the private exit, loss of traffic after
detaching the outbound Network, and recovery after reattachment.

The same private network also tests TorDriver's built-in obfs4 client. With only
Tor permitted in the client sandbox, the case switches the node to an obfs4
bridge through its menu. A separate Lyrebird server supplies the certificate,
uses standard inter-arrival timing, and forwards to the private bridge ORPort.
An HTTP request through the Tor exit must succeed while this gateway runs and
fail after it stops.

Run the case with `./e2e/run.sh tor_driver_webtunnel`.

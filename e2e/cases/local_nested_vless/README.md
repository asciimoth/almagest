# local_nested_vless

## Setup

The outer VLESS pair uses WebSocket on the Carrier mock network. Its server
forwards to Transit, where the inner VLESS server listens. The inner client
connects through the outer client. Only the inner server can reach the HTTP and
UDP services on the Service mock network. Setup generates a separate UUID for
each pair.

## Expected behavior

- HTTP returns `nested VLESS response` and the XUDP ping returns
  `pong:nested-vless` through both pairs.
- Removing the outer client's carrier link leaves both VLESS clients waiting for
  their upstream network. Both application requests fail with
  `network is not ready`.
- While disconnected, the inner pair moves from raw TCP to gRPC on a new port.
  The first HTTP and UDP requests succeed after restoring the outer link.
- Restarting the daemon restores the link and the new inner profile. Both
  requests succeed again.

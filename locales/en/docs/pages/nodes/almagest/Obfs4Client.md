# obfs4 client

Connect [out](@port/right/out) to the network that can reach the obfs4 server.
Connect a dialing node to [Network](@port/left/Network). Each TCP dial opens an
obfs4 connection to the requested address. For example, set the SOCKS client's
proxy URL to the address where the remote SOCKS service listens through obfs4.

Copy **Server certificate** from the server menu or the `cert` parameter of a
bridge line. Set **IAT mode** to the bridge's `iat-mode` value. Mode 0 disables
inter-arrival timing. Modes 1 and 2 enable standard and paranoid timing for
outgoing data.

Load **SOCKS over obfs4** from the examples to try the complete path.

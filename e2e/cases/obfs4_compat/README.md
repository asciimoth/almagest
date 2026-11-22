# obfs4 compatibility

The case sends HTTP requests from the Almagest client to the Debian obfs4proxy
server and from the obfs4proxy client to the Almagest server. These peers use
standard inter-arrival timing (mode 1).

Two more requests check the Almagest client against a GOST HTTP proxy with an
obfs4 listener and the Almagest server against a GOST TCP forwarder with an
obfs4 dialer. A fifth request connects an Almagest SOCKS client and server
through obfs4 on a shared mock network. Each request checks the response body.

The mock server starts with a supplied node ID and private key. The case checks
that it generates the missing seed, keeps it across a daemon restart, and
preserves the certificate when the seed changes. It then rotates the private
key, checks its value format and access list, renames it, and sends another
request with the new certificate. Deleting the selected private key disables the
server.

The runner repeats the case with off, auto, and strict daemon isolation.

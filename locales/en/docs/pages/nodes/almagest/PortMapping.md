PortMapping makes a local service available through an attached Network. Connect
its right Network port to the network that clients use.

In the node menu, select TCP (the default) or UDP. Set the listen port and
target port to values from 1 through 65535. A zero port leaves the mapping
inactive. The listen host defaults to `0.0.0.0`. A wildcard uses the address
hints from the attached network. The target host defaults to `127.0.0.1`.

For example, set the listen port to 8080 and the target port to 3000 to expose a
local HTTP service. Clients connect to port 8080 on the attached network.
PortMapping opens a local TCP connection for each client. In UDP mode, it
forwards datagrams and returns replies to the client that sent the request. Each
mapping supports up to 256 active UDP clients and releases a client socket after
one minute of inactivity.

Turn the node off to close the listener and active sessions. Its settings and
network link are available when you turn it on again.

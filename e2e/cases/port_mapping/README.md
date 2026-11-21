# Port mapping

Run the daemon in each isolation mode. Send HTTP requests through a TCP mapping
to a local HTTP server, remove the network link, and restore it. Switch the
mapping to UDP and check the replies to two clients from a local datagram
server. Turn the node off, restart the daemon, and turn it on again.

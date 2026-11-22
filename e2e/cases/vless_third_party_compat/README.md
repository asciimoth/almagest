# VLESS compatibility

The case uses Xray 25.3.6 as the client and the server. It exchanges HTTP
requests over VLESS version 0, TCP, empty flow, and encryption `none`. Each role
runs with built-in TLS, a separate TLS wrapper, and a bare stream inside the
test container. Only the target network can resolve each destination. An
external TLS endpoint also forwards a connection over a private backend link. An
additional Xray client must reject the server when it lacks the test CA.

Setup generates a UUID, CA, and server certificate for each run.

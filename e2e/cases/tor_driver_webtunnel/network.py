# Four directory authorities make the first private consensus reliable. The
# client supplies a torrc template. The bridge starts after the relays.
Authority = Node(tag="a", authority=1, relay=1)
ExitRelay = Node(tag="r", relay=1, exit=1)
BridgeAuthority = Node(tag="bridgeauth", authority=1, bridgeauthority=1, relay=1)
Bridge = Node(tag="br", bridge=1, relay=1, launch_phase=2)
DirectClient = Node(tag="c", client=1, launch_phase=3)

NODES = (
    Authority.getN(4)
    + BridgeAuthority.getN(1)
    + ExitRelay.getN(1)
    + Bridge.getN(1)
    + DirectClient.getN(1)
)

ConfigureNodes(NODES)

// Package amnesianodes provides Amnesia VPN nodes.
//
// Amnesia uses one API client to negotiate an ephemeral WireGuard device or
// a VLESS client. Both share the same TUN, DNS and Network ports. AmnesiaCtrl
// manages one tracked peer on a separate WireGuard node through a wgctrl link.
// Both nodes import profiles through github.com/asciimoth/wgo/amnesia.
package amnesianodes

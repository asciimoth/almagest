package vless

import (
	"context"
	"fmt"
	"net"

	"github.com/xtls/reality"
)

// Graph connections can lack TCP half-close. In that case close the forwarded
// connection when the target finishes, so the other copy can also return.
type realityHalfCloser struct{ net.Conn }

func (c realityHalfCloser) CloseWrite() error { return c.Close() }

func (p *realityProfile) signedServer(ctx context.Context, raw net.Conn, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	cfg := &reality.Config{
		Type: "tcp", ServerNames: p.names, ShortIds: p.ids, PrivateKey: p.privateKey,
		MinClientVer: p.minVersion, MaxClientVer: p.maxVersion, MaxTimeDiff: p.maxTimeDiff,
		Mldsa65Key: p.signingKey, SessionTicketsDisabled: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, network, p.target)
		},
	}

	// XTLS normally probes the target through the host network and caches
	// supplemental record lengths by destination, name and ALPN. A graph
	// handshake uses only its attached network and sends no supplemental
	// records. Scope the upstream cache entries to this handshake.
	cfg.Dest = fmt.Sprintf("graph-%p", cfg)
	for name := range p.names {
		for _, alpn := range []string{"0", "1", "2"} {
			key := cfg.Dest + " " + name + " " + alpn
			reality.GlobalPostHandshakeRecordsLens.Store(key, []int{})
			defer reality.GlobalPostHandshakeRecordsLens.Delete(key)
		}
	}
	if _, ok := raw.(reality.CloseWriteConn); !ok {
		raw = realityHalfCloser{raw}
	}
	return reality.Server(ctx, raw, cfg)
}

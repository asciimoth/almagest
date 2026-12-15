package networknodes

import (
	"context"
	"errors"
	"time"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/gonnect"
	netstackhelpers "github.com/asciimoth/gonnect-netstack/helpers"
	netstackspoofer "github.com/asciimoth/gonnect-netstack/spoofer"
	"github.com/asciimoth/gonnect/tun"
	"github.com/asciimoth/pasta/pasta"
	"golang.org/x/time/rate"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	spooferForwardLogInterval = time.Second
	spooferForwardLogBurst    = 4
)

type spooferRuntime struct {
	ctx      context.Context
	cancel   context.CancelFunc
	stack    *stack.Stack
	endpoint stack.LinkEndpoint
	tun      tun.Tun
}

type spooferTunFailed struct {
	runtime *spooferRuntime
	link    uint64
	err     error
}

func (n *spooferNode) rebuildStack() {
	n.stopStack()
	if n.tun == nil || n.networkPayload.Network == nil {
		_ = n.updateLabel()
		return
	}
	ctx, cancel := context.WithCancel(n.Context())
	// Nil spawner is intentional here; see the Gonnect spawner note in helpers.go.
	stackTun := tun.Detach(n.tun, nil, n.pool)
	runtime := &spooferRuntime{ctx: ctx, cancel: cancel}
	tunLink := n.tunLink
	observedTun := nodekit.NewTunFailureObserver(stackTun, func(err error) {
		// SendInbox takes the workspace lock. Netstack can report while a graph
		// callback already owns that lock, so dispatch the report separately.
		go n.W.SendInbox(pasta.InboxMessage{
			ReceiverNode: n.ID,
			Payload: spooferTunFailed{
				runtime: runtime,
				link:    tunLink,
				err:     err,
			},
		})
	})
	runtime.tun = observedTun
	BindTunResource(n.W, n.ID, 0, observedTun)
	network := n.networkPayload.Network
	networkNode := n.networkNode
	report := func(protocol string, ep stack.TransportEndpointID, err error) {
		n.reportSpooferForwardError(ctx, protocol, ep, networkNode, network, err)
	}

	if err := runtime.launch(n.WorkerSpawner, network, n.config, report); err != nil {
		n.formError = err.Error()
		n.sendForcedMenuSnapshot()
		_ = n.updateLabel()
		return
	}
	n.formError = ""
	n.runtime = runtime
	_ = n.updateLabel()
}

// StartTunForwarder runs the Spoofer TCP and UDP forwarding path for a node
// with its own TUN lifecycle. It takes ownership of device (also on error).
// The caller owns network and must close it to release active connections.
func StartTunForwarder(
	parent context.Context, spawner WorkerSpawner,
	device tun.Tun, network NetworkCloser, mtu int, report func(error),
) (func(), error) {
	ctx, cancel := context.WithCancel(parent)
	rt := &spooferRuntime{ctx: ctx, cancel: cancel, tun: device}
	config := defaultSpooferConfig()
	config.mtu = mtu
	limiter := rate.NewLimiter(rate.Every(spooferForwardLogInterval), spooferForwardLogBurst)
	if err := rt.launch(spawner, network, config, func(_ string, _ stack.TransportEndpointID, err error) {
		if report != nil && ctx.Err() == nil && limiter.Allow() {
			report(err)
		}
	}); err != nil {
		return nil, err
	}
	return rt.stop, nil
}

func (runtime *spooferRuntime) launch(
	spawner WorkerSpawner, network NetworkCloser, config spooferConfig,
	report func(string, stack.TransportEndpointID, error),
) error {
	ctx := runtime.ctx
	opts := &netstackspoofer.Opts{
		PrepareTCP: func(prepareCtx context.Context, ep stack.TransportEndpointID) (netstackspoofer.PreparedTCPHandler, error) {
			return prepareSpooferTCP(prepareCtx, spawner, network, ep, func(err error) {
				report("tcp", ep, err)
			})
		},
		OnTCPError: func(ep stack.TransportEndpointID, err error) {
			report("tcp", ep, err)
		},
		OnUDPConn: func(c gonnect.PacketConn, ep stack.TransportEndpointID) {
			forwardSpooferUDP(ctx, spawner, network, c, ep, func(err error) {
				report("udp", ep, err)
			})
		},
		TCPSendBufferSize:    config.tcpSendBufferSize,
		TCPReceiveBufferSize: config.tcpReceiveBufferSize,
		TTL:                  config.ttl,
		ICMPBurst:            config.icmpBurst,
		ICMPLimit:            config.icmpLimit,
		CongestionControlAlg: config.congestionControlAlg,
		DisableNagle:         config.disableNagle,
		DisableTCPModRecBuff: config.disableTCPModRecBuff,
		TCPKeepAlive:         config.tcpKeepAlive,
		TCPKeepAliveIdle:     time.Duration(config.tcpKeepAliveIdle) * time.Second,
		TCPKeepaliveInterval: time.Duration(config.tcpKeepAliveInterval) * time.Second,
		TCPKeepaliveCount:    config.tcpKeepAliveCount,
		TCPForwardWnd:        config.tcpForwardWnd,
		TCPForwardAttempts:   config.tcpForwardAttempts,
		NetStackOpts: &netstackhelpers.Opts{
			MTU:         config.mtu,
			DisableSACK: config.disableSACK,
		},
	}
	opts.WithTunEndpoint(runtime.tun, config.queueLength)
	st, err := opts.LaunchContext(ctx)
	if err != nil {
		runtime.cancel()
		if opts.Endpoint != nil {
			closeLinkEndpoint(opts.Endpoint)
			waitLinkEndpoint(opts.Endpoint)
		} else {
			_ = runtime.tun.Close()
		}
		return err
	}
	runtime.stack = st
	runtime.endpoint = opts.Endpoint
	return nil
}

func (n *spooferNode) reportSpooferForwardError(
	ctx context.Context,
	protocol string,
	ep stack.TransportEndpointID,
	networkNode uint64,
	network NetworkCloser,
	err error,
) {
	if n == nil || n.Logger == nil || err == nil {
		return
	}
	if ctx != nil && ctx.Err() != nil && errors.Is(err, context.Canceled) {
		return
	}
	n.forwardLogOnce.Do(func() {
		n.forwardLogLimiter = rate.NewLimiter(rate.Every(spooferForwardLogInterval), spooferForwardLogBurst)
	})
	if n.forwardLogLimiter == nil || !n.forwardLogLimiter.Allow() {
		return
	}
	target, ok := spooferEndpointAddress(ep)
	if !ok {
		target = "unknown"
	}
	n.Logger.Debugf(
		"Spoofer %s forwarding failed: target=%s family=%s networkNode=%d network=%T: %v",
		protocol, target, spooferEndpointFamily(ep), networkNode, network, err,
	)
}

func (n *spooferNode) stopStack() {
	rt := n.runtime
	if rt == nil {
		return
	}
	n.runtime = nil
	rt.stop()
}

func (rt *spooferRuntime) stop() {
	rt.cancel()
	if rt.stack != nil {
		rt.stack.Close()
	}
	if rt.endpoint != nil {
		closeLinkEndpoint(rt.endpoint)
		waitLinkEndpoint(rt.endpoint)
	} else if rt.tun != nil {
		_ = rt.tun.Close()
	}
}

func closeLinkEndpoint(endpoint stack.LinkEndpoint) {
	if closer, ok := endpoint.(interface{ Close() }); ok {
		closer.Close()
	}
}

func waitLinkEndpoint(endpoint stack.LinkEndpoint) {
	if waiter, ok := endpoint.(interface{ Wait() }); ok {
		waiter.Wait()
	}
}

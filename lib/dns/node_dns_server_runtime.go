package dnsnodes

import (
	"context"
	"net"
	"time"

	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/gonnect/dns"
	"github.com/asciimoth/pasta/pasta"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
)

var dnsServerNewServer = func(conn net.PacketConn, upstream dns.Interface, spawner gonnect.Spawner, options dns.PacketOptions) dnsServerRuntime {
	return dns.NewServerWithOptions(conn, upstream, spawner, options)
}

type dnsServerRuntime interface {
	dns.Interface
	Attach(dns.Interface)
	Detach()
}

type dnsServerWorker = nodekit.RestartableWorker

type dnsServerWorkerConfig struct {
	config   dnsServerConfig
	network  nodekit.NetworkCloser
	upstream dns.Interface
	spawner  gonnect.Spawner
}

type dnsServerStopped struct {
	worker *dnsServerWorker
}

type dnsServerReady struct {
	id     uint64
	server dnsServerRuntime
	addr   string
}

type dnsServerRuntimeFailed struct {
	id  uint64
	err string
}

type dnsServerLog struct {
	level string
	text  string
}

func (n *dnsServerNode) restartServer() {
	n.restartID++
	id := n.restartID
	n.listenErr = ""
	n.server = nil
	n.Logger.Debug("worker restarting")
	n.appendLog(formular.LogInfo, "worker restarting")
	n.sendLogsBlock()

	old := n.worker
	if old != nil {
		n.worker = nil
		n.stopping = old
		old.Stop()
		go func() {
			<-old.Done()
			n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: dnsServerStopped{worker: old}})
		}()
	}
	if n.formError != "" {
		_ = n.updateLabel()
		return
	}
	if !nodekit.NetworkIsReady(n.network.Network) {
		n.Logger.Debug("waiting for network")
		n.appendLog(formular.LogWarn, "waiting for network")
		n.sendLogsBlock()
		_ = n.updateLabel()
		return
	}

	n.listenHost = n.network.Metadata.UDPListenHost(n.config.network, n.config.host, "")
	listenConfig := n.config
	listenConfig.host = n.listenHost
	cfg := dnsServerWorkerConfig{
		config:   listenConfig,
		network:  n.network.Network,
		upstream: n.upstream,
		spawner:  n.dnsSpawner(),
	}
	if n.stopping != nil {
		_ = n.updateLabel()
		return
	}
	n.startServer(id, cfg)
	_ = n.updateLabel()
}

func (n *dnsServerNode) startServer(id uint64, cfg dnsServerWorkerConfig) {
	addr := cfg.config.addr()
	n.Logger.Debugf("worker starting on %s/%s", cfg.config.network, addr)
	n.appendLog(formular.LogInfo, "worker starting on "+cfg.config.network+"/"+addr)
	n.sendLogsBlock()
	ctx := n.Context()
	worker, err := n.NewRestartableWorker("dns server", func(stop <-chan struct{}) {
		runDNSServerWorker(ctx, n.Logger, n.W, n.ID, stop, id, cfg)
	})
	if err != nil {
		n.listenErr = err.Error()
		_ = n.updateLabel()
		return
	}
	n.worker = worker
}

func (n *dnsServerNode) stopServer() {
	n.stopping = nil
	n.restartID++
	n.server = nil
	n.listenErr = ""
	if n.worker != nil {
		n.Logger.Debug("worker stopping")
		n.worker.Stop()
		n.worker = nil
	}
	_ = n.updateLabel()
}

func (n *dnsServerNode) attachUpstream() {
	if n.server == nil {
		return
	}
	if DNSIsReady(n.upstream) {
		n.server.Attach(n.upstream)
		return
	}
	n.server.Detach()
}

func (n *dnsServerNode) dnsSpawner() gonnect.Spawner {
	if n.WorkerSpawner == nil {
		return nil
	}
	return n.WorkerSpawner
}

func (n *dnsServerNode) onServerReady(payload dnsServerReady) {
	if payload.id != n.restartID || n.worker == nil {
		if payload.server != nil {
			_ = payload.server.Close()
		}
		return
	}
	n.boundAddr = payload.addr
	n.server = payload.server
	n.listenErr = ""
	n.attachUpstream()
	n.appendLog(formular.LogInfo, "listening on "+n.config.network+"/"+payload.addr)
	n.sendLogsBlock()
	_ = n.updateLabel()
}

func (n *dnsServerNode) onServerRuntimeFailed(payload dnsServerRuntimeFailed) {
	if payload.id != n.restartID || n.worker == nil {
		return
	}
	n.server = nil
	if n.network.Metadata.UDPListenHost(n.config.network, n.config.host, "") != n.listenHost {
		n.restartServer()
		return
	}
	n.listenErr = payload.err
	n.appendLog(formular.LogWarn, "server stopped: "+payload.err)
	n.sendLogsBlock()
	_ = n.updateLabel()
}

func runDNSServerWorker(ctx context.Context, logger pasta.Logger, w *pasta.Workspace, node uint64, stop <-chan struct{}, id uint64, cfg dnsServerWorkerConfig) {
	addr := cfg.config.addr()
	for {
		select {
		case <-stop:
			logger.Debug("worker stopped")
			return
		default:
		}

		listenCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			select {
			case <-stop:
				cancel()
			case <-done:
			}
		}()
		conn, err := cfg.network.ListenPacket(listenCtx, cfg.config.network, addr)
		cancel()
		close(done)
		if err != nil {
			logger.Debugf("listen failed on %s/%s: %v", cfg.config.network, addr, err)
			w.SendInbox(pasta.InboxMessage{ReceiverNode: node, Payload: dnsServerRuntimeFailed{id: id, err: err.Error()}})
			sendDNSServerLog(w, node, formular.LogDebug, "listen failed: "+err.Error())
			if !nodekit.SleepOrStopped(stop, time.Second) {
				logger.Debug("worker stopped")
				return
			}
			continue
		}

		errCh := make(chan error, 1)
		reporting := dnsServerPacketConn{PacketConn: conn, errCh: errCh}
		server := dnsServerNewServer(reporting, cfg.upstream, cfg.spawner, dns.PacketOptions{
			RequestTimeout: dnsTimeoutDuration(cfg.config.requestTimeoutMS),
		})
		boundAddr := links.ListenerAddress(addr, conn.LocalAddr())
		logger.Debugf("listening on %s/%s", cfg.config.network, boundAddr)
		w.SendInbox(pasta.InboxMessage{ReceiverNode: node, Payload: dnsServerReady{id: id, server: server, addr: boundAddr}})

		select {
		case <-stop:
			_ = server.Close()
			logger.Debug("worker stopped")
			return
		case err := <-errCh:
			_ = server.Close()
			if err == nil {
				err = net.ErrClosed
			}
			logger.Debugf("server stopped on %s/%s: %v", cfg.config.network, boundAddr, err)
			w.SendInbox(pasta.InboxMessage{ReceiverNode: node, Payload: dnsServerRuntimeFailed{id: id, err: err.Error()}})
			if !nodekit.SleepOrStopped(stop, time.Second) {
				logger.Debug("worker stopped")
				return
			}
		}
	}
}

func sendDNSServerLog(w *pasta.Workspace, node uint64, level, text string) {
	w.SendInbox(pasta.InboxMessage{ReceiverNode: node, Payload: dnsServerLog{level: level, text: text}})
}

type dnsServerPacketConn struct {
	gonnect.PacketConn
	errCh chan<- error
}

func (c dnsServerPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	if err != nil {
		select {
		case c.errCh <- err:
		default:
		}
	}
	return n, addr, err
}

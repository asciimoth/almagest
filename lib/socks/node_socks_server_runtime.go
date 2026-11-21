package socksnodes

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/asciimoth/bufpool"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/gonnect/sysnet"
	"github.com/asciimoth/pasta/pasta"

	"github.com/asciimoth/almagest/lib/links"
)

const (
	socksServerRestartDelay = time.Second
	// socksServerProxyStartGrace gives restored proxy links a short window to
	// deliver their network before the server starts with a rejecting proxy.
	socksServerProxyStartGrace = 250 * time.Millisecond
)

type socksServerWorker = restartableWorker

type socksServerLog struct {
	level string
	text  string
}

type socksServerStopped struct {
	worker *socksServerWorker
}

type socksServerListenStatus struct {
	id        uint64
	listening bool
	label     string
}

// socksServerDeferredStart resumes startup after the proxy-link grace window.
// It lets restore settle without blocking the workspace callback that received
// the listen network.
type socksServerDeferredStart struct {
	id uint64
}

type socksServerWorkerConfig struct {
	config        socksServerConfig
	listenNetwork NetworkCloser
	proxyNetwork  gonnect.Network
	pool          bufpool.Pool
	clientSystem  sysnet.System
	clientExclude []sysnet.Rule
	clientInclude []sysnet.Rule
}

// updateSocksProxy retains the latest proxy hints even when the worker can
// keep its current configuration. Each client bind creates a new socket.
func updateSocksProxy(w *pasta.Workspace, node uint64, event pasta.Event, proxy *NetworkPayload, configuredHost string) bool {
	next, change := links.AcceptNetworkUpdate(w, node, event, *proxy)
	if change == links.NetworkUnchanged {
		return false
	}
	previous := proxy.Metadata.ListenHost(configuredHost, "")
	*proxy = next
	return change == links.NetworkReplaced || next.Metadata.ListenHost(configuredHost, "") != previous
}

func (n *socksServerNode) listenerHosts(previousSOCKS, previousWS string) (socksHost, wsHost string) {
	if n.config.socksPort > 0 {
		socksHost = n.listenMetadata.ListenHost(hostOrDefault(n.config.socksHost), previousSOCKS)
	}
	if n.config.wsPort > 0 {
		wsHost = n.listenMetadata.ListenHost(hostOrDefault(n.config.wsHost), previousWS)
	}
	return
}

func (n *socksServerNode) restartWorker(reason string) {
	n.restartID++
	n.listening = false
	n.socksHost, n.wsHost = n.listenerHosts("", "")
	_ = n.updateLabel()
	n.Logger.Debugf("socks worker restarting: %s", reason)
	n.appendLog(formular.LogDebug, "worker restarting: "+reason)
	n.sendLogsBlock()

	if old := n.worker; old != nil {
		n.worker = nil
		n.stopping = old
		old.Stop()
		go func() {
			<-old.Done()
			n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: socksServerStopped{old}})
		}()
	}
	n.prepareWorkerStart()
}

func (n *socksServerNode) prepareWorkerStart() {
	if n.stopping != nil || n.workerStartBlocked() {
		return
	}
	if n.proxyPayload.Network == nil {
		n.deferWorkerStart(n.restartID)
		return
	}
	n.startWorker()
}

func (n *socksServerNode) startWorkerIfReady() {
	if n.worker == nil && n.stopping == nil && !n.workerStartBlocked() {
		n.startWorker()
	}
}

// workerStartBlocked reports missing required runtime inputs and emits the
// same user-visible log line regardless of which startup path checked it.
func (n *socksServerNode) workerStartBlocked() bool {
	if n.listenNetwork == nil {
		n.Logger.Debug("socks worker waiting for listen network")
		n.appendLog(formular.LogWarn, "waiting for listen network")
		n.sendLogsBlock()
		return true
	}
	if n.proxyPayload.Network == nil && n.PortHasLinks(n.proxy) {
		n.Logger.Debug("socks worker waiting for proxy network")
		n.appendLog(formular.LogWarn, "waiting for proxy network")
		n.sendLogsBlock()
		return true
	}
	return false
}

// deferWorkerStart gives the optional proxy link time to attach during restore.
func (n *socksServerNode) deferWorkerStart(id uint64) {
	n.Logger.Debug("socks worker waiting briefly for proxy link")
	n.appendLog(formular.LogDebug, "waiting briefly for proxy link")
	n.sendLogsBlock()
	go func() {
		timer := time.NewTimer(socksServerProxyStartGrace)
		defer timer.Stop()
		<-timer.C
		n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: socksServerDeferredStart{id: id}})
	}()
}

// workerConfig snapshots the current runtime networks for a worker start. A
// missing proxy network is intentional only when there is no proxy link waiting
// to deliver a network payload.
func (n *socksServerNode) workerConfig() socksServerWorkerConfig {
	proxy := gonnect.Network(&gonnect.RejectNetwork{})
	if n.proxyPayload.Network != nil {
		proxy = n.proxyPayload.Network
	}
	config := n.resolvedPasswordConfig()
	config.defaultListenHost = n.proxyPayload.Metadata.ListenHost(config.defaultListenHost, "")
	config.socksHost, config.wsHost = n.socksHost, n.wsHost
	return socksServerWorkerConfig{
		config:        config,
		listenNetwork: n.listenNetwork,
		proxyNetwork:  proxy,
		pool:          enginePool(n.Runtime),
	}
}

// resolvedPasswordConfig makes a worker-only config copy and overwrites each
// inline password whose selected secret is available. The resolved value never
// enters n.config and therefore cannot be saved or returned in a menu snapshot.
func (n *socksServerNode) resolvedPasswordConfig() socksServerConfig {
	return resolveSocksServerPasswordConfig(n.config, func(name string) (string, bool) {
		return socksSecretValue(&n.NodeBase, name)
	})
}

// resolveSocksServerPasswordConfig copies the user slice before it puts
// resolved secrets into runtime password fields. Failed resolutions preserve
// the corresponding inline fallback.
func resolveSocksServerPasswordConfig(config socksServerConfig, resolve func(string) (string, bool)) socksServerConfig {
	users := config.users
	config.users = append([]socksServerUser(nil), users...)
	for i := range config.users {
		if resolve != nil {
			password, ok := resolve(config.users[i].passwordSecret)
			if !ok {
				continue
			}
			config.users[i].password = password
		}
	}
	return config
}

func (n *socksServerNode) startWorker() {
	n.socksHost, n.wsHost = n.listenerHosts("", "")
	_ = n.updateLabel()
	cfg := n.workerConfig()
	n.Logger.Debug("socks worker starting")
	id := n.restartID
	worker, err := n.NewRestartableWorker("socks server", func(stop <-chan struct{}) {
		runSocksServerWorker(n.Context(), n.Logger, n.W, n.ID, stop, cfg, n.WorkerSpawner, func(listening bool, label string) {
			n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: socksServerListenStatus{id, listening, label}})
		})
	})
	if err != nil {
		return
	}
	n.worker = worker
}

func (n *socksServerNode) stopWorker() {
	n.restartID++
	n.listening = false
	n.stopping = nil
	if n.worker != nil {
		n.Logger.Debug("socks worker stopping")
		n.worker.Stop()
		n.worker = nil
	}
}

func runSocksServerWorker(ctx context.Context, logger pasta.Logger, w *pasta.Workspace, node uint64, stop <-chan struct{}, cfg socksServerWorkerConfig, spawner WorkerSpawner, setListening func(bool, string)) {
	for {
		select {
		case <-stop:
			logger.Debug("socks worker stopped")
			return
		default:
		}

		if !cfg.config.hasListener() {
			sendSocksServerLog(w, node, formular.LogWarn, "no SOCKS listener configured")
			if !sleepOrStopped(stop, socksServerRestartDelay) {
				logger.Debug("socks worker stopped")
				return
			}
			continue
		}

		err := runSocksServerOnce(ctx, logger, w, node, stop, cfg, spawner, setListening)
		if err != nil {
			logger.Debugf("socks server stopped: %v", err)
			sendSocksServerLog(w, node, formular.LogDebug, "server stopped: "+err.Error())
			if setListening != nil {
				setListening(false, "")
			}
		}
		if !sleepOrStopped(stop, socksServerRestartDelay) {
			logger.Debug("socks worker stopped")
			return
		}
	}
}

func runSocksServerOnce(ctx context.Context, logger pasta.Logger, w *pasta.Workspace, node uint64, stop <-chan struct{}, cfg socksServerWorkerConfig, spawner WorkerSpawner, setListening func(bool, string)) error {
	clientPolicy, err := buildLocalProxyClientPolicy(cfg.clientSystem, cfg.clientExclude, cfg.clientInclude)
	if err != nil {
		return fmt.Errorf("build client filter: %w", err)
	}
	if clientPolicy != nil {
		defer clientPolicy.Close() //nolint:errcheck
	}

	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	closers := make([]func(), 0, 2)
	defer func() {
		// A worker generation is not stopped until its listener and accepted
		// client workers have observed cancellation. Otherwise a replacement
		// listener can publish readiness while an old SOCKS BIND control
		// connection is still open.
		cancel()
		for _, closeFn := range closers {
			closeFn()
		}
		workers.Wait()
	}()
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()

	// Nil spawners are intentional here; see the Gonnect spawner note in helpers.go.
	listenNetwork := gonnect.DetachNetwork(cfg.listenNetwork, nil, nil)
	defer listenNetwork.Close() //nolint
	proxyNetwork := gonnect.DetachNetwork(cfg.proxyNetwork, nil, nil)
	defer proxyNetwork.Close() //nolint
	cfg.listenNetwork = listenNetwork
	cfg.proxyNetwork = proxyNetwork

	server := buildSocksGoServer(logger, cfg)
	errs := make(chan error, 2)
	started := 0
	var label string

	if cfg.config.socksPort > 0 {
		addr := net.JoinHostPort(hostOrDefault(cfg.config.socksHost), strconv.Itoa(cfg.config.socksPort))
		ln, err := cfg.listenNetwork.Listen(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("listen failed on %s: %w", addr, err)
		}
		addr = links.ListenerAddress(addr, ln.Addr())
		ln = filterLocalProxyListener(ln, clientPolicy, logger)
		closers = append(closers, func() { _ = ln.Close() })
		started++
		label = addr
		logger.Debugf("socks listening on %s", addr)
		sendSocksServerLog(w, node, formular.LogInfo, "socks listening on "+addr)
		if _, err := spawner.SpawnWg(func() {
			serveSocksListener(ctx, logger, server, ln, errs, spawner, &workers)
		}, &workers, "socks listener"); err != nil {
			return err
		}
	}

	if cfg.config.wsPort > 0 {
		addr := net.JoinHostPort(hostOrDefault(cfg.config.wsHost), strconv.Itoa(cfg.config.wsPort))
		ln, err := cfg.listenNetwork.Listen(ctx, "tcp", addr)
		if err != nil {
			for _, closeFn := range closers {
				closeFn()
			}
			return fmt.Errorf("socks+ws listen failed on %s: %w", addr, err)
		}
		addr = links.ListenerAddress(addr, ln.Addr())
		ln = filterLocalProxyListener(ln, clientPolicy, logger)
		httpServer := &http.Server{
			Handler:           socksWebSocketHandler(ctx, logger, server, cfg.config.wsPath),
			ReadHeaderTimeout: 5 * time.Second,
		}
		closers = append(closers, func() {
			_ = ln.Close()
			_ = httpServer.Shutdown(context.Background())
		})
		started++
		if label == "" {
			label = "ws " + addr
		}
		logger.Debugf("socks+ws listening on %s%s", addr, cfg.config.wsPath)
		sendSocksServerLog(w, node, formular.LogInfo, "socks+ws listening on "+addr+cfg.config.wsPath)
		if _, err := spawner.SpawnWg(func() {
			err := httpServer.Serve(ln)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs <- err
			}
		}, &workers, "socks websocket server"); err != nil {
			return err
		}
	}

	if started == 0 {
		return errors.New("no SOCKS listener configured")
	}
	if setListening != nil {
		setListening(true, label)
	}

	select {
	case <-stop:
		logger.Debug("socks worker stopped")
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case err := <-errs:
		return err
	}
}

func sendSocksServerLog(w *pasta.Workspace, node uint64, level, text string) {
	w.SendInbox(pasta.InboxMessage{ReceiverNode: node, Payload: socksServerLog{level: level, text: text}})
}

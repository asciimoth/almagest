package httpnodes

import (
	"sync"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
)

func TestHTTPServerRestartWaitsForPreviousWorker(t *testing.T) {
	spawner := &httpServerTestSpawner{}
	stopSeen := make(chan struct{})
	release := make(chan struct{})
	old, err := nodekit.NewRestartableWorker(spawner, func(stop <-chan struct{}) {
		<-stop
		close(stopSeen)
		<-release
	}, "old HTTP server")
	if err != nil {
		t.Fatalf("NewRestartableWorker: %v", err)
	}

	logFactory := logging.NewDebugLogFactory(32)
	w := pasta.NewWorkspace(logFactory)
	t.Cleanup(w.Close)
	n := &httpServerNode{
		NodeBase: NodeBase{
			Logger:        logFactory.NodeLogger(1, NodeTypeHTTPServer),
			W:             w,
			ID:            1,
			WorkerSpawner: spawner,
		},
		host:     DefaultHTTPServerHost,
		metadata: links.NetworkMetadata{AddrHints: []string{"127.0.0.1"}},
		port:     18080,
		network:  gonnect.DetachNetwork(gonnect.NewLoopbackNetwork(), nil, nil),
		worker:   old,
		netp:     1,
	}
	t.Cleanup(func() { _ = n.network.Close() })

	n.restartWorker()
	select {
	case <-stopSeen:
	case <-time.After(time.Second):
		t.Fatal("previous worker did not receive stop")
	}
	n.response = "new response"
	n.restartWorker()
	if err := n.OnEvent(pasta.Event{ReceiverPort: n.netp, Payload: links.NetworkMetadata{
		AddrHints: []string{"127.0.0.2", "127.0.0.1"},
	}}, TypeNetwork, nil, "right"); err != nil {
		t.Fatal(err)
	}

	if got := spawner.Count("http server"); got != 0 {
		t.Fatalf("replacement workers started before previous worker stopped = %d, want 0", got)
	}
	if n.worker != old || !n.workerStopping {
		t.Fatal("previous worker was not retained while stopping")
	}

	close(release)
	select {
	case <-old.Done():
	case <-time.After(time.Second):
		t.Fatal("previous worker did not stop")
	}
	if err := n.OnInbox(pasta.InboxMessage{Payload: httpServerStart{previous: old}}); err != nil {
		t.Fatalf("OnInbox: %v", err)
	}
	if got := spawner.Count("http server"); got != 1 {
		t.Fatalf("replacement HTTP server workers = %d, want 1", got)
	}
	if n.worker == nil || n.worker == old || n.workerStopping {
		t.Fatal("current worker did not start after the previous worker stopped")
	}
	t.Cleanup(n.stopWorker)
	if n.listenHost != "127.0.0.2" {
		t.Fatalf("replacement listener selected %q after a hint update during shutdown", n.listenHost)
	}
}

type httpServerTestSpawner struct {
	mu      sync.Mutex
	workers int
	names   map[string]int
}

func (s *httpServerTestSpawner) Spawn(worker func(), name string) (uint64, error) {
	s.mu.Lock()
	s.workers++
	if s.names == nil {
		s.names = make(map[string]int)
	}
	s.names[name]++
	id := uint64(s.workers)
	s.mu.Unlock()
	go worker()
	return id, nil
}

func (s *httpServerTestSpawner) SpawnWg(worker func(), waitgroup *sync.WaitGroup, name string) (uint64, error) {
	s.mu.Lock()
	s.workers++
	if s.names == nil {
		s.names = make(map[string]int)
	}
	s.names[name]++
	id := uint64(s.workers)
	s.mu.Unlock()
	waitgroup.Add(1)
	go func() {
		defer waitgroup.Done()
		worker()
	}()
	return id, nil
}

func (s *httpServerTestSpawner) Count(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.names[name]
}

func TestHTTPServerReusesHintUntilAddressDisappearsOrListenerFails(t *testing.T) {
	logFactory := logging.NewDebugLogFactory(32)
	w := pasta.NewWorkspace(logFactory)
	t.Cleanup(w.Close)
	network := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = network.Close() })
	n := &httpServerNode{
		NodeBase: NodeBase{W: w, ID: 1, Logger: logFactory.NodeLogger(1, NodeTypeHTTPServer)},
		host:     DefaultHTTPServerHost,
		port:     DefaultHTTPServerPort,
		netp:     1,
		network:  network,
	}
	update := func(want string, hints ...string) {
		t.Helper()
		err := n.OnEvent(pasta.Event{ReceiverPort: n.netp, Payload: links.NetworkMetadata{AddrHints: hints}}, TypeNetwork, nil, "right")
		if err != nil || n.listenHost != want {
			t.Fatalf("selected host = %q, want %q, error = %v", n.listenHost, want, err)
		}
	}
	update("192.0.2.1", "2001:db8::1", "server.test", "192.0.2.1")
	generation := n.generation
	status := func(generation uint64, listening bool) {
		t.Helper()
		if err := n.OnInbox(pasta.InboxMessage{Payload: httpServerListenStatus{generation: generation, listening: listening}}); err != nil {
			t.Fatal(err)
		}
	}
	status(generation, true)
	update("192.0.2.1", "192.0.2.2", "192.0.2.1")
	if n.generation != generation {
		t.Fatal("a higher priority hint restarted an existing listener")
	}
	status(generation-1, false)
	if n.listenHost != "192.0.2.1" {
		t.Fatalf("obsolete failure selected %q", n.listenHost)
	}
	status(generation, false)
	if n.listenHost != "192.0.2.2" {
		t.Fatalf("current failure selected %q, want 192.0.2.2", n.listenHost)
	}
	// A hint can arrive after a failed bind, while the worker waits to retry.
	status(n.generation, true)
	status(n.generation, false)
	update("192.0.2.3", "192.0.2.3", "192.0.2.2")
	update("server.test", "2001:db8::1", "server.test")
	update("2001:db8::1", "2001:db8::1")
	status(n.generation, true)
	update("192.0.2.1", "2001:db8::1", "192.0.2.1")
	update("0.0.0.0")
	if err := n.OnLinkRemoved(0, n.netp, TypeNetwork, "right"); err != nil {
		t.Fatal(err)
	}
	if n.network != nil || len(n.metadata.AddrHints) != 0 || n.host != DefaultHTTPServerHost {
		t.Fatal("disconnect did not clear the received attachment and retain the configured host")
	}
}

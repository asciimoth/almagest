package httpnodes

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
)

func TestNetCheckDefaultPlanAndValidation(t *testing.T) {
	cfg, err := parseCheckConfig("{}")
	if err != nil || cfg.Locations < 2 || len(cfg.Resources) <= cfg.Locations {
		t.Fatalf("default plan: %+v, %v", cfg, err)
	}
	for _, r := range cfg.Resources {
		if r.Ping == "" || r.Upload == "" || r.Download == "" {
			t.Fatalf("incomplete default resource: %+v", r)
		}
	}
	for _, raw := range []string{"null", "{}{}", `{"resources":[]}`, `{"locations":0}`, `{"extra":true}`, `{"resources":[{"name":"test","ping":"file:///etc/hosts"}]}`} {
		if _, err := parseCheckConfig(raw); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestNetCheckFallbackAndMeasurements(t *testing.T) {
	network := gonnect.DetachNetwork(gonnect.DefaultNetwork(nil), nil, nil)
	defer func() { _ = network.Close() }()
	var uploads, pings atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow":
			<-r.Context().Done()
		case "/distant", "/near", "/middle":
			switch r.URL.Path {
			case "/distant":
				time.Sleep(80 * time.Millisecond)
			case "/middle":
				time.Sleep(35 * time.Millisecond)
			}
			pings.Add(1)
			w.WriteHeader(204)
		case "/file":
			_, _ = w.Write(make([]byte, netCheckBytes))
		case "/short":
			_, _ = io.WriteString(w, "short")
		case "/post":
			n, err := io.Copy(io.Discard, r.Body)
			if err != nil || r.Method != http.MethodPost || n != netCheckBytes {
				w.WriteHeader(400)
				return
			}
			uploads.Add(1)
			w.WriteHeader(204)
		default:
			w.WriteHeader(503)
		}
	}))
	defer server.Close()
	base := server.URL
	cfg := checkConfig{Locations: 2, Resources: []checkResource{
		{"Distant", base + "/distant", base + "/file", base + "/post"},
		{"Timeout", base + "/slow", base + "/bad", base + "/bad"},
		{"Near", base + "/near", base + "/short", base + "/post"},
		{"Middle", base + "/middle", base + "/file", base + "/post"},
		{"No ping", "", base + "/file", base + "/post"},
	}}
	var last checkUpdate
	var report strings.Builder
	runNetCheck(t.Context(), network, nil, cfg, 200*time.Millisecond, func(update checkUpdate) {
		if strings.Contains(update.current, "://") || strings.Contains(update.line, "://") {
			t.Fatalf("URL appeared in menu: %+v", update)
		}
		if update.progress < last.progress {
			t.Error("progress decreased")
		}
		report.WriteString(update.line + "\n")
		last = update
	})
	if !last.done || last.progress != 100 || last.current != "Complete · 7 passed, 2 failed" || uploads.Load() != 2 || pings.Load() != 6 {
		t.Fatalf("completion %+v, report %s", last, report.String())
	}
	for _, want := range []string{"\n  First  ", "\n  Second  ", "\n  Connection  reused", "timeout", "5 of 1048576", "\n  Speed  ", "Mbit/s\n  Data  1048576 bytes\n  Time  ", "\n  Selection ping  "} {
		if !strings.Contains(report.String(), want) {
			t.Errorf("missing %q in %s", want, report.String())
		}
	}
	// Every ping is reported; the failed short download falls back to Distant.
	// Upload starts its own ranked pass, so Near is still eligible.
	wantOrder := []string{"Ping · Distant", "Ping · Timeout", "Ping · Near", "Ping · Middle",
		"FAIL  Download · Near", "PASS  Download · Middle", "PASS  Download · Distant",
		"PASS  Upload · Near", "PASS  Upload · Middle"}
	remaining := report.String()
	for _, want := range wantOrder {
		_, after, found := strings.Cut(remaining, want)
		if !found {
			t.Fatalf("missing or out of order %q in %s", want, report.String())
		}
		remaining = after
	}
	if strings.Contains(report.String(), " · No ping") || strings.Contains(report.String(), "Upload · Distant") {
		t.Fatal("continued past transfer quota")
	}

	// A private speed service can still be useful when ping is unavailable.
	cfg = checkConfig{Locations: 2, Resources: []checkResource{
		{"Failed ping", base + "/bad", base + "/file", ""},
		{"Download only", "", base + "/file", ""},
	}}
	report.Reset()
	runNetCheck(t.Context(), network, nil, cfg, time.Second, func(update checkUpdate) {
		report.WriteString(update.line + "\n")
		last = update
	})
	if !strings.Contains(report.String(), "PASS  Download · Failed ping") ||
		!strings.Contains(report.String(), "PASS  Download · Download only") ||
		last.current != "Complete · 2 passed, 1 failed" || last.progress != 100 {
		t.Fatalf("unranked fallbacks: %+v, %s", last, report.String())
	}
}

func TestNetCheckMenuAndNetworkReplacement(t *testing.T) {
	spawner := &fetchAddrTestSpawner{}
	w := pasta.NewWorkspace(logging.NewDebugLogFactory(256))
	network := gonnect.NewLoopbackNetwork()
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	listener, err := network.Listen(t.Context(), "tcp", "127.0.0.1:18743")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(response http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/pending" {
			started <- struct{}{}
			select {
			case <-r.Context().Done():
				return
			case <-release:
			}
		}
		response.WriteHeader(204)
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	defer close(release)
	defer func() { w.Close(); spawner.wait(t); _ = network.Close() }()
	for _, c := range []pasta.NodeClass{NetCheckClass{Runtime: fetchAddrTestRuntime{ctx: t.Context(), spawner: spawner}}, fetchAddrTestNetworkClassDef{network: network}} {
		if err := w.AddNodeClass(c); err != nil {
			t.Fatal(err)
		}
	}
	h := &fetchAddrHarness{w: w, t: t}
	h.network = h.addNode(fetchAddrTestNetworkClass, "path")
	id := h.addNode(NodeTypeNetCheck, "check")
	state, sub := testkit.SubscribeMenuState(t, w)
	defer w.UnsubscribeNotifications(sub)
	w.SubscribeNodeMenu(id, sub)
	item := func(block, field string) formular.Item { return configFieldItem(t, state, id, block, field) }
	field := func(name string, value any) {
		w.SendNodeFormularMsg(id, formular.FieldUpdateMessage{
			MessageBase: formular.MessageBase{Type: formular.MessageFieldUpdate, MenuID: pasta.NodeMenuID(id)}, Field: formular.FieldRef{BlockID: "check", FieldID: name}, Value: value,
		})
	}
	if !item("check", "check").Inactive || item("check", "configuration").Value != "{}" {
		t.Fatal("incorrect initial menu")
	}
	link := h.linkNetworkTo(id)
	setPing := func(path string) {
		cfg := fmt.Sprintf(`{"locations":1,"resources":[{"name":"Local","ping":"http://%s/%s"}]}`, listener.Addr(), path)
		field("configuration", cfg)
	}
	setPing("pending")
	field("connectionTimeoutSeconds", 2)
	field("configuration", "{")
	if !item("check", "check").Inactive {
		t.Fatal("invalid draft enabled Check")
	}
	saved := configer.NewMemory(nil)
	if err := w.SaveConfig(saved); err != nil {
		t.Fatal(err)
	}
	restored, err := (NetCheckClass{}).NewNode(saved.View(configer.Path{"check"}))
	if err != nil {
		t.Fatal(err)
	}
	n := restored.(*netCheckNode)
	if !strings.Contains(n.raw, "/pending") || n.timeout != 2 {
		t.Fatalf("restored config %s, timeout %d", n.raw, n.timeout)
	}
	setPing("pending")
	h.pressCheckFor(id)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("check did not start")
	}
	if !item("check", "check").Inactive || !strings.Contains(item("result", "current").Value.(string), "Local") {
		t.Fatal("missing active test or enabled button")
	}
	h.pressCheckFor(id)
	w.RemoveLink(link)
	spawner.wait(t)
	if got := item("result", "current").Value; got != "Waiting for network" {
		t.Fatalf("after detach: %v", got)
	}
	if len(started) != 0 {
		t.Fatal("duplicate check started")
	}
	h.linkNetworkTo(id)
	setPing("empty")
	h.pressCheckFor(id)
	spawner.wait(t)
	if got := item("result", "report").Value; !strings.Contains(got.(string), "PASS  Ping") || strings.Contains(got.(string), "pending") {
		t.Fatalf("report: %v", got)
	}
	if item("check", "check").Inactive || *item("result", "progress").Progress != 100 {
		t.Fatal("incorrect final menu")
	}
}

package debugnodes

import (
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
)

// pulseSink exposes delivered events through a channel so the timer test does
// not read node fields outside the workspace lock.
type pulseSink struct {
	pasta.BasicNode
	events chan struct{}
}

func (*pulseSink) PreLinkAdd(uint64, string, string) error { return nil }
func (n *pulseSink) OnEvent(event pasta.Event, _ string, _ []string, _ string) error {
	if _, ok := event.Payload.(std.Trigger); ok {
		n.events <- struct{}{}
	}
	return nil
}

func TestPulseToggleEmitsAndStops(t *testing.T) {
	w := pasta.NewWorkspace(logging.NewDebugLogFactory(64))
	t.Cleanup(w.Close)
	if err := w.AddNodeClass(pulseClass{}); err != nil {
		t.Fatal(err)
	}
	id, err := w.AddNodeByClass(nodeTypePulse)
	if err != nil {
		t.Fatal(err)
	}
	sink := &pulseSink{events: make(chan struct{}, 10)}
	sinkID, err := w.AddNode(sink, "test/Sink")
	if err != nil {
		t.Fatal(err)
	}
	input, err := w.AddPort(pasta.Port{Node: sinkID, Direction: "left", Name: "Trigger", Types: []string{std.TypeTrigger}})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, _ := w.NodeSnapshot(id)
	if snapshot.On == nil || *snapshot.On {
		t.Fatalf("initial On = %v", snapshot.On)
	}
	if _, _, err := w.AddLink(snapshot.RightPorts[0], input); err != nil {
		t.Fatal(err)
	}
	if len(sink.events) != 0 {
		t.Fatal("off node emitted a pulse")
	}
	if err := w.SetNodeOn(id, true); err != nil {
		t.Fatal(err)
	}
	if len(sink.events) != 1 {
		t.Fatal("missing immediate pulse")
	}
	<-sink.events
	select {
	case <-sink.events:
	case <-time.After(3 * time.Second):
		t.Fatal("missing timed pulse")
	}
	if err := w.SetNodeOn(id, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sink.events:
		t.Fatal("pulse after switching off")
	case <-time.After(1100 * time.Millisecond):
	}
	if err := w.SetNodeOn(id, true); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sink.events:
	case <-time.After(time.Second):
		t.Fatal("missing pulse after restart")
	}
	w.RemoveNode(id)
	select {
	case <-sink.events:
		t.Fatal("pulse after removal")
	case <-time.After(1100 * time.Millisecond):
	}
}

func TestPulseRestoreStartsAfterLinksAndStopsOnClose(t *testing.T) {
	cfg := configer.NewMemory(map[string]any{
		"Pulse": map[string]any{"Class": nodeTypePulse, "On": true, "Links": []any{"Trigger -> [Popup] Trigger"}},
		"Popup": map[string]any{"Class": std.NodeTypePopUp},
	})
	w, err := pasta.WorkspaceFromConfig([]pasta.NodeClass{pulseClass{}, std.PopUpClass{}}, cfg, logging.NewDebugLogFactory(64))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	id, _ := w.NodeIDByName("Popup")
	snapshot, _ := w.NodeSnapshot(id)
	if len(snapshot.Popups) != 1 {
		t.Fatalf("restored pulse did not reach linked popup: %#v", snapshot)
	}
	w.Close()
}

// Hold the workspace lock while switching so periodic ticks cannot affect the count.
func TestPulseRepeatedSwitchAndReenable(t *testing.T) {
	w := pasta.NewWorkspace(logging.NewDebugLogFactory(64))
	t.Cleanup(w.Close)
	if err := w.AddNodeClass(pulseClass{}); err != nil {
		t.Fatal(err)
	}
	id, err := w.AddNodeByClass(nodeTypePulse)
	if err != nil {
		t.Fatal(err)
	}
	w.Lock()
	defer w.Unlock()
	for _, step := range []struct {
		on    bool
		label string
	}{
		{true, "on · 1 pulses"}, {true, "on · 1 pulses"},
		{false, "off · 1 pulses"}, {false, "off · 1 pulses"},
		{true, "on · 2 pulses"}, {false, "off · 2 pulses"},
	} {
		if err := w.SetNodeOnLocked(id, step.on); err != nil {
			t.Fatal(err)
		}
		s, _ := w.NodeSnapshotLocked(id)
		if s.On == nil || *s.On != step.on || s.Label != step.label {
			t.Fatalf("set on=%t: got %#v, want label %q", step.on, s, step.label)
		}
	}
	if err := w.SetNodeOnEnabledLocked(id, false); err != nil {
		t.Fatal(err)
	}
	if err := w.SetNodeOnLocked(id, true); err != nil {
		t.Fatal(err)
	}
	s, _ := w.NodeSnapshotLocked(id)
	if s.On != nil || s.Label != "off · 2 pulses" {
		t.Fatalf("hidden switch ran a pulse: %#v", s)
	}
	if err := w.SetNodeOnEnabledLocked(id, true); err != nil {
		t.Fatal(err)
	}
	s, _ = w.NodeSnapshotLocked(id)
	if s.On == nil || !*s.On || s.Label != "on · 3 pulses" {
		t.Fatalf("switch did not resume with stored value: %#v", s)
	}
}

// A saved pulse can load before its debug class is registered. Its latest
// switch position must reach the live implementation after its links are ready.
func TestPulsePlaceholderRestoresLatestSwitch(t *testing.T) {
	for _, tc := range []struct {
		name string
		on   bool
	}{
		{"start", true}, {"stay_off", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := configer.NewMemory(map[string]any{
				"Pulse": map[string]any{"Class": nodeTypePulse, "On": !tc.on, "Links": []any{"Trigger -> [Popup] Trigger"}},
				"Popup": map[string]any{"Class": std.NodeTypePopUp},
			})
			w, err := pasta.WorkspaceFromConfig([]pasta.NodeClass{std.PopUpClass{}}, cfg, logging.NewDebugLogFactory(64))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(w.Close)
			id, _ := w.NodeIDByName("Pulse")
			if err := w.SetNodeOn(id, tc.on); err != nil {
				t.Fatal(err)
			}
			s, _ := w.NodeSnapshot(id)
			if !s.Placeholder || s.On == nil || *s.On != tc.on {
				t.Fatalf("placeholder snapshot: %#v", s)
			}
			if err := w.AddNodeClass(pulseClass{}); err != nil {
				t.Fatal(err)
			}
			s, _ = w.NodeSnapshot(id)
			if s.Placeholder || s.On == nil || *s.On != tc.on {
				t.Fatalf("live snapshot: %#v", s)
			}
			popup, _ := w.NodeIDByName("Popup")
			result, _ := w.NodeSnapshot(popup)
			if emitted := len(result.Popups) > 0; emitted != tc.on {
				t.Fatalf("restored on=%t, got %d pulses", tc.on, len(result.Popups))
			}
		})
	}
}

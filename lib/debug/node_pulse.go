package debugnodes

import (
	"fmt"
	"time"

	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
)

const nodeTypePulse = "almagest/DebugPulse"

// pulseClass demonstrates the workspace toggle without a custom menu field.
// Its output can drive any node that accepts pasta/trigger events.
type pulseClass struct{}

func (pulseClass) ClassName() string        { return nodeTypePulse }
func (pulseClass) ShortDescription() string { return "DEBUG timed trigger pulses" }
func (pulseClass) LongDescription() string {
	return "Turn On to emit a trigger immediately, then once per second. Turn Off to stop. The node label shows the pulse count. Connect Trigger to a trigger input to run another node."
}
func (pulseClass) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{OnEnabled: true, PrimaryType: std.TypeTrigger, InitialPorts: []pasta.Port{
		{Direction: "right", Name: "Trigger", Types: []string{std.TypeTrigger}},
	}}
}
func (pulseClass) NewNode(configer.Config, ...*pasta.NodeClassState) (pasta.Node, error) {
	return &pulseNode{}, nil
}

// All pulseNode state, including timer callbacks, uses the workspace lock.
// A generation check rejects callbacks from an earlier on/off cycle.
type pulseNode struct {
	pasta.BasicNode
	w          *pasta.Workspace
	id         uint64
	out        uint64
	count      uint64
	generation uint64
	timer      *time.Timer
	active     bool
	stopped    bool
}

func (n *pulseNode) OnInit(w *pasta.Workspace, _ pasta.Logger, id uint64, _ string, data *pasta.NodeInitData, _, _, _, _ bool) error {
	n.w, n.id = w, id
	if data != nil && len(data.RightPorts) > 0 {
		n.out = data.RightPorts[0]
	}
	return w.SetNodeLabelLocked(id, "off")
}

func (n *pulseNode) PreLinkAdd(port uint64, typ, direction string) error {
	if port != n.out || typ != std.TypeTrigger || direction != "right" {
		return pasta.LinkTypeErr(typ)
	}
	return nil
}

// OnToggle starts and stops the timer after the workspace has become ready.
func (n *pulseNode) OnToggle(on bool) error {
	n.cancelTimer()
	n.active = on
	if !on {
		return n.w.SetNodeLabelLocked(n.id, fmt.Sprintf("off · %d pulses", n.count))
	}
	n.pulse()
	n.schedule()
	return nil
}

func (n *pulseNode) OnStop() {
	n.stopped = true
	n.active = false
	n.cancelTimer()
}

func (n *pulseNode) cancelTimer() {
	n.generation++
	if n.timer != nil {
		n.timer.Stop()
		n.timer = nil
	}
}

func (n *pulseNode) schedule() {
	generation := n.generation
	n.timer = time.AfterFunc(time.Second, func() {
		n.w.Lock()
		defer n.w.Unlock()
		if n.stopped || !n.active || n.generation != generation {
			return
		}
		n.pulse()
		n.schedule()
	})
}

func (n *pulseNode) pulse() {
	n.count++
	_ = n.w.SetNodeLabelLocked(n.id, fmt.Sprintf("on · %d pulses", n.count))
	if port, ok := n.w.PortSnapshotLocked(n.out); ok {
		for _, link := range port.Links {
			n.w.EmitEventLocked(n.id, link, std.Trigger{})
		}
	}
}

package almagest

import (
	"context"
	"errors"
	"testing"

	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/pasta/pasta"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/logging"
)

// All fixtures use the same type. Only the node callback defines capacity;
// this catches implementations that infer limits from type or port direction.
type replacementClass struct {
	name        string
	left, right bool
	busy        error
	limit       int
}

func (c replacementClass) ClassName() string      { return "test/" + c.name }
func (replacementClass) ShortDescription() string { return "Link replacement test" }
func (replacementClass) LongDescription() string  { return "Link replacement test" }
func (replacementClass) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{InitialPorts: []pasta.Port{
		{Direction: "left", Name: "In", Types: []string{pasta.AnyType}},
		{Direction: "right", Name: "Out", Types: []string{pasta.AnyType}},
	}}
}
func (c replacementClass) NewNode(configer.Config, ...*pasta.NodeClassState) (pasta.Node, error) {
	return &replacementNode{class: c}, nil
}

type replacementNode struct {
	pasta.BasicNode
	class replacementClass
	w     *pasta.Workspace
}

func (n *replacementNode) OnInit(w *pasta.Workspace, _ pasta.Logger, _ uint64, _ string, _ *pasta.NodeInitData, _, _, _, _ bool) error {
	n.w = w
	return nil
}
func (n *replacementNode) PreLinkAdd(port uint64, _, direction string) error {
	p, _ := n.w.PortSnapshotLocked(port)
	if len(p.Links) >= max(1, n.class.limit) && ((direction == "left" && n.class.left) || (direction == "right" && n.class.right)) {
		return n.class.busy
	}
	return nil
}

func replacementEngine(t *testing.T) Engine {
	t.Helper()
	e, err := BuildEngine(context.Background(), configer.NewMemory(nil), logging.NewDebugLogFactory(8),
		newEngineTestDebugSystem(), nil, nil, nil, nil, []pasta.NodeClass{
			replacementClass{name: "Multi"},
			replacementClass{name: "Left", left: true, busy: pasta.ErrLinkDup},
			replacementClass{name: "Right", right: true, busy: links.ErrWGCtrlPortBusy},
			replacementClass{name: "Both", left: true, right: true, busy: links.ErrTunPortBusy},
			replacementClass{name: "Reject", right: true, busy: pasta.ErrLinkType},
			replacementClass{name: "Limited", left: true, right: true, busy: pasta.ErrLinkDup, limit: 2},
		}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

func replacementPorts(t *testing.T, e Engine, class string) (left, right uint64) {
	t.Helper()
	id, err := e.AddNode(MainWorkspace, class, "")
	if err != nil {
		t.Fatal(err)
	}
	node, _ := e.NodeSnapshot(MainWorkspace, id)
	return node.LeftPorts[0], node.RightPorts[0]
}

func replacementAdd(t *testing.T, e Engine, a, b uint64) uint64 {
	t.Helper()
	id, _, err := e.AddLink(MainWorkspace, a, b)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestEngineAddLinkReplacing(t *testing.T) {
	for _, tc := range []struct {
		name, leftClass, rightClass string
		replaceLeft, replaceRight   bool
	}{
		{"left", "test/Left", "test/Multi", true, false},
		{"right", "test/Multi", "test/Right", false, true},
		{"both", "test/Both", "test/Both", true, true},
		{"multi", "test/Multi", "test/Multi", false, false},
	} {
		for _, reverse := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "", true: "/reverse"}[reverse], func(t *testing.T) {
				e := replacementEngine(t)
				left, _ := replacementPorts(t, e, tc.leftClass)
				_, right := replacementPorts(t, e, tc.rightClass)
				oldLeft, oldRight := replacementPorts(t, e, "test/Multi")
				leftLink := replacementAdd(t, e, left, oldRight)
				rightLink := replacementAdd(t, e, right, oldLeft)
				a, b := left, right
				if reverse {
					a, b = b, a
				}
				id, _, err := e.AddLinkReplacing(MainWorkspace, a, b)
				if err != nil || id == 0 {
					t.Fatalf("replacement = %d, %v", id, err)
				}
				for oldID, replaced := range map[uint64]bool{leftLink: tc.replaceLeft, rightLink: tc.replaceRight} {
					if _, exists := e.LinkSnapshot(MainWorkspace, oldID); exists == replaced {
						t.Fatalf("old link %d exists = %t, replaced = %t", oldID, exists, replaced)
					}
				}
				// A second drop on the same pair is a no-op, including its ID.
				if again, _, err := e.AddLinkReplacing(MainWorkspace, b, a); err != nil || again != id {
					t.Fatalf("duplicate drop = %d, %v; want %d", again, err, id)
				}
			})
		}
	}
}

func TestEngineAddLinkReplacingPreservesMultiLinks(t *testing.T) {
	e := replacementEngine(t)
	left, _ := replacementPorts(t, e, "test/Multi")
	_, right := replacementPorts(t, e, "test/Right")
	oldLeft, _ := replacementPorts(t, e, "test/Multi")
	replacementAdd(t, e, right, oldLeft)
	var keep []uint64
	for range 3 {
		_, peer := replacementPorts(t, e, "test/Multi")
		keep = append(keep, replacementAdd(t, e, left, peer))
	}
	if _, _, err := e.AddLinkReplacing(MainWorkspace, left, right); err != nil {
		t.Fatal(err)
	}
	for _, id := range keep {
		if _, ok := e.LinkSnapshot(MainWorkspace, id); !ok {
			t.Fatalf("multi-link port lost link %d", id)
		}
	}
}

func TestEngineAddLinkReplacingRestoresOnFailure(t *testing.T) {
	for _, cause := range []string{"cycle", "rejection"} {
		t.Run(cause, func(t *testing.T) {
			e := replacementEngine(t)
			left, backRight := replacementPorts(t, e, "test/Left")
			class := "test/Multi"
			if cause == "rejection" {
				class = "test/Reject"
			}
			backLeft, right := replacementPorts(t, e, class)
			oldLeft, oldRight := replacementPorts(t, e, "test/Multi")
			replacementAdd(t, e, left, oldRight)
			var preserved uint64
			if cause == "cycle" {
				preserved = replacementAdd(t, e, backLeft, backRight)
			} else {
				preserved = replacementAdd(t, e, right, oldLeft)
			}
			if _, _, err := e.AddLinkReplacing(MainWorkspace, left, right); err == nil {
				t.Fatal("invalid replacement succeeded")
			}
			if !e.PortsConnected(MainWorkspace, left, oldRight) || e.PortsConnected(MainWorkspace, left, right) {
				t.Fatal("failed replacement did not restore the previous connection")
			}
			if _, exists := e.LinkSnapshot(MainWorkspace, preserved); !exists {
				t.Fatal("failed replacement removed an unrelated link")
			}
		})
	}
}

func TestEngineAddLinkReplacingValidation(t *testing.T) {
	e := replacementEngine(t)
	left, right := replacementPorts(t, e, "test/Both")
	_, oldRight := replacementPorts(t, e, "test/Multi")
	oldID := replacementAdd(t, e, left, oldRight)
	for _, tc := range []struct {
		workspace string
		a, b      uint64
		err       error
	}{
		{"missing", left, right, ErrNoWorkspace},
		{MainWorkspace, left, 999999, pasta.ErrNoPort},
		{MainWorkspace, left, right, pasta.ErrCycle},
		{MainWorkspace, left, left, pasta.ErrCycle},
	} {
		if _, _, err := e.AddLinkReplacing(tc.workspace, tc.a, tc.b); !errors.Is(err, tc.err) {
			t.Fatalf("error = %v, want %v", err, tc.err)
		}
	}
	if _, ok := e.LinkSnapshot(MainWorkspace, oldID); !ok {
		t.Fatal("invalid drop removed the old link")
	}
	// The default API still rejects occupied ports without removing anything.
	_, newRight := replacementPorts(t, e, "test/Multi")
	if _, _, err := e.AddLink(MainWorkspace, left, newRight); err != links.ErrTunPortBusy {
		t.Fatalf("add-only error = %v", err)
	}
	if _, ok := e.LinkSnapshot(MainWorkspace, oldID); !ok {
		t.Fatal("add-only call removed the old link")
	}
}

func TestEngineAddLinkReplacingKeepsLimitedMultiPorts(t *testing.T) {
	for _, side := range []string{"left", "right"} {
		t.Run(side, func(t *testing.T) {
			e := replacementEngine(t)
			left, right := replacementPorts(t, e, "test/Limited")
			var keep []uint64
			for i := range 3 {
				peerLeft, peerRight := replacementPorts(t, e, "test/Multi")
				a, b := left, peerRight
				if side == "right" {
					a, b = peerLeft, right
				}
				id, _, err := e.AddLinkReplacing(MainWorkspace, a, b)
				if i < 2 {
					if err != nil {
						t.Fatal(err)
					}
					keep = append(keep, id)
				} else if !errors.Is(err, pasta.ErrLinkDup) {
					t.Fatalf("full multi-link port error = %v", err)
				}
			}
			for _, id := range keep {
				if _, exists := e.LinkSnapshot(MainWorkspace, id); !exists {
					t.Fatalf("multi-link port lost link %d", id)
				}
			}
		})
	}
}

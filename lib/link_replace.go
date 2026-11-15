package almagest

import (
	"errors"
	"fmt"

	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/pasta/pasta"

	"github.com/asciimoth/almagest/lib/links"
)

// linkValidationError keeps the port that rejected a link. Pasta returns the
// callback error without its endpoint, and port snapshots have no link limit.
// Keep the original error text and identity for existing API callers.
type linkValidationError struct {
	port uint64
	err  error
}

func (e *linkValidationError) Error() string { return e.err.Error() }
func (e *linkValidationError) Unwrap() error { return e.err }

// Use a value wrapper so Pasta's node equality check still detects a factory
// that returns the same underlying implementation more than once.
type linkValidationNode struct{ pasta.Node }

func (n linkValidationNode) PreLinkAdd(port uint64, typ, direction string) error {
	if err := n.Node.PreLinkAdd(port, typ, direction); err != nil {
		return &linkValidationError{port: port, err: err}
	}
	return nil
}

// Wrap factories, not individual creation paths, so restore, paste, and undo
// receive the same endpoint information as newly created nodes.
type linkValidationClass struct {
	pasta.NodeClass
	factory pasta.NodeClassFactory
}

func (c linkValidationClass) NewNode(cfg configer.Config, previous ...*pasta.NodeClassState) (pasta.Node, error) {
	node, err := c.factory.NewNode(cfg, previous...)
	if err != nil || node == nil {
		return node, err
	}
	return linkValidationNode{Node: node}, nil
}

// AddLinkReplacing connects ports and replaces an existing link only when its
// node rejects a second link with a known capacity error. Both endpoints can
// require replacement. A port that accepts the link keeps all its old links.
// The workspace lock prevents concurrent edits during the operation.
//
// Pasta records each removal and addition separately in undo history. If the
// new link fails validation, old connections are restored through normal link
// callbacks (with new IDs). Restoration errors are returned with the cause.
func (e *engine) AddLinkReplacing(workspace string, pa, pb uint64) (uint64, string, error) {
	if workspace != MainWorkspace {
		return 0, "", ErrNoWorkspace
	}
	w := e.mainWorkspace
	w.Lock()
	defer w.Unlock()

	// Dropping onto the same connection must not tear down runtime resources.
	if id, link, ok := w.GetLinkByPortsLocked(pa, pb); ok {
		return id, link.Type, nil
	}

	removed := make([]pasta.LinkSnapshot, 0, 2)
	for {
		id, typ, err := w.AddLinkLocked(pa, pb)
		if err == nil {
			return id, typ, nil
		}
		var rejection *linkValidationError
		if len(removed) < 2 && errors.As(err, &rejection) &&
			(rejection.port == pa || rejection.port == pb) && isLinkCapacityError(err) {
			port, ok := w.PortSnapshotLocked(rejection.port)
			// Never infer a limit from direction, type, or the rendered slot.
			// A port with multiple links is outside this single-link operation.
			if ok && len(port.Links) == 1 {
				if old, exists := w.LinkSnapshotLocked(port.Links[0]); exists {
					removed = append(removed, old)
					w.RemoveLinkLocked(port.Links[0])
					continue
				}
			}
		}
		for _, old := range removed {
			if _, _, restoreErr := w.AddLinkLocked(old.LeftPort, old.RightPort); restoreErr != nil {
				err = errors.Join(err, fmt.Errorf("restore previous link: %w", restoreErr))
			}
		}
		return 0, "", err
	}
}

func isLinkCapacityError(err error) bool {
	return errors.Is(err, pasta.ErrLinkDup) || errors.Is(err, links.ErrTunPortBusy) ||
		errors.Is(err, links.ErrWGCtrlPortBusy)
}

// The add-only API predates endpoint annotation. Preserve its exact callback
// error, including callers that compare a sentinel without errors.Is.
func originalLinkError(err error) error {
	if rejection, ok := err.(*linkValidationError); ok {
		return rejection.err
	}
	return err
}

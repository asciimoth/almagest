package vless

import (
	"testing"

	"github.com/asciimoth/pasta/pasta"
)

func TestServerListenerStatusBelongsToCurrentNodeAndWorker(t *testing.T) {
	current := &serverNode{generation: 2}
	replaced := &serverNode{generation: 2}
	for _, tc := range []struct {
		owner      *serverNode
		generation uint64
		accepted   bool
	}{
		{replaced, 2, false},
		{current, 1, false},
		{current, 2, true},
	} {
		msg := serverStatus{owner: tc.owner, generation: tc.generation, label: "127.0.0.1:9000", ready: true}
		if err := current.OnInbox(pasta.InboxMessage{Payload: msg}); err != nil {
			t.Fatal(err)
		}
		if current.ready != tc.accepted || (current.boundLabel == msg.label) != tc.accepted {
			t.Fatalf("listener status applied = %t, want %t", current.ready, tc.accepted)
		}
	}
}

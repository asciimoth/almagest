package almagest

import (
	"errors"
	"reflect"
	"testing"

	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
)

func TestBuiltInNodeDefaultsSaveWithoutOptions(t *testing.T) {
	for _, class := range nodeClasses(&engine{}, true) {
		t.Run(class.ClassName(), func(t *testing.T) {
			node, err := class.(pasta.NodeClassFactory).NewNode(nil)
			if err != nil {
				t.Fatal(err)
			}
			cfg := configer.NewMemory(map[string]any{})
			if err := node.OnSave(cfg); err != nil {
				t.Fatal(err)
			}
			if got := cfg.Snapshot().(map[string]any); len(got) != 0 {
				t.Errorf("default node saved options %v", got)
			}
		})
	}
}

func TestStdNodeSavePreservesExplicitDefaultAndObjectValue(t *testing.T) {
	value := map[string]any{
		"Nested": map[string]any{"false": false, "nil": nil},
		"items":  []any{"", map[string]any{}, []any{}},
	}
	cfg := configer.NewMemory(map[string]any{
		"text": map[string]any{"Class": std.NodeTypeStringConstant, "value": "", "stale": true},
		"data": map[string]any{"Class": std.NodeTypeObjectConstant, "value": value},
	})
	workspace, err := pasta.WorkspaceFromConfig(nodeClasses(&engine{}, false), cfg, logging.NewDebugLogFactory(1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(workspace.Close)
	if err := workspace.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if got, err := cfg.Get(configer.Path{"text", "value"}); err != nil || got != "" {
		t.Fatalf("explicit empty string = %#v, %v", got, err)
	}
	if _, err := cfg.Get(configer.Path{"text", "stale"}); !errors.Is(err, configer.ErrNotFound) {
		t.Fatalf("expected obsolete option to be removed, got %v", err)
	}
	if got, err := cfg.Get(configer.Path{"data", "value"}); err != nil || !reflect.DeepEqual(got, value) {
		t.Fatalf("object = %#v, %v, want %#v", got, err, value)
	}
}

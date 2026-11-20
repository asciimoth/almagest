package nodekit

import (
	"reflect"
	"slices"

	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/pasta/pasta"
)

// SetConfigMap stores single-segment config fields in deterministic key order.
// Node save methods commonly delete their owned fields before calling this
// helper, so stable insertion order is required for stable HuJSON snapshots.
func SetConfigMap(cfg configer.Config, values map[string]any) error {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	fields := make([]configer.Field, 0, len(keys))
	for _, key := range keys {
		fields = append(fields, configer.Field{
			Path:  configer.Path{key},
			Value: values[key],
		})
	}
	return configer.SetFields(cfg, fields...)
}

// SaveConfigMap replaces node-owned fields. It keeps explicit defaults in
// the destination document and omits defaults that have no existing key.
// A value with no entry in defaults is always saved.
func SaveConfigMap(cfg configer.Config, values, defaults map[string]any) error {
	if cfg == nil {
		return configer.ErrNilConfig
	}
	existing, _ := cfg.Snapshot().(map[string]any)
	if err := pasta.DeleteNodeOwnedConfigKeys(cfg); err != nil {
		return err
	}
	return SetConfigMap(cfg, configFields(existing, values, defaults))
}

// Object members use the same presence rule as top-level fields. Lists are
// complete option values and retain their order and contents.
func configFields(existing, values, defaults map[string]any) map[string]any {
	fields := make(map[string]any, len(values))
	for key, value := range values {
		old, present := existing[key]
		def, known := defaults[key]
		if present || !known || !reflect.DeepEqual(value, def) {
			object, isObject := value.(map[string]any)
			base, hasBase := def.(map[string]any)
			if isObject && hasBase {
				previous, _ := old.(map[string]any)
				value = configFields(previous, object, base)
			}
			fields[key] = value
		}
	}
	return fields
}

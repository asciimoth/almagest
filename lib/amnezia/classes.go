package amnezianodes

import (
	"github.com/asciimoth/pasta/pasta"

	"github.com/asciimoth/almagest/lib/nodekit"
)

// Classes returns all standard Amnezia node classes.
func Classes(runtime nodekit.Runtime) []pasta.NodeClass {
	return []pasta.NodeClass{
		AmneziaClass{Runtime: runtime},
		AmneziaCtrlClass{Runtime: runtime},
	}
}

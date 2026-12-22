package agent

import (
	"cmp"
	"runtime/debug"
)

// Version is the scve release this binary was built from.
func Version() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		return cmp.Or(info.Main.Version, "dev")
	}
	return "dev"
}

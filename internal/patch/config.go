package patch

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
)

// LocalConfigPath is the local configuration of checks, the stateful flag and
// hooks (docs/spec/m3-patch.md, "CLI").
const LocalConfigPath = "/etc/scve/checks.json"

// LocalHooks is the "hooks" object of the local configuration.
type LocalHooks struct {
	PrePatch     []string `json:"pre_patch"`
	PostRollback []string `json:"post_rollback"`
}

// LocalConfig is /etc/scve/checks.json.
type LocalConfig struct {
	Checks   []Check    `json:"checks"`
	Stateful bool       `json:"stateful"`
	Hooks    LocalHooks `json:"hooks"`
}

// EngineHooks converts the configured hooks for Engine.Hooks.
func (c LocalConfig) EngineHooks() Hooks {
	return Hooks{PrePatch: c.Hooks.PrePatch, PostRollback: c.Hooks.PostRollback}
}

// ErrUnsafeConfig means the local configuration is not root-owned or is
// group/world-writable; scve refuses to use it.
var ErrUnsafeConfig = errors.New("local configuration must be owned by root and not group or world writable")

// LoadLocalConfig reads the local configuration. A missing file is an empty
// configuration. Checks read from it are marked Local.
func LoadLocalConfig(path string) (LocalConfig, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return LocalConfig{}, nil
	}
	if err != nil {
		return LocalConfig{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return LocalConfig{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || !ownedByRoot(info) {
		return LocalConfig{}, fmt.Errorf("%s: %w", path, ErrUnsafeConfig)
	}
	return ParseLocalConfig(io.LimitReader(f, 1<<20))
}

// ParseLocalConfig decodes and validates a local configuration.
func ParseLocalConfig(r io.Reader) (LocalConfig, error) {
	var c LocalConfig
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil || d.Decode(new(any)) != io.EOF {
		return LocalConfig{}, detailError("patch.invalidConfig")
	}
	for i := range c.Checks {
		c.Checks[i].Local = true
		if detail := validateCheck(c.Checks[i]); detail != "" {
			return LocalConfig{}, detailError("patch.invalidCheck", strconv.Itoa(i+1))
		}
	}
	for _, h := range [][]string{c.Hooks.PrePatch, c.Hooks.PostRollback} {
		if len(h) > 0 && h[0] == "" {
			return LocalConfig{}, detailError("patch.invalidHook")
		}
	}
	return c, nil
}

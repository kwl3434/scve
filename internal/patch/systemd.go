package patch

// systemd services backend.
//
// Sources (docs/spec/m3-patch.md, "Backend facts to VERIFY", items 6 and 7);
// https://dnf5.readthedocs.io/en/latest/dnf5_plugins/needs_restarting.8.html
// https://github.com/liske/needrestart/blob/master/needrestart
//
//   - needrestart -b (batch mode) prints "NEEDRESTART-SVC: <unit>" per service
//     and "NEEDRESTART-KSTA: <n>" (0 unknown, 1 current, 2 ABI-compatible
//     upgrade pending, 3 version upgrade pending):
//     https://github.com/liske/needrestart (README, batch mode)
//   - needs-restarting -s prints one service unit per line; needs-restarting -r
//     exits 1 when a reboot is needed: dnf-plugins-core needs-restarting(1)
//     https://dnf-plugins-core.readthedocs.io/en/latest/needs_restarting.html
//   - /run/reboot-required exists on Debian/Ubuntu when a reboot is pending
//   - systemctl is-active prints the state word and exits 0 only for active:
//     https://www.freedesktop.org/software/systemd/man/latest/systemctl.html
//   - Neither restart detector installed: Services.NeedRestart returns
//     ErrNoRestartDetection; the engine restarts only locally configured units
//     and records "restart detection unavailable" (spec decision).

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

type systemd struct {
	mu         sync.Mutex
	rebootOnly []string
	run        Runner
	root       string
}

// NewSystemd returns the systemd Services backend.
func NewSystemd(run Runner) Services { return &systemd{run: run, root: "/"} }

// NeedRestart asks needrestart (Debian family) or needs-restarting (RHEL
// family) which services still use replaced files.
func (s *systemd) NeedRestart(ctx context.Context, changed []Change) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rebootOnly = nil
	out, stderr, code, err := s.run.Run(ctx, "needrestart", []string{"-b"}, []string{"LC_ALL=C"}, "")
	if err == nil {
		if code != 0 {
			return nil, &cmdError{"needrestart", code, string(stderr)}
		}
		units, _ := parseNeedrestart(out)
		return units, nil
	}
	units, _, err := s.needsRestarting(ctx, "-s")
	return units, err
}

// DNF5 reports positive results with status 1. For --services require
// actual service output so an unavailable plugin cannot look like success.
func (s *systemd) needsRestarting(ctx context.Context, flag string) ([]string, bool, error) {
	for _, name := range []string{"needs-restarting", "dnf5", "dnf"} {
		args := []string{flag}
		if name != "needs-restarting" {
			args = append([]string{"needs-restarting"}, args...)
		}
		out, stderr, code, err := s.run.Run(ctx, name, args, []string{"LC_ALL=C"}, "")
		if err != nil || code < 0 || code > 1 {
			continue
		}
		if flag == "-r" {
			if code == 1 && len(stderr) > 0 && len(out) == 0 {
				continue
			}
			return nil, code == 1, nil
		}
		units := parseNeedsRestarting(out)
		// https://github.com/rpm-software-management/dnf5/blob/main/dnf5-plugins/needs_restarting_plugin/needs_restarting.cpp
		if _, tail, ok := strings.Cut(string(stderr), "should not be restarted but require a reboot:"); ok {
			s.rebootOnly = parseNeedsRestarting([]byte(tail))
			units = slices.DeleteFunc(units, func(u string) bool { return slices.Contains(s.rebootOnly, u) })
			return units, true, nil
		}
		if len(units) > 0 || code == 0 && len(stderr) == 0 {
			return units, false, nil
		}
	}
	return nil, false, ErrNoRestartDetection
}

func parseNeedrestart(b []byte) (units []string, kernelStatus string) {
	for _, l := range lines(b) {
		key, value, ok := strings.Cut(strings.TrimSpace(l), ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "NEEDRESTART-SVC":
			if !strings.Contains(value, ".") {
				value += ".service"
			}
			if ValidUnit(value) {
				units = appendNew(units, value)
			}
		case "NEEDRESTART-KSTA":
			kernelStatus = value
		}
	}
	return units, kernelStatus
}

func parseNeedsRestarting(b []byte) []string {
	var units []string
	for _, l := range lines(b) {
		u := strings.TrimSpace(l)
		if u == "" || strings.ContainsAny(u, " \t") {
			continue
		}
		if !strings.Contains(u, ".") {
			u += ".service"
		}
		if ValidUnit(u) {
			units = appendNew(units, u)
		}
	}
	return units
}

func (s *systemd) Restart(ctx context.Context, unit string) error {
	if !ValidUnit(unit) {
		return detailError("patch.invalidUnit", unit)
	}
	_, err := run(ctx, s.run, []string{"LC_ALL=C"}, "", "systemctl", "restart", unit)
	return err
}

func (s *systemd) Active(ctx context.Context, unit string) (bool, error) {
	if !ValidUnit(unit) {
		return false, detailError("patch.invalidUnit", unit)
	}
	out, stderr, code, err := s.run.Run(ctx, "systemctl", []string{"is-active", unit}, []string{"LC_ALL=C"}, "")
	if err != nil {
		return false, fmt.Errorf("systemctl: %w", err)
	}
	if strings.HasPrefix(unit, "scve-tx-") {
		// Transitional states are not proof the old writer has exited.
		// --collect can leave a missing unit with inactive and LSB 4.
		// https://github.com/systemd/systemd/blob/v255/src/systemctl/systemctl-is-active.c
		switch state := strings.TrimSpace(string(out)); state {
		case "inactive", "failed":
			if code == 3 || (code == 4 && state == "inactive") {
				return false, nil
			}
		case "unknown":
			if code == 4 {
				return false, nil
			}
		case "active", "activating", "deactivating", "reloading", "refreshing", "maintenance":
			return true, nil
		}
		return false, &cmdError{"systemctl is-active", code, string(stderr)}
	}
	return parseIsActive(out, stderr, code)
}

func parseIsActive(stdout, stderr []byte, code int) (bool, error) {
	state := strings.TrimSpace(strings.SplitN(strings.TrimSpace(string(stdout)), "\n", 2)[0])
	if code == 0 && state == "active" {
		return true, nil
	}
	switch state {
	case "active", "inactive", "failed", "activating", "deactivating", "reloading", "refreshing", "maintenance", "unknown":
		return false, nil
	}
	return false, &cmdError{name: "systemctl is-active", code: code, stderr: string(stderr)}
}

func (s *systemd) excluded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.rebootOnly)
}

func (s *systemd) RebootRequired(ctx context.Context) (bool, error) {
	if len(s.excluded()) > 0 {
		return true, nil
	}
	for _, p := range []string{"run/reboot-required", "var/run/reboot-required"} {
		if _, err := os.Stat(filepath.Join(s.root, filepath.FromSlash(p))); err == nil {
			return true, nil
		}
	}
	out, stderr, code, err := s.run.Run(ctx, "needrestart", []string{"-b"}, []string{"LC_ALL=C"}, "")
	if err == nil {
		if code != 0 {
			return false, &cmdError{"needrestart", code, string(stderr)}
		}
		_, ksta := parseNeedrestart(out)
		return ksta == "2" || ksta == "3", nil
	}
	_, reboot, err := s.needsRestarting(ctx, "-r")
	return reboot, err
}

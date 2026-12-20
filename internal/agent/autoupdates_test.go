package agent_test

// Regression tests for auto-updater detection (review-input/m3b-lab-findings.md,
// Finding 4; review-input/m3-patch.md, "Rules added after the real 3-host run",
// bullet "Other updaters").
//
// Expected package contract (internal/agent):
//
//   type Collector struct {
//       Root      string
//       RPMList   io.Reader
//       // Systemctl queries a systemd unit state ("is-active" or "is-enabled").
//       // When nil, real systemctl is only invoked on Linux with Root == "/";
//       // on non-"/" roots or Windows, detection reads files under Root only.
//       Systemctl func(verb, unit string) (output string, code int, err error)
//   }
//
//   type Payload struct {
//       ...
//       AutoUpdates []string `json:"auto_updates,omitempty"`
//   }
//
//   // DetectAutoUpdates returns a sorted, deduplicated slice of active/enabled
//   // external package updaters for osInfo under root:
//   //   - apt hosts (debian, ubuntu):
//   //       * "unattended-upgrades": enabled via etc/apt/apt.conf.d/* (final
//   //         APT::Periodic::Unattended-Upgrade setting is enabled / non-zero)
//   //         OR enabled via systemd (systemctl is-enabled unattended-upgrades[.service]
//   //         or wants entry under etc/systemd/system/ when not explicitly disabled
//   //         in apt config)
//   //       * "apt-daily-upgrade.timer": active via systemctl is-active, or
//   //         enabled under etc/systemd/system/timers.target.wants/ (and not masked)
//   //         when systemctl is not available
//   //   - rpm hosts (rocky, almalinux, rhel):
//   //       * "dnf-automatic.timer": active via systemctl is-active, or enabled
//   //         in timers.target.wants/ (and not masked) when systemctl unavailable
//   //       * "dnf-automatic-install.timer": active via systemctl is-active, or
//   //         enabled in timers.target.wants/ (and not masked) when systemctl unavailable
//   //       * "yum-cron": enabled via systemctl is-enabled yum-cron[.service], or
//   //         enabled in multi-user.target.wants/ (and not masked) when systemctl unavailable
//   //
//   // cmd/scve/doctor.go calls agent.DetectAutoUpdates(o.root, info, nil) and
//   // prints a WARN check whenever the returned slice is non-empty.
//   func DetectAutoUpdates(root string, osInfo inventory.OS, systemctl func(verb, unit string) (string, int, error)) []string

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/inventory"
)

func writeAutoFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeSystemctl returns a stub matching both bare names (e.g. "yum-cron") and
// ".service"-suffixed names (e.g. "yum-cron.service") without running real systemctl.
func fakeSystemctl(active map[string]bool, enabled map[string]bool) func(verb, unit string) (string, int, error) {
	lookup := func(m map[string]bool, unit string) bool {
		if m[unit] {
			return true
		}
		if base, ok := strings.CutSuffix(unit, ".service"); ok && m[base] {
			return true
		}
		return m[unit+".service"]
	}
	return func(verb, unit string) (string, int, error) {
		switch verb {
		case "is-active":
			if lookup(active, unit) {
				return "active\n", 0, nil
			}
			return "inactive\n", 3, nil
		case "is-enabled":
			if lookup(enabled, unit) {
				return "enabled\n", 0, nil
			}
			return "disabled\n", 1, nil
		default:
			return "", 1, nil
		}
	}
}

func TestDetectAutoUpdatesAptHosts(t *testing.T) {
	ubuntu24 := inventory.OS{ID: "ubuntu", IDLike: "debian", VersionID: "24.04", VersionCodename: "noble"}
	debian12OS := inventory.OS{ID: "debian", VersionID: "12", VersionCodename: "bookworm"}

	t.Run("clean ubuntu host reports none", func(t *testing.T) {
		root := t.TempDir()
		got := agent.DetectAutoUpdates(root, ubuntu24, fakeSystemctl(nil, nil))
		if len(got) != 0 {
			t.Fatalf("clean ubuntu auto_updates = %v, want empty", got)
		}
	})

	t.Run("unattended-upgrades enabled in 20auto-upgrades", func(t *testing.T) {
		root := t.TempDir()
		writeAutoFile(t, root, "etc/apt/apt.conf.d/20auto-upgrades",
			"APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n")
		got := agent.DetectAutoUpdates(root, ubuntu24, fakeSystemctl(nil, nil))
		if !slices.Equal(got, []string{"unattended-upgrades"}) {
			t.Fatalf("auto_updates = %v, want [unattended-upgrades]", got)
		}
	})

	t.Run("later apt.conf.d file setting 0 overrides 20auto-upgrades", func(t *testing.T) {
		root := t.TempDir()
		writeAutoFile(t, root, "etc/apt/apt.conf.d/20auto-upgrades",
			"APT::Periodic::Unattended-Upgrade \"1\";\n")
		writeAutoFile(t, root, "etc/apt/apt.conf.d/99disable",
			"APT::Periodic::Unattended-Upgrade \"0\";\n")
		got := agent.DetectAutoUpdates(root, debian12OS, fakeSystemctl(nil, nil))
		if len(got) != 0 {
			t.Fatalf("disabled override auto_updates = %v, want empty", got)
		}
	})

	t.Run("commented-out Unattended-Upgrade is ignored", func(t *testing.T) {
		root := t.TempDir()
		writeAutoFile(t, root, "etc/apt/apt.conf.d/20auto-upgrades",
			"// APT::Periodic::Unattended-Upgrade \"1\";\n# APT::Periodic::Unattended-Upgrade \"1\";\n")
		got := agent.DetectAutoUpdates(root, ubuntu24, fakeSystemctl(nil, nil))
		if len(got) != 0 {
			t.Fatalf("commented config auto_updates = %v, want empty", got)
		}
	})

	t.Run("unattended-upgrades enabled via systemctl", func(t *testing.T) {
		root := t.TempDir()
		got := agent.DetectAutoUpdates(root, ubuntu24, fakeSystemctl(nil, map[string]bool{"unattended-upgrades.service": true}))
		if !slices.Equal(got, []string{"unattended-upgrades"}) {
			t.Fatalf("systemctl enabled unattended-upgrades = %v, want [unattended-upgrades]", got)
		}
	})

	t.Run("apt-daily-upgrade.timer active via systemctl", func(t *testing.T) {
		root := t.TempDir()
		got := agent.DetectAutoUpdates(root, ubuntu24, fakeSystemctl(map[string]bool{"apt-daily-upgrade.timer": true}, nil))
		if !slices.Equal(got, []string{"apt-daily-upgrade.timer"}) {
			t.Fatalf("active apt-daily-upgrade.timer = %v, want [apt-daily-upgrade.timer]", got)
		}
	})

	t.Run("ubuntu 24.04 default with both unattended-upgrades and apt-daily-upgrade.timer", func(t *testing.T) {
		root := t.TempDir()
		writeAutoFile(t, root, "etc/apt/apt.conf.d/20auto-upgrades",
			"APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n")
		sc := fakeSystemctl(
			map[string]bool{"apt-daily-upgrade.timer": true},
			map[string]bool{"unattended-upgrades.service": true},
		)
		got := agent.DetectAutoUpdates(root, ubuntu24, sc)
		want := []string{"apt-daily-upgrade.timer", "unattended-upgrades"}
		if !slices.Equal(got, want) {
			t.Fatalf("ubuntu default auto_updates = %v, want %v", got, want)
		}
	})

	t.Run("file layout only (nil systemctl on offline root) detects wants entries and respects mask", func(t *testing.T) {
		root := t.TempDir()
		writeAutoFile(t, root, "etc/systemd/system/timers.target.wants/apt-daily-upgrade.timer", "[Timer]\n")
		writeAutoFile(t, root, "etc/systemd/system/multi-user.target.wants/unattended-upgrades.service", "[Service]\n")
		got := agent.DetectAutoUpdates(root, ubuntu24, nil)
		want := []string{"apt-daily-upgrade.timer", "unattended-upgrades"}
		if !slices.Equal(got, want) {
			t.Fatalf("offline wants auto_updates = %v, want %v", got, want)
		}

		// Masking apt-daily-upgrade.timer with an empty unit file suppresses it.
		writeAutoFile(t, root, "etc/systemd/system/apt-daily-upgrade.timer", "")
		got = agent.DetectAutoUpdates(root, ubuntu24, nil)
		if !slices.Equal(got, []string{"unattended-upgrades"}) {
			t.Fatalf("masked timer auto_updates = %v, want [unattended-upgrades]", got)
		}
	})
}

func TestDetectAutoUpdatesDnfAndYumHosts(t *testing.T) {
	alma9 := inventory.OS{ID: "almalinux", IDLike: "rhel centos fedora", VersionID: "9.4"}
	rocky9OS := inventory.OS{ID: "rocky", IDLike: "rhel centos fedora", VersionID: "9.4"}
	rhel8 := inventory.OS{ID: "rhel", IDLike: "fedora", VersionID: "8.10"}

	t.Run("clean almalinux 9 host reports none", func(t *testing.T) {
		root := t.TempDir()
		got := agent.DetectAutoUpdates(root, alma9, fakeSystemctl(nil, nil))
		if len(got) != 0 {
			t.Fatalf("clean alma9 auto_updates = %v, want empty", got)
		}
	})

	t.Run("dnf-automatic.timer active via systemctl", func(t *testing.T) {
		root := t.TempDir()
		got := agent.DetectAutoUpdates(root, alma9, fakeSystemctl(map[string]bool{"dnf-automatic.timer": true}, nil))
		if !slices.Equal(got, []string{"dnf-automatic.timer"}) {
			t.Fatalf("auto_updates = %v, want [dnf-automatic.timer]", got)
		}
	})

	t.Run("dnf-automatic-install.timer active via systemctl", func(t *testing.T) {
		root := t.TempDir()
		got := agent.DetectAutoUpdates(root, rocky9OS, fakeSystemctl(map[string]bool{"dnf-automatic-install.timer": true}, nil))
		if !slices.Equal(got, []string{"dnf-automatic-install.timer"}) {
			t.Fatalf("auto_updates = %v, want [dnf-automatic-install.timer]", got)
		}
	})

	t.Run("both dnf timers active are returned sorted", func(t *testing.T) {
		root := t.TempDir()
		sc := fakeSystemctl(map[string]bool{
			"dnf-automatic.timer":         true,
			"dnf-automatic-install.timer": true,
		}, nil)
		got := agent.DetectAutoUpdates(root, alma9, sc)
		want := []string{"dnf-automatic-install.timer", "dnf-automatic.timer"}
		if !slices.Equal(got, want) {
			t.Fatalf("auto_updates = %v, want %v", got, want)
		}
	})

	t.Run("yum-cron enabled via systemctl", func(t *testing.T) {
		root := t.TempDir()
		got := agent.DetectAutoUpdates(root, rhel8, fakeSystemctl(nil, map[string]bool{"yum-cron.service": true}))
		if !slices.Equal(got, []string{"yum-cron"}) {
			t.Fatalf("auto_updates = %v, want [yum-cron]", got)
		}
	})

	t.Run("file layout only (nil systemctl on offline root) detects dnf timers and yum-cron", func(t *testing.T) {
		root := t.TempDir()
		writeAutoFile(t, root, "etc/systemd/system/timers.target.wants/dnf-automatic.timer", "[Timer]\n")
		writeAutoFile(t, root, "etc/systemd/system/timers.target.wants/dnf-automatic-install.timer", "[Timer]\n")
		writeAutoFile(t, root, "etc/systemd/system/multi-user.target.wants/yum-cron.service", "[Service]\n")
		got := agent.DetectAutoUpdates(root, alma9, nil)
		want := []string{"dnf-automatic-install.timer", "dnf-automatic.timer", "yum-cron"}
		if !slices.Equal(got, want) {
			t.Fatalf("offline rpm auto_updates = %v, want %v", got, want)
		}
	})
}

func TestDetectAutoUpdatesCrossFamilyIsolation(t *testing.T) {
	ubuntu24 := inventory.OS{ID: "ubuntu", IDLike: "debian", VersionID: "24.04", VersionCodename: "noble"}
	alma9 := inventory.OS{ID: "almalinux", IDLike: "rhel centos fedora", VersionID: "9.4"}

	t.Run("apt host ignores dnf and yum units", func(t *testing.T) {
		root := t.TempDir()
		sc := fakeSystemctl(
			map[string]bool{"dnf-automatic.timer": true, "dnf-automatic-install.timer": true},
			map[string]bool{"yum-cron.service": true},
		)
		if got := agent.DetectAutoUpdates(root, ubuntu24, sc); len(got) != 0 {
			t.Fatalf("ubuntu host reported rpm updaters: %v", got)
		}
	})

	t.Run("dnf host ignores apt units and apt.conf.d", func(t *testing.T) {
		root := t.TempDir()
		writeAutoFile(t, root, "etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Unattended-Upgrade \"1\";\n")
		sc := fakeSystemctl(
			map[string]bool{"apt-daily-upgrade.timer": true},
			map[string]bool{"unattended-upgrades.service": true},
		)
		if got := agent.DetectAutoUpdates(root, alma9, sc); len(got) != 0 {
			t.Fatalf("almalinux host reported apt updaters: %v", got)
		}
	})
}

func TestInventoryReportsAutoUpdates(t *testing.T) {
	t.Run("debian inventory includes auto_updates when detected", func(t *testing.T) {
		root := copyHost(t, "debian12")
		writeAutoFile(t, root, "etc/apt/apt.conf.d/20auto-upgrades",
			"APT::Periodic::Unattended-Upgrade \"1\";\n")
		sc := fakeSystemctl(map[string]bool{"apt-daily-upgrade.timer": true}, nil)

		p, err := agent.Inventory(agent.Collector{Root: root, Systemctl: sc})
		if err != nil {
			t.Fatalf("Inventory: %v", err)
		}
		want := []string{"apt-daily-upgrade.timer", "unattended-upgrades"}
		if !slices.Equal(p.AutoUpdates, want) {
			t.Fatalf("Payload.AutoUpdates = %v, want %v", p.AutoUpdates, want)
		}
		m, _ := toMap(t, p)
		raw, ok := m["auto_updates"].([]any)
		if !ok || len(raw) != 2 {
			t.Fatalf("JSON auto_updates = %v, want 2 entries", m["auto_updates"])
		}
	})

	t.Run("rocky9 inventory includes dnf-automatic.timer when active", func(t *testing.T) {
		root := copyHost(t, "rocky9")
		f, err := os.Open(filepath.Join(root, "rpm-qa.txt"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		sc := fakeSystemctl(map[string]bool{"dnf-automatic.timer": true}, nil)

		p, err := agent.Inventory(agent.Collector{Root: root, RPMList: f, Systemctl: sc})
		if err != nil {
			t.Fatalf("Inventory(rocky9): %v", err)
		}
		if !slices.Equal(p.AutoUpdates, []string{"dnf-automatic.timer"}) {
			t.Fatalf("rocky9 Payload.AutoUpdates = %v, want [dnf-automatic.timer]", p.AutoUpdates)
		}
	})
}

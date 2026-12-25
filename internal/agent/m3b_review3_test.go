package agent_test

// Regression tests for the third M3b review findings
// (review-input/m3b-review3-findings.md: defect 2 agent side, defect 4 apt.conf(5)
// file names, and the missing doctor auto-updater warning check without real systemctl).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/i18n"
	"github.com/kwl3434/scve/internal/inventory"
)

// Defect 2 (agent side):
// Clean hosts must report an explicit empty auto_updates list ([]) rather than
// omitting the field, and detection failures must report ["unknown"] instead of
// nil or empty so the server never confuses unknown with "none".
func TestM3bReview3_AutoUpdatesUnknownVsEmpty(t *testing.T) {
	ubuntu24 := inventory.OS{ID: "ubuntu", IDLike: "debian", VersionID: "24.04", VersionCodename: "noble"}

	t.Run("clean host returns non-nil empty slice and serializes explicit auto_updates []", func(t *testing.T) {
		root := t.TempDir()
		got := agent.DetectAutoUpdates(root, ubuntu24, fakeSystemctl(nil, nil))
		if got == nil || len(got) != 0 {
			t.Fatalf("clean host DetectAutoUpdates = %#v, want non-nil empty slice []string{}", got)
		}

		p, err := agent.Inventory(agent.Collector{
			Root:      copyHost(t, "debian12"),
			Systemctl: fakeSystemctl(nil, nil),
		})
		if err != nil {
			t.Fatalf("Inventory: %v", err)
		}
		if p.AutoUpdates == nil || len(p.AutoUpdates) != 0 {
			t.Fatalf("clean host Payload.AutoUpdates = %#v, want non-nil empty slice", p.AutoUpdates)
		}
		m, raw := toMap(t, p)
		val, present := m["auto_updates"]
		if !present {
			t.Fatalf("clean host JSON omitted auto_updates (omitempty hides none vs unknown): %s", raw)
		}
		arr, ok := val.([]any)
		if !ok || len(arr) != 0 {
			t.Fatalf("clean host JSON auto_updates = %#v, want empty array []", val)
		}
	})

	t.Run("detection failure on missing or non-directory root returns unknown, never empty", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist")
		got := agent.DetectAutoUpdates(missing, ubuntu24, nil)
		if !slices.Equal(got, []string{"unknown"}) {
			t.Fatalf("DetectAutoUpdates(missing root) = %#v, want [unknown]", got)
		}

		notDir := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(notDir, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		got = agent.DetectAutoUpdates(notDir, ubuntu24, nil)
		if !slices.Equal(got, []string{"unknown"}) {
			t.Fatalf("DetectAutoUpdates(non-dir root) = %#v, want [unknown]", got)
		}

		m, _ := toMap(t, agent.Payload{Schema: "scve.inventory/v1", AutoUpdates: got})
		arr, ok := m["auto_updates"].([]any)
		if !ok || len(arr) != 1 || arr[0] != "unknown" {
			t.Fatalf("JSON auto_updates on detection failure = %#v, want [unknown]", m["auto_updates"])
		}
	})

	t.Run("omitted auto_updates unmarshals as nil distinct from explicit empty []", func(t *testing.T) {
		var omitted, empty agent.Payload
		if err := json.Unmarshal([]byte(`{"schema":"scve.inventory/v1"}`), &omitted); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(`{"schema":"scve.inventory/v1","auto_updates":[]}`), &empty); err != nil {
			t.Fatal(err)
		}
		if omitted.AutoUpdates != nil {
			t.Fatalf("omitted auto_updates = %#v, want nil", omitted.AutoUpdates)
		}
		if empty.AutoUpdates == nil || len(empty.AutoUpdates) != 0 {
			t.Fatalf("empty auto_updates = %#v, want non-nil empty slice", empty.AutoUpdates)
		}
	})
}

// Defect 4 (review-input/m3b-review3-findings.md):
// apt config fragment filenames in /etc/apt/apt.conf.d follow apt.conf(5):
// files with dots in the middle such as 99site.local.conf are read, while
// hidden files, backups, dpkg-dist/disabled files and invalid names are skipped.
func TestM3bReview3_AptConfigFileNamesFollowAptConf5(t *testing.T) {
	ubuntu24 := inventory.OS{ID: "ubuntu", IDLike: "debian", VersionID: "24.04", VersionCodename: "noble"}
	debian12OS := inventory.OS{ID: "debian", VersionID: "12", VersionCodename: "bookworm"}

	t.Run("99site.local.conf enabling unattended-upgrades is read", func(t *testing.T) {
		root := t.TempDir()
		writeAutoFile(t, root, "etc/apt/apt.conf.d/99site.local.conf",
			"APT::Periodic::Unattended-Upgrade \"1\";\n")
		got := agent.DetectAutoUpdates(root, ubuntu24, fakeSystemctl(nil, nil))
		if !slices.Equal(got, []string{"unattended-upgrades"}) {
			t.Fatalf("99site.local.conf enable = %v, want [unattended-upgrades]", got)
		}
	})

	t.Run("99site.local.conf disabling unattended-upgrades overrides 20auto-upgrades", func(t *testing.T) {
		root := t.TempDir()
		writeAutoFile(t, root, "etc/apt/apt.conf.d/20auto-upgrades",
			"APT::Periodic::Unattended-Upgrade \"1\";\n")
		writeAutoFile(t, root, "etc/apt/apt.conf.d/99site.local.conf",
			"APT::Periodic::Unattended-Upgrade \"0\";\n")
		got := agent.DetectAutoUpdates(root, debian12OS, fakeSystemctl(nil, nil))
		if got == nil || len(got) != 0 {
			t.Fatalf("99site.local.conf disable override = %#v, want empty []string{}", got)
		}
	})

	t.Run("multiple dots before .conf are read", func(t *testing.T) {
		root := t.TempDir()
		writeAutoFile(t, root, "etc/apt/apt.conf.d/50corp.web.prod.conf",
			"APT::Periodic::Unattended-Upgrade \"1\";\n")
		got := agent.DetectAutoUpdates(root, ubuntu24, fakeSystemctl(nil, nil))
		if !slices.Equal(got, []string{"unattended-upgrades"}) {
			t.Fatalf("50corp.web.prod.conf = %v, want [unattended-upgrades]", got)
		}
	})

	t.Run("hidden, backup, dpkg-dist, disabled and invalid names are skipped", func(t *testing.T) {
		root := t.TempDir()
		enable := "APT::Periodic::Unattended-Upgrade \"1\";\n"
		for _, name := range []string{
			".99hidden.conf",
			"99site.local.conf.dpkg-dist",
			"99site.local.conf.bak",
			"99site.local.conf~",
			"99site.disabled",
			"99 bad.conf",
		} {
			writeAutoFile(t, root, "etc/apt/apt.conf.d/"+name, enable)
		}
		got := agent.DetectAutoUpdates(root, ubuntu24, fakeSystemctl(nil, nil))
		if got == nil || len(got) != 0 {
			t.Fatalf("ignored apt.conf.d files produced %#v, want empty []string{}", got)
		}
	})
}

// Missing test (review-input/m3b-review3-findings.md):
// Doctor auto-updater warning path (inventory.CollectHost +
// agent.DetectAutoUpdates(root, info, nil) + i18n "autoUpdates") exercised
// offline on mounted roots without running real systemctl.
func TestM3bReview3_DoctorAutoUpdaterWarningWithoutSystemctl(t *testing.T) {
	t.Run("debian root with apt config and timer wants emits localized warning", func(t *testing.T) {
		root := copyHost(t, "debian12")
		writeAutoFile(t, root, "etc/apt/apt.conf.d/99site.local.conf",
			"APT::Periodic::Unattended-Upgrade \"1\";\n")
		writeAutoFile(t, root, "etc/systemd/system/timers.target.wants/apt-daily-upgrade.timer", "[Timer]\n")

		info, _, err := inventory.CollectHost(root, nil)
		if err != nil {
			t.Fatalf("CollectHost: %v", err)
		}
		eco, ok := info.Ecosystem()
		if !ok || eco != "Debian:12" {
			t.Fatalf("Ecosystem = %q (%v), want Debian:12", eco, ok)
		}
		updates := agent.DetectAutoUpdates(root, info, nil)
		want := []string{"apt-daily-upgrade.timer", "unattended-upgrades"}
		if !slices.Equal(updates, want) {
			t.Fatalf("doctor DetectAutoUpdates = %v, want %v", updates, want)
		}
		joined := strings.Join(updates, ", ")
		for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
			msg := i18n.T(lang, "autoUpdates", joined)
			if msg == "autoUpdates" || !strings.Contains(msg, "apt-daily-upgrade.timer") || !strings.Contains(msg, "unattended-upgrades") {
				t.Errorf("i18n %s autoUpdates = %q, want formatted warning containing %q", lang, msg, joined)
			}
		}
	})

	t.Run("rpm root with dnf-automatic.timer wants emits warning without systemctl", func(t *testing.T) {
		root := copyHost(t, "rocky9")
		writeAutoFile(t, root, "etc/systemd/system/timers.target.wants/dnf-automatic.timer", "[Timer]\n")

		// Matches cmd/scve/doctor.go: CollectHost(o.root, nil) parses os-release
		// even before rpm-qa.txt is loaded.
		info, _, _ := inventory.CollectHost(root, nil)
		eco, ok := info.Ecosystem()
		if !ok || eco != "Rocky Linux:9" {
			t.Fatalf("Ecosystem = %q (%v), want Rocky Linux:9", eco, ok)
		}
		updates := agent.DetectAutoUpdates(root, info, nil)
		if !slices.Equal(updates, []string{"dnf-automatic.timer"}) {
			t.Fatalf("doctor rpm DetectAutoUpdates = %v, want [dnf-automatic.timer]", updates)
		}
		msg := i18n.T("en", "autoUpdates", strings.Join(updates, ", "))
		if msg == "autoUpdates" || !strings.Contains(msg, "dnf-automatic.timer") {
			t.Errorf("i18n en autoUpdates = %q, want warning naming dnf-automatic.timer", msg)
		}
	})

	t.Run("clean root emits no auto-updater warning", func(t *testing.T) {
		root := copyHost(t, "debian12")
		info, _, err := inventory.CollectHost(root, nil)
		if err != nil {
			t.Fatalf("CollectHost: %v", err)
		}
		if updates := agent.DetectAutoUpdates(root, info, nil); len(updates) != 0 {
			t.Fatalf("clean root doctor DetectAutoUpdates = %v, want empty", updates)
		}
	})

	t.Run("detection failure surfaces unknown warning", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing-root")
		updates := agent.DetectAutoUpdates(missing, inventory.OS{ID: "debian", VersionID: "12"}, nil)
		if !slices.Equal(updates, []string{"unknown"}) {
			t.Fatalf("missing root doctor DetectAutoUpdates = %v, want [unknown]", updates)
		}
		msg := i18n.T("en", "autoUpdates", strings.Join(updates, ", "))
		if msg == "autoUpdates" || !strings.Contains(msg, "unknown") {
			t.Errorf("i18n en autoUpdates = %q, want warning naming unknown", msg)
		}
	})
}

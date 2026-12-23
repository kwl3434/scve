package agent

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/inventory"
)

// AutoUpdatesUnknown is reported instead of a list when the agent could not
// tell whether other updaters are active. The server also uses it for agents
// that do not report the field and for updater names it does not know.
const AutoUpdatesUnknown = "unknown"

// KnownAutoUpdaters lists the updater names an inventory may report.
var KnownAutoUpdaters = []string{"unattended-upgrades", "apt-daily-upgrade.timer", "dnf-automatic.timer", "dnf-automatic-install.timer", "yum-cron", "windows-update"}

// DetectAutoUpdates checks only the host's package manager family. Mounted
// roots must never query the system manager of the machine inspecting them.
// It returns an empty, non-nil list when no other updater is active and
// ["unknown"] when that cannot be determined (never nil): "none" and
// "unknown" must stay distinct on the server.
func DetectAutoUpdates(root string, info inventory.OS, systemctl func(string, string) (string, int, error)) []string {
	unknown := []string{AutoUpdatesUnknown}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return unknown
	}
	fs, err := os.OpenRoot(root)
	if err != nil {
		return unknown
	}
	defer fs.Close()
	if systemctl == nil && runtime.GOOS == "linux" && root == "/" {
		systemctl = queryUnit
	}
	unitOn := func(unit string) bool {
		verb, want, target := "is-enabled", "enabled", "multi-user.target"
		if strings.HasSuffix(unit, ".timer") {
			verb, want, target = "is-active", "active", "timers.target"
		}
		if systemctl != nil {
			out, code, err := systemctl(verb, unit)
			state := strings.TrimSpace(out)
			if err == nil && state != "" {
				return code == 0 && (state == want || state == want+"-runtime")
			}
		}
		// Enabled units are the best indication available offline. Lstat
		// works even for absolute links pointing outside a mounted root.
		const dir = "etc/systemd/system/"
		if link, _ := fs.Readlink(dir + unit); link == "/dev/null" {
			return false
		}
		if f, err := fs.Stat(dir + unit); err == nil && f.Size() == 0 {
			return false
		}
		_, err := fs.Lstat(dir + target + ".wants/" + unit)
		return err == nil
	}
	found := []string{}
	switch info.ID {
	case "debian", "ubuntu":
		enabled, configured, ok := aptPeriodic(fs)
		if !ok {
			return unknown
		}
		if enabled || (!configured && unitOn("unattended-upgrades.service")) {
			found = append(found, "unattended-upgrades")
		}
		if unitOn("apt-daily-upgrade.timer") {
			found = append(found, "apt-daily-upgrade.timer")
		}
	case "rocky", "almalinux", "rhel":
		for _, name := range []string{"dnf-automatic.timer", "dnf-automatic-install.timer", "yum-cron.service"} {
			if unitOn(name) {
				found = append(found, strings.TrimSuffix(name, ".service"))
			}
		}
	default:
		// A family whose updaters this agent cannot check.
		return unknown
	}
	slices.Sort(found)
	return found
}

func queryUnit(verb, unit string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemctl", verb, unit)
	out, err := cmd.Output()
	if cmd.ProcessState == nil || ctx.Err() != nil {
		return "", -1, err
	}
	// systemctl also returns nonzero for a successful inactive query.
	return string(out), cmd.ProcessState.ExitCode(), nil
}

var (
	aptNameChars = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	aptComments  = regexp.MustCompile(`(?s)/\*.*?\*/|(?://|#)[^\n]*`)
	aptUpgrade   = regexp.MustCompile(`(?i)(?:^|[;{}])\s*APT::Periodic::Unattended-Upgrade\s+"?([a-z0-9]+)"?\s*;`)
)

// aptFragment follows apt.conf(5) and apt's GetListOfFilesInDir: files in
// apt.conf.d are read when they have no extension or the extension "conf"
// (the part after the last dot, so "99site.local.conf" is read) and contain
// only letters, digits, "_", "-" and "."; names starting with a dot are not.
// https://manpages.debian.org/bookworm/apt/apt.conf.5.en.html
func aptFragment(name string) bool {
	if name == "" || name[0] == '.' || !aptNameChars.MatchString(name) {
		return false
	}
	return !strings.Contains(name, ".") || strings.HasSuffix(name, ".conf")
}

// apt reads fragments in lexical order, then the main configuration.
// An explicit disable takes precedence over service enablement. ok is false
// when a configuration that exists could not be read.
func aptPeriodic(fs *os.Root) (enabled, configured, ok bool) {
	ok = true
	read := func(path string) {
		b, err := fs.ReadFile(path)
		if err != nil {
			if !os.IsNotExist(err) {
				ok = false
			}
			return
		}
		content := aptComments.ReplaceAllString(string(b), " ")
		for _, line := range strings.SplitAfter(content, ";") {
			if match := aptUpgrade.FindStringSubmatch(line); match != nil {
				v := strings.ToLower(match[1])
				n, _ := strconv.Atoi(v)
				enabled, configured = n > 0 || v == "true" || v == "yes" || v == "always" || v == "on", true
			}
		}
	}
	const dir = "etc/apt/apt.conf.d"
	if d, err := fs.Open(dir); err == nil {
		names, err := d.Readdirnames(-1)
		d.Close()
		if err != nil {
			ok = false
		}
		slices.Sort(names)
		for _, name := range names {
			if !aptFragment(name) {
				continue
			}
			// Directories and other non-files are skipped like apt does.
			if st, err := fs.Stat(dir + "/" + name); err != nil || !st.Mode().IsRegular() {
				continue
			}
			read(dir + "/" + name)
		}
	} else if !os.IsNotExist(err) {
		ok = false
	}
	read("etc/apt/apt.conf")
	return
}

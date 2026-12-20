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

// DetectAutoUpdates checks only the host's package manager family. Mounted
// roots must never query the system manager of the machine inspecting them.
func DetectAutoUpdates(root string, info inventory.OS, systemctl func(string, string) (string, int, error)) []string {
	fs, err := os.OpenRoot(root)
	if err != nil {
		return nil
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
	var found []string
	switch info.ID {
	case "debian", "ubuntu":
		enabled, configured := aptPeriodic(fs)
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
	aptFragment = regexp.MustCompile(`^[A-Za-z0-9_-]+(?:\.conf)?$`)
	aptComments = regexp.MustCompile(`(?s)/\*.*?\*/|(?://|#)[^\n]*`)
	aptUpgrade  = regexp.MustCompile(`(?i)(?:^|[;{}])\s*APT::Periodic::Unattended-Upgrade\s+"?([a-z0-9]+)"?\s*;`)
)

// apt reads fragments in lexical order, then the main configuration.
// An explicit disable takes precedence over service enablement.
func aptPeriodic(fs *os.Root) (enabled, configured bool) {
	read := func(path string) {
		b, err := fs.ReadFile(path)
		if err != nil {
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
		names, _ := d.Readdirnames(-1)
		d.Close()
		slices.Sort(names)
		for _, name := range names {
			if aptFragment.MatchString(name) {
				read(dir + "/" + name)
			}
		}
	}
	read("etc/apt/apt.conf")
	return
}

package patch

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Probe time limits (docs/spec/m3-patch.md, "Health checks").
const (
	portTimeout    = 3 * time.Second
	httpTimeout    = 5 * time.Second
	commandTimeout = 30 * time.Second
	hookTimeout    = 30 * time.Minute
	failuresInRow  = 3
)

// interfaceAddrs lists the host's own addresses; a server-defined http check
// may point only to loopback or to one of them.
var interfaceAddrs = net.InterfaceAddrs

// validateRequest checks targets and checks before any package-manager call.
// It returns a reason key and a detail, or "" when the request is valid.
func validateRequest(r Request) (string, string) {
	if len(r.Targets) == 0 {
		return ReasonNoTargets, "no targets"
	}
	for _, t := range r.Targets {
		if !ValidName(t.Name) || !ValidName(t.Version) || (t.Arch != "" && !ValidName(t.Arch)) {
			return ReasonInvalidTarget, fmt.Sprintf("invalid target %q=%q (%q)", t.Name, t.Version, t.Arch)
		}
	}
	for _, c := range r.Checks {
		if detail := validateCheck(c); detail != "" {
			return ReasonCheckNotAllowed, detail
		}
	}
	return "", ""
}

func validateCheck(c Check) string {
	switch c.Kind {
	case "unit":
		if !ValidUnit(c.Unit) {
			return fmt.Sprintf("unit check: invalid unit %q", c.Unit)
		}
	case "port":
		host, port, err := net.SplitHostPort(c.Addr)
		n, perr := strconv.Atoi(port)
		if err != nil || host == "" || perr != nil || n < 1 || n > 65535 || strings.HasPrefix(host, "-") {
			return fmt.Sprintf("port check: invalid address %q", c.Addr)
		}
	case "http", "error_rate":
		u, err := url.Parse(c.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Sprintf("%s check: invalid URL %q", c.Kind, c.URL)
		}
		if !c.Local && !localURL(u) {
			return fmt.Sprintf("%s check: a server-defined URL must point to loopback or this host: %q", c.Kind, c.URL)
		}
		if c.Kind == "error_rate" && (c.MaxPct < 0 || c.MaxPct > 100) {
			return fmt.Sprintf("error_rate check: threshold %v%% is outside 0-100", c.MaxPct)
		}
	case "command":
		if !c.Local {
			return "command check: only the local file /etc/scve/checks.json may define commands"
		}
		if len(c.Argv) == 0 || c.Argv[0] == "" {
			return "command check: empty argv"
		}
	default:
		return fmt.Sprintf("unknown check kind %q", c.Kind)
	}
	return ""
}

// localURL reports whether u points to loopback or one of the host's own
// addresses. Host names other than "localhost" are refused: their address
// could change between the check and the probe.
func localURL(u *url.URL) bool {
	if u.User != nil {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() {
		return true
	}
	if ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	addrs, err := interfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		s := a.String()
		if p, err := netip.ParsePrefix(s); err == nil {
			if p.Addr().Unmap().WithZone("") == ip {
				return true
			}
			continue
		}
		if own, err := netip.ParseAddr(s); err == nil && own.Unmap().WithZone("") == ip {
			return true
		}
	}
	return false
}

// runnableLater reports whether a check read back from a journal may still be
// run. Check.Local is not stored, so command checks and non-local URLs are
// skipped instead of trusting the journal.
func runnableLater(c Check) bool {
	if c.Local {
		return true
	}
	return validateCheck(c) == ""
}

func checkName(c Check) string {
	switch c.Kind {
	case "unit":
		return "unit " + c.Unit
	case "port":
		return "port " + c.Addr
	case "http", "error_rate":
		return c.Kind + " " + c.URL
	case "command":
		return "command " + strings.Join(c.Argv, " ")
	}
	return c.Kind
}

// probe runs one check once.
func (e *Engine) probe(ctx context.Context, c Check) (bool, string) {
	switch c.Kind {
	case "unit":
		active, err := e.Svc.Active(ctx, c.Unit)
		if err != nil {
			return false, fmt.Sprintf("unit %s: %v", c.Unit, err)
		}
		if !active {
			return false, fmt.Sprintf("unit %s is not active", c.Unit)
		}
	case "port":
		pctx, cancel := context.WithTimeout(ctx, portTimeout)
		defer cancel()
		if err := e.Probe.Port(pctx, c.Addr); err != nil {
			return false, fmt.Sprintf("port %s: %v", c.Addr, err)
		}
	case "http", "error_rate":
		pctx, cancel := context.WithTimeout(ctx, httpTimeout)
		defer cancel()
		status, err := e.Probe.HTTP(pctx, c.URL, c.Insecure)
		if err != nil {
			return false, fmt.Sprintf("http %s: %v", c.URL, err)
		}
		if status < 200 || status > 399 {
			return false, fmt.Sprintf("http %s: status %d", c.URL, status)
		}
	case "command":
		pctx, cancel := context.WithTimeout(ctx, commandTimeout)
		defer cancel()
		if err := e.Probe.Command(pctx, c.Argv); err != nil {
			return false, fmt.Sprintf("command %s: %v", strings.Join(c.Argv, " "), err)
		}
	default:
		return false, fmt.Sprintf("unknown check kind %q", c.Kind)
	}
	return true, ""
}

// checkOnce runs every check (error_rate excluded: it needs a soak); a check
// fails after 3 failures in a row, CheckInterval apart. It returns the
// details of the failed checks.
func (e *Engine) checkOnce(ctx context.Context, checks []Check) []string {
	var failed []string
	for _, c := range checks {
		if c.Kind == "error_rate" {
			continue
		}
		var detail string
		ok := false
		for try := 0; try < failuresInRow; try++ {
			if try > 0 {
				if e.sleep(ctx, e.interval()) != nil {
					break
				}
			}
			if ok, detail = e.probe(ctx, c); ok {
				break
			}
		}
		if !ok {
			failed = append(failed, detail)
		}
	}
	return failed
}

// soak probes every check each CheckInterval for the soak time. It returns
// the failure detail, or interrupted when ctx ends.
func (e *Engine) soak(ctx context.Context, checks []Check, soak time.Duration) (string, bool) {
	iv := e.interval()
	rounds := int((soak + iv - 1) / iv)
	if rounds < 1 {
		rounds = 1
	}
	streak := make([]int, len(checks))
	fails := make([]int, len(checks))
	for round := 0; round < rounds; round++ {
		results := map[string]bool{}
		httpKey := func(c Check) string { return c.URL + "\x00" + strconv.FormatBool(c.Insecure) }
		for j, c := range checks {
			if c.Kind == "error_rate" {
				continue
			}
			ok, detail := e.probe(ctx, c)
			if ctx.Err() != nil {
				return "", true
			}
			if c.Kind == "http" {
				results[httpKey(c)] = ok
			}
			if ok {
				streak[j] = 0
				continue
			}
			streak[j]++
			if streak[j] >= failuresInRow {
				return fmt.Sprintf("%s failed %d times in a row: %s", checkName(c), failuresInRow, detail), false
			}
		}
		for j, c := range checks {
			if c.Kind != "error_rate" {
				continue
			}
			ok, seen := results[httpKey(c)]
			if !seen {
				ok, _ = e.probe(ctx, Check{Kind: "http", URL: c.URL, Insecure: c.Insecure})
				if ctx.Err() != nil {
					return "", true
				}
				results[httpKey(c)] = ok
			}
			if !ok {
				fails[j]++
			}
			// Over the whole soak the rate is fails/rounds; stop as soon as
			// the threshold can no longer be met.
			if float64(fails[j])*100 > c.MaxPct*float64(rounds) {
				return fmt.Sprintf("error rate of %s: %d failed probes of %d exceed %v%%", c.URL, fails[j], rounds, c.MaxPct), false
			}
		}
		if e.sleep(ctx, iv) != nil {
			return "", true
		}
	}
	return "", false
}

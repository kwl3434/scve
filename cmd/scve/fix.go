package main

// scve fix, scve rollback and scve tx: thin wrappers around internal/patch
// (docs/spec/m3-patch.md, "CLI").

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/i18n"
	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/repo"
	"github.com/kwl3434/scve/internal/vulndb"
	"golang.org/x/term"
)

const patchStateDir = "/var/lib/scve"

// Exit codes of fix, rollback and tx.
const (
	exitDone       = 0
	exitError      = 1
	exitNothing    = 2
	exitRefused    = 3
	exitRolledBack = 4
	exitHuman      = 5
)

type patchFlags struct {
	plan, yes, json, allowExternal, stateful, noRollback, last bool
	cves, packages                                            []string
	priority, stateDir, id                                    string
	soak                                                      time.Duration
}

func patchMain(command string, args []string) int {
	var o options
	var f patchFlags
	usage := func() int {
		fmt.Fprintln(os.Stderr, i18n.T(i18n.Lang(o.lang), "usage"))
		return exitError
	}
	if command == "tx" {
		if len(args) == 0 {
			return usage()
		}
		command, args = "tx "+args[0], args[1:]
	}
	if (command == "rollback" || command == "tx show") && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		f.id, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.lang, "lang", "", "")
	fs.StringVar(&f.stateDir, "state-dir", patchStateDir, "")
	switch command {
	case "fix":
		fs.BoolVar(&f.plan, "plan", false, "")
		fs.Func("cve", "", repeat(&f.cves))
		fs.Func("package", "", repeat(&f.packages))
		fs.StringVar(&f.priority, "priority", "", "")
		fs.BoolVar(&f.allowExternal, "allow-external", false, "")
		fs.BoolVar(&f.json, "json", false, "")
		fs.BoolVar(&f.yes, "yes", false, "")
		fs.DurationVar(&f.soak, "soak", 0, "")
		fs.BoolVar(&f.stateful, "stateful", false, "")
		fs.BoolVar(&f.noRollback, "no-rollback", false, "")
		fs.StringVar(&o.data, "data", os.Getenv("SCVE_DATA"), "")
		fs.Func("internal-suffix", "", repeat(&o.suffixes))
	case "rollback":
		fs.BoolVar(&f.last, "last", false, "")
		fs.BoolVar(&f.yes, "yes", false, "")
	case "tx list", "tx show":
		fs.BoolVar(&f.json, "json", false, "")
	default:
		return usage()
	}
	err := fs.Parse(args)
	o.lang = i18n.Lang(o.lang)
	if err != nil || fs.NArg() != 0 ||
		command == "rollback" && (f.id == "") == !f.last ||
		command == "tx show" && f.id == "" ||
		f.priority != "" && !slices.Contains(priorities, f.priority) ||
		f.soak < 0 || f.stateDir == "" {
		return usage()
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if command == "tx list" || command == "tx show" {
		return o.txCommand(&patch.Engine{StateDir: f.stateDir}, command, f)
	}
	if runtime.GOOS != "linux" {
		fmt.Fprintln(os.Stderr, o.t("patch.linuxOnly"))
		return exitError
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, o.t("patch.notRoot"))
		return exitRefused
	}
	cfg, err := patch.LoadLocalConfig(patch.LocalConfigPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, o.t("patch.configUnsafe", patch.LocalConfigPath))
		fmt.Fprintln(os.Stderr, o.t("patch.detail", err.Error()))
		return exitRefused
	}
	run := patch.ExecRunner{}
	pm := detectPackageManager(run)
	if pm == nil {
		fmt.Fprintln(os.Stderr, o.t("patch.noBackend"))
		return exitError
	}
	eng := &patch.Engine{PM: pm, Svc: patch.NewSystemd(run), Probe: patch.NewProber(), Hooks: cfg.EngineHooks(), StateDir: f.stateDir}
	recovered, err := eng.Recover(ctx)
	for _, tx := range recovered {
		fmt.Println(o.t("patch.recovered", tx.ID, o.state(tx.State)))
	}
	if errors.Is(err, patch.ErrBusy) {
		fmt.Fprintln(os.Stderr, o.t("patch.reason", o.t(patch.ReasonTxRunning)))
		return exitRefused
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, o.t("patch.error", err.Error()))
		return exitError
	}
	if command == "rollback" {
		return o.rollbackCommand(ctx, eng, f)
	}
	return o.fixCommand(ctx, eng, pm, cfg, f)
}

func detectPackageManager(run patch.Runner) patch.PackageManager {
	_, dpkg := exec.LookPath("dpkg-query")
	_, aptGet := exec.LookPath("apt-get")
	if dpkg == nil && aptGet == nil {
		return patch.NewApt(run)
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		return patch.NewDnf(run, false)
	}
	if _, err := exec.LookPath("yum"); err == nil {
		return patch.NewDnf(run, true)
	}
	return nil
}

func (o options) state(s string) string { return o.t("patch.state." + s) }

func (o options) version(v string) string {
	if v == "" {
		return o.t("patch.notInstalled")
	}
	return v
}

// collectHost reads this host's inventory like the agent does: dpkg status
// directly, rpm through rpm -qa.
func collectHost() (inventory.OS, []inventory.Package, error) {
	info, pkgs, err := inventory.Collect("/", nil)
	if _, ok := info.Ecosystem(); ok && info.ID != "debian" && info.ID != "ubuntu" {
		out, e := exec.Command("rpm", "-qa", "--qf", `%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n`).Output()
		if e != nil {
			return info, nil, e
		}
		return inventory.Collect("/", bytes.NewReader(out))
	}
	return info, pkgs, err
}

func (o options) wanted(fd match.Finding, f patchFlags) bool {
	if f.priority != "" && fd.Priority != f.priority {
		return false
	}
	if len(f.cves) > 0 && !slices.ContainsFunc(f.cves, func(id string) bool {
		return strings.EqualFold(id, fd.ID) || slices.ContainsFunc(fd.Advisories, func(a string) bool { return strings.EqualFold(a, id) })
	}) {
		return false
	}
	if len(f.packages) > 0 && !slices.Contains(f.packages, fd.Package) && (fd.Source == "" || !slices.Contains(f.packages, fd.Source)) {
		return false
	}
	return true
}

type planReport struct {
	Schema  string          `json:"schema"`
	Targets []patch.Target  `json:"targets"`
	Skipped []patch.Skipped `json:"skipped"`
	Tx      patch.Tx        `json:"tx"`
}

func (o options) fixCommand(ctx context.Context, eng *patch.Engine, pm patch.PackageManager, cfg patch.LocalConfig, f patchFlags) int {
	fail := func(key string) int {
		fmt.Fprintln(os.Stderr, o.t(key))
		return exitError
	}
	o.root = "/"
	if o.data == "" {
		o.data = defaultDir()
	}
	if o.data == "" {
		return fail("dataHint")
	}
	info, pkgs, err := collectHost()
	eco, ok := info.Ecosystem()
	if !ok {
		return fail("unsupported")
	}
	if err != nil {
		return fail("inventoryHint")
	}
	db, kev, epss, err := vulndb.Store{Dir: o.data}.LoadFor([]string{eco}, inventory.PackageNames(pkgs))
	if err != nil {
		return fail("dbHint")
	}
	repos, err := repositories(o.root, info, pkgs)
	if err != nil {
		return fail("repoHint")
	}
	for i := range repos {
		repos[i].Location = repo.Classify(repos[i].URL, o.suffixes)
	}
	indexes, _, err := repo.LocalIndexes(o.root, repos)
	if err != nil {
		return fail("cacheError")
	}
	findings, err := match.Match(info, pkgs, db, kev, epss)
	if err != nil {
		return fail("matchError")
	}

	// --internal-only is the default when the host has an internal repository.
	hasInternal := false
	for _, r := range repos {
		if r.Enabled && r.Location == "internal" {
			hasInternal = true
		}
	}
	internalOnly := hasInternal && !f.allowExternal
	src := patch.Sources{InternalOnly: internalOnly}
	for _, r := range repos {
		if r.Enabled && (!internalOnly || r.Location == "internal") {
			src.Repos = append(src.Repos, r)
		}
	}

	var selected []match.Finding
	var skipped []patch.Skipped
	availability := map[string]string{}
	for _, fd := range findings {
		if !o.wanted(fd, f) {
			continue
		}
		fd.Fix = repo.Availability(fd, eco, indexes)
		availability[fd.Package+"\x00"+fd.ID] = fd.Fix
		if fd.FixedVersion == "" {
			skipped = append(skipped, patch.Skipped{Package: fd.Package, ID: fd.ID, Reason: "no-fix"})
			continue
		}
		selected = append(selected, fd)
	}
	var targets []patch.Target
	if len(selected) > 0 {
		lister, ok := pm.(patch.Lister)
		if !ok {
			return fail("patch.noBackend")
		}
		_ = pm.Refresh(ctx, src) // fresh lists for the offers; Engine.Plan refreshes again and waits for locks
		var names []string
		for _, fd := range selected {
			s := cmp.Or(fd.Source, fd.Package)
			for _, p := range pkgs {
				if (cmp.Or(p.SourceName, p.Name) == s || p.Name == fd.Package) && !slices.Contains(names, p.Name) {
					names = append(names, p.Name)
				}
			}
		}
		offers, err := lister.Available(ctx, src, names)
		if err != nil {
			fmt.Fprintln(os.Stderr, o.t("patch.error", err.Error()))
			return exitError
		}
		var sk []patch.Skipped
		targets, sk = patch.SelectTargets(eco, selected, pkgs, offers)
		for _, s := range sk {
			if internalOnly && availability[s.Package+"\x00"+s.ID] == "fixable-external" {
				s.Reason = "fixable-external"
			}
			skipped = append(skipped, s)
		}
	}
	report := planReport{Schema: "scve.fix-plan/v1", Targets: targets, Skipped: skipped}
	if report.Targets == nil {
		report.Targets = []patch.Target{}
	}
	if report.Skipped == nil {
		report.Skipped = []patch.Skipped{}
	}
	if len(targets) == 0 {
		if f.json {
			_ = json.NewEncoder(os.Stdout).Encode(report)
		} else {
			o.printSkipped(skipped)
			fmt.Println(o.t("patch.nothing"))
		}
		return exitNothing
	}

	req := patch.Request{
		Sources: src, Checks: cfg.Checks, Soak: f.soak,
		Stateful: f.stateful || cfg.Stateful, AllowNoRollback: f.noRollback, Origin: "cli",
	}
	for _, t := range targets {
		req.Targets = append(req.Targets, t.Pkg)
	}
	ptx, err := eng.Plan(ctx, req)
	if err != nil {
		fmt.Fprintln(os.Stderr, o.t("patch.error", err.Error()))
		return exitError
	}
	report.Tx = ptx
	if f.json && f.plan {
		_ = json.NewEncoder(os.Stdout).Encode(report)
	} else {
		o.printPlan(pm.Name(), targets, skipped, ptx, cfg, f)
	}
	if ptx.State != patch.StatePlanned {
		if !f.json || !f.plan {
			o.printReason(ptx)
		}
		return exitRefused
	}
	if len(ptx.Plan) == 0 {
		if !f.json {
			fmt.Println(o.t("patch.nothing"))
		}
		return exitNothing
	}
	if f.plan {
		return exitDone
	}
	if !o.confirm(f.yes, o.t("patch.confirm")) {
		return exitRefused
	}
	tx, err := eng.Apply(ctx, req)
	if f.json {
		_ = json.NewEncoder(os.Stdout).Encode(tx)
	} else {
		o.printResult(tx, err)
	}
	return exitFor(tx, err)
}

func (o options) printSkipped(skipped []patch.Skipped) {
	for _, s := range skipped {
		fmt.Println(o.t("patch.skipped", s.Package, s.ID, o.t(s.Reason)))
	}
}

func (o options) printPlan(pmName string, targets []patch.Target, skipped []patch.Skipped, ptx patch.Tx, cfg patch.LocalConfig, f patchFlags) {
	fmt.Println(o.t("patch.planTitle", pmName))
	for _, t := range targets {
		fmt.Println(o.t("patch.planRow", t.Pkg.Name, o.version(t.From), t.Pkg.Version, o.t(repo.Classify(t.Repo, o.suffixes))))
	}
	var extra []string
	for _, c := range ptx.Plan {
		isTarget := slices.ContainsFunc(targets, func(t patch.Target) bool { return t.Pkg.Name == c.Name })
		if !isTarget {
			extra = append(extra, fmt.Sprintf("%s %s -> %s", c.Name, o.version(c.From), o.version(c.To)))
		}
	}
	if len(extra) > 0 {
		fmt.Println(o.t("patch.extra", strings.Join(extra, ", ")))
	}
	if ptx.Reason == patch.ReasonNoRollback {
		fmt.Println(o.t("patch.rollbackNo", lastDetail(ptx, patch.StateFetching)))
	} else if ptx.State == patch.StatePlanned {
		fmt.Println(o.t("patch.rollbackOK"))
	}
	var units []string
	for _, c := range cfg.Checks {
		if c.Kind == "unit" {
			units = append(units, c.Unit)
		}
	}
	if len(units) > 0 {
		fmt.Println(o.t("patch.restarts", strings.Join(units, ", ")))
	} else {
		fmt.Println(o.t("patch.restartsNone"))
	}
	o.printSkipped(skipped)
}

// lastDetail returns the detail of the last event of step (any step when
// step is empty) that has one.
func lastDetail(tx patch.Tx, step string) string {
	for i := len(tx.Events) - 1; i >= 0; i-- {
		ev := tx.Events[i]
		if ev.Detail != "" && (step == "" || ev.Step == step) && ev.Status != "started" {
			return ev.Detail
		}
	}
	return ""
}

func (o options) printReason(tx patch.Tx) {
	if tx.Reason != "" {
		fmt.Fprintln(os.Stderr, o.t("patch.reason", o.t(tx.Reason)))
	}
	for i := len(tx.Events) - 1; i >= 0; i-- {
		if ev := tx.Events[i]; ev.Status == "failed" && ev.Detail != "" {
			fmt.Fprintln(os.Stderr, o.t("patch.detail", ev.Detail))
			break
		}
	}
}

func (o options) printResult(tx patch.Tx, err error) {
	if tx.State != "" {
		fmt.Println(o.t("patch.result", cmp.Or(tx.ID, "-"), o.state(tx.State)))
	}
	if tx.State != patch.StateDone && tx.State != patch.StateRolledBack || tx.State == patch.StateRolledBack && tx.Reason != "" {
		o.printReason(tx)
	}
	for _, m := range tx.Mismatches {
		fmt.Fprintln(os.Stderr, o.t("patch.mismatch", m.Name, o.version(m.From), o.version(m.To)))
	}
	if tx.RebootRequired {
		fmt.Println(o.t("patch.reboot"))
	}
	if err != nil && tx.State != patch.StateRefused {
		fmt.Fprintln(os.Stderr, o.t("patch.error", err.Error()))
	}
}

func exitFor(tx patch.Tx, err error) int {
	switch tx.State {
	case patch.StateDone:
		return exitDone
	case patch.StateRefused, patch.StateUnhealthyBefore, patch.StateAborted:
		return exitRefused
	case patch.StateRolledBack:
		return exitRolledBack
	case patch.StateRollbackFailed, patch.StateFailedNeedsHuman:
		return exitHuman
	}
	return exitError
}

// confirm asks once (y/N). Without a terminal and without --yes it refuses.
func (o options) confirm(yes bool, prompt string) bool {
	if yes {
		return true
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintln(os.Stderr, o.t("patch.needYes"))
		return false
	}
	fmt.Fprint(os.Stderr, prompt)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	fmt.Fprintln(os.Stderr, o.t("patch.cancelled"))
	return false
}

func (o options) rollbackCommand(ctx context.Context, eng *patch.Engine, f patchFlags) int {
	id := f.id
	if f.last {
		list, err := eng.List()
		if err != nil {
			fmt.Fprintln(os.Stderr, o.t("patch.error", err.Error()))
			return exitError
		}
		for _, tx := range list {
			if tx.State == patch.StateDone || tx.State == patch.StateFailedNeedsHuman {
				id = tx.ID
				break
			}
		}
		if id == "" {
			fmt.Println(o.t("patch.noTx"))
			return exitNothing
		}
	}
	tx, err := eng.Get(id)
	if err != nil {
		fmt.Fprintln(os.Stderr, o.t("patch.error", err.Error()))
		return exitError
	}
	fmt.Println(o.t("patch.result", tx.ID, o.state(tx.State)))
	for _, c := range tx.Diff {
		fmt.Println(o.t("patch.diffRow", c.Name, o.version(c.To), o.version(c.From)))
	}
	if !o.confirm(f.yes, o.t("patch.confirmRollback", tx.ID)) {
		return exitRefused
	}
	rb, err := eng.Rollback(ctx, id)
	o.printResult(rb, err)
	switch {
	case rb.State == patch.StateRolledBack:
		return exitDone
	case rb.State == patch.StateRefused || errors.Is(err, patch.ErrBusy) || errors.Is(err, patch.ErrRefused):
		return exitRefused
	case rb.State == patch.StateRollbackFailed:
		return exitHuman
	}
	return exitError
}

func (o options) txCommand(eng *patch.Engine, command string, f patchFlags) int {
	if command == "tx list" {
		list, err := eng.List()
		if err != nil {
			fmt.Fprintln(os.Stderr, o.t("patch.error", err.Error()))
			return exitError
		}
		if f.json {
			if list == nil {
				list = []patch.Tx{}
			}
			_ = json.NewEncoder(os.Stdout).Encode(list)
			return exitDone
		}
		if len(list) == 0 {
			fmt.Println(o.t("patch.noTx"))
			return exitDone
		}
		fmt.Println(o.t("patch.listHeader"))
		for _, tx := range list {
			started := "-"
			if len(tx.Events) > 0 {
				started = tx.Events[0].Time.UTC().Format("2006-01-02 15:04")
			}
			fmt.Printf("%s  %s  %s  %s  %d\n", tx.ID, o.state(tx.State), cmp.Or(tx.Request.Origin, "-"), started, len(tx.Diff))
		}
		return exitDone
	}
	tx, err := eng.Get(f.id)
	if err != nil {
		fmt.Fprintln(os.Stderr, o.t("patch.error", err.Error()))
		return exitError
	}
	if f.json {
		_ = json.NewEncoder(os.Stdout).Encode(tx)
		return exitDone
	}
	fmt.Println(o.t("patch.result", tx.ID, o.state(tx.State)))
	if tx.Reason != "" {
		fmt.Println(o.t("patch.reason", o.t(tx.Reason)))
	}
	for _, c := range tx.Diff {
		fmt.Println(o.t("patch.diffRow", c.Name, o.version(c.From), o.version(c.To)))
	}
	for _, m := range tx.Mismatches {
		fmt.Println(o.t("patch.mismatch", m.Name, o.version(m.From), o.version(m.To)))
	}
	if tx.RebootRequired {
		fmt.Println(o.t("patch.reboot"))
	}
	for _, ev := range tx.Events {
		fmt.Printf("%s  %s  %s  %s\n", ev.Time.UTC().Format(time.RFC3339), ev.Step, ev.Status, ev.Detail)
	}
	return exitDone
}

// Package patch is the host patch engine of scve M3a (docs/spec/m3-patch.md).
//
// One transaction (tx) upgrades packages on one host to exact versions,
// restarts what uses them, checks that the services stay healthy and puts the
// previous versions back on its own when something fails. Every step is
// written to a journal first, so a crash never leaves the host in an unknown
// state. Package-changing commands run only through PackageManager and
// Services, which keeps the engine testable with fakes.
package patch

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/repo"
)

// ---------------------------------------------------------------------------
// Go contract (docs/spec/m3-patch.md, "Go contract"; fixed).

type Pkg struct{ Name, Arch, Version string } // Version: full dpkg/rpm version, rpm epoch kept as "0:"

type Change struct {
	Name, Arch string
	From, To   string // From "" = newly installed, To "" = removed
}

type Sources struct {
	InternalOnly bool
	Repos        []repo.Repo // allowed repositories; empty = all enabled ones
}

type PackageManager interface {
	Name() string // "apt", "dnf" or "yum"
	Installed(ctx context.Context) ([]Pkg, error)
	Holds(ctx context.Context) ([]string, error)
	Refresh(ctx context.Context, s Sources) error                         // apt-get update / dnf makecache, allowed sources only
	Plan(ctx context.Context, s Sources, targets []Pkg) ([]Change, error) // dry run, nothing changes
	Fetch(ctx context.Context, dir string, pkgs []Pkg) (files []string, missing []Pkg, err error)
	Install(ctx context.Context, s Sources, targets []Pkg) error
	Restore(ctx context.Context, files []string, remove []Pkg) error // one transaction where possible
}

type Services interface {
	NeedRestart(ctx context.Context, changed []Change) ([]string, error) // systemd unit names
	Restart(ctx context.Context, unit string) error
	Active(ctx context.Context, unit string) (bool, error)
	RebootRequired(ctx context.Context) (bool, error)
}

type Prober interface {
	Port(ctx context.Context, addr string) error
	HTTP(ctx context.Context, url string, insecure bool) (status int, err error)
	Command(ctx context.Context, argv []string) error
}

type Check struct {
	Kind     string   `json:"kind"` // unit, port, http, error_rate, command
	Unit     string   `json:"unit,omitempty"`
	Addr     string   `json:"addr,omitempty"` // host:port
	URL      string   `json:"url,omitempty"`
	Insecure bool     `json:"insecure,omitempty"`
	MaxPct   float64  `json:"max_pct,omitempty"` // error_rate threshold
	Argv     []string `json:"argv,omitempty"`    // command, local only
	Local    bool     `json:"-"`                 // set by the engine for checks read from the local file
}

type Request struct {
	Targets         []Pkg
	Sources         Sources
	Checks          []Check
	Soak            time.Duration // 0 = 5 min
	Stateful        bool
	AllowNoRollback bool
	Origin          string // "cli" or a server job id, stored in the journal
}

type Event struct {
	CauseKey  string    `json:"cause_key,omitempty"`
	DetailKey string    `json:"detail_key,omitempty"`
	Params    []string  `json:"params,omitempty"`
	Time      time.Time `json:"time"`
	Step      string    `json:"step"`
	Status    string    `json:"status"` // started, passed, failed, skipped
	Detail    string    `json:"detail,omitempty"`
}

type Tx struct {
	Schema            int      `json:"schema"`
	InternalSuffixes  []string `json:"internal_suffixes,omitempty"`
	InstallBackend    string   `json:"install_backend,omitempty"`
	PreparingInstall  bool     `json:"preparing_install,omitempty"`
	RestoreReadFailed bool     `json:"restore_read_failed,omitempty"`
	BeforeRestore     []Pkg    `json:"before_restore"`
	RestartFailures   []string `json:"restart_failures,omitempty"`
	RebootOnly        []string `json:"reboot_only,omitempty"`

	Digests         map[string]string `json:"digests,omitempty"`
	ManualRollback  bool              `json:"manual_rollback,omitempty"`
	ScopeUnknown    bool              `json:"scope_unknown,omitempty"`
	PlannedRestarts []string          `json:"planned_restarts,omitempty"`
	Holds           []string          `json:"holds,omitempty"`

	ID             string   `json:"id"`
	State          string   `json:"state"`
	Request        Request  `json:"request"`
	Plan           []Change `json:"plan"`
	Snapshot       []Pkg    `json:"snapshot"`
	Diff           []Change `json:"diff"`
	OldFiles       []string `json:"old_files"`
	RebuiltFiles   []string `json:"rebuilt_files,omitempty"`
	Restarted      []string `json:"restarted"`
	RebootRequired bool     `json:"reboot_required"`
	Reason         string   `json:"reason,omitempty"`     // i18n key of the refusal or failure
	Mismatches     []Change `json:"mismatches,omitempty"` // rollback-failed: want From, got To
	Events         []Event  `json:"events"`
}

type Hooks struct{ PrePatch, PostRollback []string } // argv, local only

type Engine struct {
	// Production sets these from trusted host configuration, never a request.
	RunningKernel func(context.Context) (string, error)
	ConfigPath    string
	RequireRoot   bool

	PM            PackageManager
	Svc           Services
	Probe         Prober
	Hooks         Hooks
	StateDir      string
	Now           func() time.Time                                 // nil = time.Now
	Sleep         func(ctx context.Context, d time.Duration) error // nil = real sleep; tests advance a fake clock
	FreeSpace     func(dir string) (uint64, error)                 // nil = real
	LockWait      time.Duration                                    // 0 = 10 min
	CheckInterval time.Duration                                    // 0 = 10 s
	RestartGrace  time.Duration                                    // 0 = 30 s
}

type Runner interface {
	Run(ctx context.Context, name string, args, env []string, dir string) (stdout, stderr []byte, code int, err error)
}

// ---------------------------------------------------------------------------
// States, steps and reasons.

const (
	StatePlanned          = "planned"
	StateCheckingBefore   = "checking-before"
	StateSnapshot         = "snapshot"
	StateFetching         = "fetching"
	StateInstalling       = "installing"
	StateRestarting       = "restarting"
	StateChecking         = "checking"
	StateDone             = "done"
	StateRefused          = "refused"
	StateUnhealthyBefore  = "unhealthy-before"
	StateAborted          = "aborted"
	StateRollingBack      = "rolling-back"
	StateRestartAfter     = "restarting-after-rollback"
	StateCheckAfter       = "checking-after-rollback"
	StateHookAfter        = "hook-after-rollback"
	StateRolledBack       = "rolled-back"
	StateRollbackFailed   = "rollback-failed"
	StateFailedNeedsHuman = "failed-needs-human"

	// StepAfterRollback is the event step of the checks that run once after a
	// successful rollback ("after-rollback checks").
	StepAfterRollback = "after-rollback-checks"
	// StepHook is the event step of the local pre_patch and post_rollback hooks.
	StepHook = "hook"
)

// Terminal reports whether a journal state is final.
func Terminal(state string) bool {
	switch state {
	case StateDone, StateRefused, StateUnhealthyBefore, StateAborted,
		StateRolledBack, StateRollbackFailed, StateFailedNeedsHuman:
		return true
	}
	return false
}

// Reasons are i18n keys (internal/i18n/locales); Tx.Reason holds one of them.
const (
	ReasonInvalidTarget   = "patch.reason.invalid-target"
	ReasonNoTargets       = "patch.reason.no-targets"
	ReasonCheckNotAllowed = "patch.reason.check-not-allowed"
	ReasonTxRunning       = "patch.reason.tx-running"
	ReasonDBLocked        = "patch.reason.db-locked"
	ReasonTimeout         = "patch.reason.timeout"
	ReasonHeld            = "patch.reason.held"
	ReasonNotOffered      = "patch.reason.not-offered"
	ReasonPackageManager  = "patch.reason.package-manager"
	ReasonLaunchFailed    = "patch.reason.launch-failed"
	ReasonSpaceUnknown    = "patch.reason.space-unknown"
	ReasonUnfinished      = "patch.reason.unfinished"
	ReasonSpace           = "patch.reason.space"
	ReasonUnhealthy       = "patch.reason.unhealthy"
	ReasonNoRollback      = "patch.reason.no-rollback"
	ReasonPrePatch        = "patch.reason.pre-patch"
	ReasonJournal         = "patch.reason.journal"
	ReasonInstallFailed   = "patch.reason.install-failed"
	ReasonInterrupted     = "patch.reason.interrupted"
	ReasonUnrestorable    = "patch.reason.unrestorable"
	ReasonRestartFailed   = "patch.reason.restart-failed"
	ReasonCheckFailed     = "patch.reason.check-failed"
	ReasonRollbackFailed  = "patch.reason.rollback-failed"
	ReasonCrash           = "patch.reason.crash"
	ReasonChangedSince    = "patch.reason.changed-since"
	ReasonOldFilesGone    = "patch.reason.old-files-gone"
	ReasonNotRollbackable = "patch.reason.not-rollbackable"
)

// Errors shared by the engine and the backends.
var (
	// ErrDBLocked is wrapped by backends when the package database is locked
	// by another process; the engine waits up to Engine.LockWait for it.
	ErrDBLocked = errors.New("package database is locked by another process")
	// ErrNoRestartDetection is returned by Services.NeedRestart when neither
	// needrestart nor needs-restarting is installed.
	ErrNoRestartDetection = errors.New("restart detection unavailable")
	// ErrBusy means another scve transaction holds StateDir/tx.lock.
	ErrBusy = errors.New("another scve transaction is running")
	// ErrNotFound means there is no journal for the tx id.
	ErrNotFound = errors.New("transaction not found")
	// ErrRefused is wrapped by Rollback when a manual rollback is refused.
	ErrRefused = errors.New("refused")
)

// validName is the spec's rule for package names and versions; it also keeps
// anything that could be read as an option ("-y") out of command lines.
var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~:-]*$`)

// ValidName reports whether s may be used as a package name, version or
// architecture on a command line.
func ValidName(s string) bool { return validName.MatchString(s) }

var validUnit = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@\\-]*$`)

// ValidUnit reports whether s may be passed to systemctl as a unit name.
func ValidUnit(s string) bool { return validUnit.MatchString(s) }

// splitArch turns "libssl3:amd64" with an empty arch into ("libssl3", "amd64").
// rpm epochs never appear in names, so a ':' in a name is always an arch.
func splitArch(name, arch string) (string, string) {
	if n, a, ok := strings.Cut(name, ":"); ok {
		if arch == "" {
			arch = a
		}
		return n, arch
	}
	return name, arch
}

func archMatch(a, b string) bool { return a == "" || b == "" || a == b }

// samePkg reports whether two name/arch pairs denote the same package; an
// empty arch matches any.
func samePkg(n1, a1, n2, a2 string) bool {
	n1, a1 = splitArch(n1, a1)
	n2, a2 = splitArch(n2, a2)
	return n1 == n2 && archMatch(a1, a2)
}

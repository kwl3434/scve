package patch

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"

	"github.com/kwl3434/scve/internal/repo"
)

const DefaultStateDir = "/var/lib/scve"

// HostEngine uses the local CLI's trusted suffixes, never labels from a job.
func HostEngine(dir string, cfg LocalConfig, suffixes []string) *Engine {
	r := ExecRunner{}
	pm := detectPackageManager(r)
	switch m := pm.(type) {
	case *apt:
		m.suffixes = suffixes
	case *dnf:
		m.suffixes = suffixes
	}
	return &Engine{PM: pm, Svc: NewSystemd(r), Probe: NewProber(), Hooks: cfg.EngineHooks(), StateDir: dir, ConfigPath: LocalConfigPath, RequireRoot: true, RunningKernel: func(ctx context.Context) (string, error) {
		// https://www.gnu.org/software/coreutils/manual/html_node/uname-invocation.html
		out, err := run(ctx, r, nil, "", "uname", "-r")
		return strings.TrimSpace(string(out)), err
	}}
}

func detectPackageManager(run Runner) PackageManager {
	_, dpkg := exec.LookPath("dpkg-query")
	_, aptGet := exec.LookPath("apt-get")
	if dpkg == nil && aptGet == nil {
		return NewApt(run)
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		return NewDnf(run, false)
	}
	if _, err := exec.LookPath("yum"); err == nil {
		return NewDnf(run, true)
	}
	return nil
}

func ExitCode(tx Tx, err error) int {
	if errors.Is(err, ErrBusy) || errors.Is(err, ErrRefused) {
		return 3
	}
	if err != nil {
		return 1
	}
	switch tx.State {
	case StateDone, StatePlanned:
		return 0
	case StateRefused, StateUnhealthyBefore, StateAborted:
		return 3
	case StateRolledBack:
		return 4
	case StateRollbackFailed, StateFailedNeedsHuman:
		return 5
	}
	return 1
}

func RecoveryCode(txs []Tx, err error) int {
	if err != nil {
		return ExitCode(Tx{}, err)
	}
	for _, tx := range txs {
		if ExitCode(tx, nil) == 5 {
			return 5
		}
	}
	return 0
}

// SourcesForFix resolves the CLI's default and explicit policy from the
// same effective host view that is used for local cache classification.
func SourcesForFix(ctx context.Context, pm PackageManager, repos []repo.Repo, suffixes []string, internalOnly, allowExternal bool) ([]repo.Repo, Sources, error) {
	effective, err := EffectiveRepositories(ctx, pm, repos)
	if err != nil {
		return nil, Sources{}, err
	}
	effective = slices.Clone(effective)
	for i := range effective {
		effective[i].Location = repo.Classify(effective[i].URL, suffixes)
	}
	src := HostSources(effective, internalOnly, allowExternal)
	// An empty unrestricted Sources means "all" to the backend. Never
	// turn an entirely excluded DNF configuration back into "all".
	if _, ok := pm.(*dnf); ok && !src.InternalOnly && len(src.Repos) == 0 && len(effective) > 0 {
		return nil, Sources{}, detailError("patch.noRepo", pm.Name())
	}
	return effective, src, nil
}

func HostSources(repos []repo.Repo, internalOnly, allowExternal bool) Sources {
	for _, r := range repos {
		if !allowExternal && r.Enabled && r.Location == "internal" {
			internalOnly = true
		}
	}
	src := Sources{InternalOnly: internalOnly}
	for _, r := range repos {
		if r.Enabled && (!internalOnly || r.Location == "internal") {
			src.Repos = append(src.Repos, r)
		}
	}
	return src
}

// OffersForFix adds Debian source information when available.
func OffersForFix(ctx context.Context, l Lister, s Sources, names []string) ([]Offer, error) {
	if a, ok := l.(*apt); ok {
		return a.SourceOffers(ctx, s, names)
	}
	return l.Available(ctx, s, names)
}

package agent

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/auth"
	"github.com/kwl3434/scve/internal/handover"
	"github.com/kwl3434/scve/internal/kube"
	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/winpatch"
)

func Path() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "scve", "agent.json")
	}
	return "/etc/scve/agent.json"
}

func Save(path string, c Config) error {
	if !validServer(c.Server) || c.Token == "" {
		return os.ErrInvalid
	}
	dir := filepath.Dir(path)
	if path == Path() {
		if err := auth.PrivateDir(dir); err != nil {
			return err
		}
	} else if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := auth.CreatePrivate(filepath.Join(dir, ".agent-"+cryptorand.Text()))
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(c)
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err != nil {
		return err
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}

func Load(path string) (Config, error) {
	var c Config
	if path == Path() {
		// Another account must not choose the manager of this host.
		if err := auth.TrustedOwner(filepath.Dir(path)); err != nil {
			return c, err
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if json.Unmarshal(b, &c) != nil || !validServer(c.Server) || c.Token == "" {
		return Config{}, os.ErrInvalid
	}
	return c, nil
}

// upgradePoll is how often an idle agent looks for a newer installed version.
const upgradePoll = time.Minute

// RunOptions configures dependencies for RunWith (used by Run with zero values
// in production, and with fakes in tests).
type RunOptions struct {
	Kube       *kube.Engine                                                                           // nil = use the host kubeconfig, if configured
	Collector  *Collector                                                                             // nil = Collector{Root: "/"}
	LoadLocal  func() (patch.LocalConfig, error)                                                      // nil = patch.LoadLocalConfig(patch.LocalConfigPath)
	Engine     Engine                                                                                 // non-nil enables the job loop even off Linux
	EngineName string                                                                                 // "apt", "dnf" or "yum" when Engine != nil
	Recover    func(context.Context) ([]patch.Tx, error)                                              // nil = eng.Recover when Engine is *patch.Engine (or production Linux), else no-op
	SeenFile   string                                                                                 // "" = SeenPath()
	Now        func() time.Time                                                                       // nil = time.Now
	Sleep      func(ctx context.Context, d time.Duration) error                                       // nil = real timer
	Logf       func(format string, args ...any)                                                       // nil = log.Printf
	Find       func(d Discovery, logf func(string, ...any)) (libraries []Library, containers []Image) // nil = read this host (Linux)
	Upgrade    func(ctx context.Context, busy func() bool) error                                      // called between jobs, about every minute; continues as a newer installed version unless busy. nil = never
}

func (o RunOptions) find(d Discovery, logf func(string, ...any)) extras {
	switch {
	case !d.Libraries && !d.Containers:
		return extras{}
	case o.Find != nil:
		l, c := o.Find(d, logf)
		return extras{l, c}
	case runtime.GOOS != "linux" || o.Collector != nil:
		return extras{}
	}
	return find(d, logf)
}

func Run(ctx context.Context, path string, once bool, interval time.Duration) error {
	opt := RunOptions{}
	if bin := handover.Current(); bin != nil && !once {
		opt.Upgrade = func(ctx context.Context, busy func() bool) error {
			// Ask busy last: it takes the transaction lock for a moment.
			if !bin.Replaced(ctx) || busy() {
				return nil
			}
			log.Print("scve agent: continuing as the newly installed version")
			return bin.Exec(nil, nil)
		}
	}
	return RunWith(ctx, path, once, interval, opt)
}

func RunWith(ctx context.Context, path string, once bool, interval time.Duration, opt RunOptions) error {
	if interval <= 0 || interval > 365*24*time.Hour {
		return os.ErrInvalid
	}
	lock, err := lockRun(path + ".lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	c, err := Load(path)
	if err != nil {
		return err
	}
	client := HTTPClient(c.Fingerprint)
	defer func() { client.CloseIdleConnections() }()

	collector := Collector{Root: "/"}
	if opt.Collector != nil {
		collector = *opt.Collector
	}
	loadLocal := opt.LoadLocal
	if loadLocal == nil {
		loadLocal = func() (patch.LocalConfig, error) { return patch.LoadLocalConfig(patch.LocalConfigPath) }
	}
	now := opt.Now
	if now == nil {
		now = time.Now
	}
	sleep := opt.Sleep
	if sleep == nil {
		sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	logf := opt.Logf
	if logf == nil {
		logf = func(format string, args ...any) { log.Printf("scve agent: "+format, args...) }
	}
	seenFile := opt.SeenFile
	if seenFile == "" {
		seenFile = SeenPath()
	}
	gate := gateway{path: path, fake: opt.Kube, now: now, logf: logf, seen: &Jobs{SeenFile: seenFile, Now: now, Logf: logf}}
	gate.configure(c, client)

	var jobs *Jobs
	var eng *patch.Engine
	// A successful inventory after recovery doubles as the startup
	// inventory. Later post-job sends do not move the periodic timer.
	inventoried := false
	// Searching files takes longer than reading a package list, so a report
	// after a job repeats what the last regular report found.
	var found extras
	look := func() {
		d, err := discovery(ctx, client, c)
		if err != nil {
			return // sending the report says why the manager is not reached
		}
		found = opt.find(d, logf)
	}
	sendInventory := func() error {
		p, err := Inventory(collector)
		if err != nil {
			return err
		}
		p.Libraries, p.Containers = found.Libraries, found.Containers
		gate.machine = p.Host.MachineID
		if jobs != nil {
			p.Patch = jobs.Status()
			jobs.MachineID = p.Host.MachineID
		}
		err = send(ctx, client, c, p, logf)
		inventoried = err == nil
		return err
	}
	var win *winpatch.Engine
	if opt.Engine == nil && runtime.GOOS == "windows" && opt.Collector == nil {
		win = windowsEngine(path)
		opt.Engine, opt.EngineName, opt.Recover = win, "windows", win.Recover
		if opt.LoadLocal == nil {
			loadLocal = windowsChecks
		}
	}
	if opt.Engine != nil || runtime.GOOS == "linux" {
		// A broken local checks file must not stop inventory: log it, keep an
		// empty/previous config and refuse jobs with patch.invalidConfig.
		var cfg patch.LocalConfig
		configInvalid := false
		if loaded, lerr := loadLocal(); lerr != nil {
			logf("local checks configuration invalid: %v", lerr)
			configInvalid = true
		} else {
			cfg = loaded
		}
		if opt.Engine != nil {
			jobs = &Jobs{
				Client: client, Config: c, Engine: opt.Engine, EngineName: opt.EngineName,
				Local: cfg, ConfigInvalid: configInvalid, SeenFile: seenFile,
				Now: now, Sleep: sleep, Logf: logf,
			}
			if pe, ok := opt.Engine.(*patch.Engine); ok {
				eng = pe
			}
		} else {
			eng = patch.HostEngine(patch.DefaultStateDir, cfg, nil)
			jobs = &Jobs{
				Client: client, Config: c, Local: cfg, ConfigInvalid: configInvalid,
				SeenFile: seenFile, Now: now, Sleep: sleep, Logf: logf,
			}
			if eng.PM != nil {
				jobs.Engine, jobs.EngineName, jobs.Sources = eng, eng.PM.Name(), HostSources(eng.PM)
			}
		}
		jobs.configPath, jobs.loadLocal = path, loadLocal
		if win != nil {
			win.Progress = func(ctx context.Context, tx patch.Tx) {
				if id, ok := strings.CutPrefix(tx.Request.Origin, "job:"); ok {
					jobs.reportTx(ctx, id, tx)
				}
			}
		}
		jobs.afterFinal = sendInventory
		jobs.journal = jobs.Engine
		if eng != nil {
			jobs.journal = eng
		}
	}
	// Recover local changes before any inventory can wait on the manager.
	recoverFn := opt.Recover
	if recoverFn == nil && eng != nil {
		recoverFn = eng.Recover
	}
	var txs []patch.Tx
	if recoverFn != nil {
		txs, err = recoverFn(ctx)
	}
	gate.recover(ctx)
	if err != nil {
		return err
	}
	// When patch recovery needs a human, send the final reports and
	// stop before the post-job inventory.
	stop := patch.RecoveryCode(txs, nil) != 0
	if jobs != nil {
		if stop {
			jobs.afterFinal = nil
		}
		if _, ok := c.PublicKey(); ok {
			jobs.Recovered(ctx, txs)
		}
	}
	if stop {
		gate.flush(ctx)
		return errors.New("patch recovery needs intervention")
	}

	invDelay := func() time.Duration {
		return interval - interval/10 + time.Duration(rand.Int64N(int64(interval/5)+1))
	}
	idlePollDelay := func() time.Duration {
		return IdleJobPoll - IdleJobPollJitter + time.Duration(rand.Int64N(int64(2*IdleJobPollJitter)+1))
	}

	first := true
	nextInv := now()
	var nextPoll time.Time
	for {
		if !first {
			reloaded, err := Load(path)
			if err != nil {
				return err
			}
			if reloaded.Fingerprint != c.Fingerprint {
				client.CloseIdleConnections()
				client = HTTPClient(reloaded.Fingerprint)
			}
			c = reloaded
			gate.configure(c, client)
			if jobs != nil {
				if cfg, lerr := loadLocal(); lerr != nil {
					logf("local checks configuration invalid: %v", lerr)
					jobs.ConfigInvalid = true
				} else {
					jobs.ConfigInvalid = false
					jobs.Local = cfg
					if eng != nil {
						eng.Hooks = cfg.EngineHooks()
					}
				}
				jobs.Client, jobs.Config = client, c
			}
		}
		cur := now()
		sentInv := false
		if first || !cur.Before(nextInv) {
			if !first || !inventoried {
				look()
				if err = sendInventory(); err != nil {
					return err
				}
			}
			sentInv = true
			nextInv = now().Add(invDelay())
		}
		first = false
		if jobs != nil && (sentInv || nextPoll.IsZero() || !cur.Before(nextPoll)) {
			if _, ok := c.PublicKey(); ok {
				open, err := jobs.Poll(ctx)
				if err != nil && ctx.Err() == nil {
					jobs.logf("job poll: %v", err)
				}
				if open {
					nextPoll = now().Add(JobPoll)
				} else {
					nextPoll = now().Add(idlePollDelay())
				}
			} else {
				nextPoll = time.Time{}
			}
		}
		nextDeploy := gate.poll(ctx)
		if once {
			return nil
		}
		next := nextInv
		if !nextDeploy.IsZero() && nextDeploy.Before(next) {
			next = nextDeploy
		}
		if !nextPoll.IsZero() && nextPoll.Before(next) {
			next = nextPoll
		}
		delay := next.Sub(now())
		if delay < 0 {
			delay = 0
		}
		// No job of the manager runs here. A patch started by hand may: the
		// new version could not take the transaction lock at its start.
		for opt.Upgrade != nil && delay > 0 {
			if err := opt.Upgrade(ctx, func() bool { return eng != nil && eng.Busy() }); err != nil {
				return err
			}
			if delay <= upgradePoll {
				break
			}
			if err := sleep(ctx, upgradePoll); err != nil {
				return err
			}
			delay -= upgradePoll
		}
		if err := sleep(ctx, delay); err != nil {
			return err
		}
	}
}

// SetAllowRestart changes the switch that lets scve restart a Windows host.
func SetAllowRestart(path string, on bool) error {
	c, err := Load(path)
	if err != nil {
		return err
	}
	c.AllowRestart = on
	return Save(path, c)
}

// SetAllowPatch changes the local allow_patch switch in agent.json. Only
// this file can enable jobs; the caller checks that it runs as root.
func SetAllowPatch(path string, on bool) error {
	c, err := Load(path)
	if err != nil {
		return err
	}
	c.AllowPatch = on
	return Save(path, c)
}

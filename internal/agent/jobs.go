package agent

// The M3b job loop (review-input/m3-patch.md, "M3b — Agent"). The agent asks
// the server for signed jobs after each inventory, accepts a job only when
// every rule of jobsig.Check holds and its local allow_patch is on, and runs
// it only through the M3a engine (Engine.Apply). Command checks and hooks
// still come only from the host's own checks file.

import (
	"cmp"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/auth"
	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/repo"
)

// Reason keys the agent adds to the jobsig ones.
const (
	ReasonNoEngine      = "job.reason.no-engine"
	ReasonReplayList    = "job.reason.replay-list"
	ReasonInvalidConfig = "patch.invalidConfig"
)

// JobPoll is the poll interval while a job is open. IdleJobPoll is the
// background poll interval between inventories (jittered by ±IdleJobPollJitter).
const (
	JobPoll           = 60 * time.Second
	IdleJobPoll       = 5 * time.Minute
	IdleJobPollJitter = 30 * time.Second
)

// Engine is the part of the M3a engine the job loop uses: Apply is the only
// call that changes the host. Production passes *patch.Engine; tests a fake.
type Engine interface {
	Apply(ctx context.Context, r patch.Request) (patch.Tx, error)
	List() ([]patch.Tx, error)
}

var _ Engine = (*patch.Engine)(nil)

// SeenPath is the agent's replay list of job ids.
func SeenPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(filepath.Dir(Path()), "jobs-seen.json")
	}
	return filepath.Join(patch.DefaultStateDir, "jobs-seen.json")
}

// Jobs runs the jobs of one host, one at a time.
type Jobs struct {
	Client        *http.Client
	Config        Config            // server, token, pinned server key, allow_patch
	MachineID     string            // this host's machine id
	Engine        Engine            // nil: no package manager, every job is refused
	EngineName    string            // "apt", "dnf" or "yum" for the inventory
	Local         patch.LocalConfig // local checks and stateful flag
	ConfigInvalid bool              // true when the local checks file is broken
	// Sources resolves a job's internal_only/allow_external to the host's own
	// repositories. nil uses all enabled repositories (tests).
	Sources  func(ctx context.Context, job jobsig.Job) (patch.Sources, error)
	SeenFile string
	Now      func() time.Time
	Sleep    func(ctx context.Context, d time.Duration) error
	Logf     func(format string, args ...any)
	Attempts int // report attempts before a report waits for the next poll; 0 = 5

	configPath string
	loadLocal  func() (patch.LocalConfig, error)
	journal    Engine
	pending    map[string]Report
	afterFinal func() error
	deferred   map[string]bool // a rejected or unreadable report is kept for restart only
}

// Report is the body of POST /agent/jobs/{id}/events.
type Report struct {
	RebootRequired *bool         `json:"reboot_required,omitempty"`
	Events         []patch.Event `json:"events"`
	State          string        `json:"state,omitempty"` // final M3a state
	Tx             string        `json:"tx,omitempty"`
}

type envelope struct {
	State string `json:"state"`
	ID    string `json:"id"`
	Job   []byte `json:"job"`
	Sig   []byte `json:"sig"`
}

type seenEntry struct {
	IssuedAt time.Time `json:"issued_at"`
	NotAfter time.Time `json:"not_after"`
	Reported bool      `json:"reported"`
}

type seenList struct {
	Jobs map[string]seenEntry `json:"jobs"`
}

func (j *Jobs) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

func (j *Jobs) sleep(ctx context.Context, d time.Duration) error {
	if j.Sleep != nil {
		return j.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (j *Jobs) logf(format string, args ...any) {
	if j.Logf != nil {
		j.Logf(format, args...)
		return
	}
	log.Printf("scve agent: "+format, args...)
}

// Status is the "patch" part of the inventory.
func (j *Jobs) Status() *PatchInfo {
	engine := "none"
	if _, ok := j.Config.PublicKey(); ok && j.Engine != nil && slices.Contains(Engines, j.EngineName) {
		engine = j.EngineName
	}
	allow := j.Config.AllowPatch && (engine != "windows" || j.Config.AllowRestart)
	return &PatchInfo{AllowPatch: allow, Stateful: j.Local.Stateful, Engine: engine}
}

// Poll fetches this host's jobs and runs the acceptable ones, oldest first and
// one at a time. A listed job or a retryable report keeps fast polling
// active. Reports deferred until restart do not need a timer.
func (j *Jobs) Poll(ctx context.Context) (open bool, err error) {
	pub, ok := j.Config.PublicKey()
	if !ok {
		return false, nil // enrolled before M3b: never accepts jobs
	}
	j.flush(ctx)
	list, err := j.list(ctx)
	if err != nil || len(list) == 0 {
		return len(j.pending) > 0, err
	}
	seen, err := j.loadSeen()
	if err != nil {
		j.logf("the replay list %s is unreadable, no job runs: %v", j.SeenFile, err)
		return true, err
	}
	ids := map[string]bool{}
	latest := latestIssue(seen)
	for id := range seen {
		ids[id] = true
	}
	now := j.now()
	listed := map[string]bool{}
	var accepted []jobsig.Job
	for _, e := range list {
		if j.hasReport(e.ID) || (e.ID != "" && listed[e.ID]) {
			continue // the same job twice in one list runs once
		}
		job, err := j.accept(pub, e, now, ids)
		// Even if retention has pruned this id, rolling the local clock
		// back cannot make an old signed document valid again.
		if err == nil && latest.After(job.NotAfter.Add(jobsig.SeenKeep)) {
			err = &jobsig.Error{Key: jobsig.ReasonReplayed}
		}
		// Only the verified signed id can select a journal or a report.
		if j.hasReport(job.ID) || (job.ID != "" && listed[job.ID]) {
			continue
		}
		open = true
		// The envelope id is optional. A signed running job is for
		// journal recovery only, including when the claim reply was lost.
		if e.State == "running" && (e.ID == "" || job.ID == e.ID) && jobsig.ValidID(job.ID) && !jobsig.Silent(err) {
			listed[job.ID] = true
			if err := j.recoverClaim(ctx, job); err != nil {
				return true, err
			}
			continue
		}
		if err != nil {
			refuseID := cmp.Or(job.ID, e.ID)
			if !jobsig.Silent(err) && jobsig.ValidID(refuseID) {
				job.ID = refuseID
				listed[refuseID] = true
				if saveErr := j.remember(job); saveErr != nil {
					return true, saveErr
				}
			}
			if e.ID != "" {
				listed[e.ID] = true
			}
			j.refuse(ctx, refuseID, err)
			continue
		}
		listed[job.ID] = true
		accepted = append(accepted, job)
	}
	slices.SortStableFunc(accepted, func(a, b jobsig.Job) int {
		return cmp.Or(a.IssuedAt.Compare(b.IssuedAt), cmp.Compare(a.ID, b.ID))
	})
	for _, job := range accepted {
		if err := ctx.Err(); err != nil {
			return true, err
		}
		if err := j.run(ctx, job); err != nil {
			return true, err
		}
	}
	return open || len(j.pending) > 0, nil
}

func (j *Jobs) list(ctx context.Context) ([]envelope, error) {
	res, err := call(ctx, j.Client, j.Config, "GET", "jobs", nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET jobs: server answered %d", res.StatusCode)
	}
	var list []envelope
	if err := json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(&list); err != nil {
		return nil, err
	}
	return list, nil
}

// accept verifies the exact received bytes with the pinned key before parsing
// them, then applies every acceptance rule.
func (j *Jobs) accept(pub ed25519.PublicKey, e envelope, now time.Time, seen map[string]bool) (jobsig.Job, error) {
	if err := jobsig.Verify(pub, e.Job, e.Sig); err != nil {
		return jobsig.Job{}, err
	}
	// The signature first, then the machine id: a document for another
	// machine is never reported, whatever else is wrong with it.
	if err := jobsig.CheckMachine(e.Job, j.MachineID); err != nil {
		return jobsig.Job{}, err
	}
	job, err := jobsig.Parse(e.Job)
	if err != nil {
		return job, err
	}
	if err := jobsig.Check(job, j.MachineID, now, seen); err != nil {
		return job, err
	}
	if e.ID != "" && job.ID != e.ID {
		return job, &jobsig.Error{Key: jobsig.ReasonMalformed, Detail: "the listed id differs from the signed id"}
	}
	if !j.Config.AllowPatch {
		return job, &jobsig.Error{Key: jobsig.ReasonAllowPatch}
	}
	if j.ConfigInvalid {
		return job, &jobsig.Error{Key: ReasonInvalidConfig}
	}
	if j.Engine == nil {
		return job, &jobsig.Error{Key: ReasonNoEngine}
	}
	return job, nil
}

func refusal(key string, now time.Time) Report {
	return Report{Events: []patch.Event{{Time: now, Step: "job", Status: "failed", DetailKey: key}}, State: patch.StateRefused}
}

// refuse reports a refused job, except when the signature or the machine id
// fails: then nothing about the job content is sent, only a local log line.
func (j *Jobs) refuse(ctx context.Context, id string, err error) {
	if jobsig.Silent(err) || !jobsig.ValidID(id) {
		j.logf("ignored a job (%s)", jobsig.Reason(err))
		return
	}
	j.logf("refused job %s: %v", id, err)
	j.send(ctx, id, refusal(jobsig.Reason(err), j.now()))
}

func (j *Jobs) claim(ctx context.Context, id string) (string, error) {
	res, err := call(ctx, j.Client, j.Config, "GET", "jobs/"+id, nil)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET job: server answered %d", res.StatusCode)
	}
	var reply struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&reply); err != nil || reply.ID != id {
		return "", errRequest
	}
	return reply.State, nil
}

// run asks the server once more and starts the engine only when the server
// confirms the job (a cancelled job never starts).
func (j *Jobs) run(ctx context.Context, job jobsig.Job) error {
	if err := jobsig.Check(job, j.MachineID, j.now(), nil); err != nil {
		if e := j.remember(job); e != nil {
			return e
		}
		j.refuse(ctx, job.ID, err)
		return nil
	}
	state, err := j.claim(ctx, job.ID)
	if err != nil {
		return err
	}
	if state != "running" {
		j.logf("job %s not started: the server answers %s", job.ID, state)
		return nil
	}
	if err := j.remember(job); err != nil {
		j.logf("job %s not started: cannot record it in the replay list: %v", job.ID, err)
		j.send(ctx, job.ID, refusal(ReasonReplayList, j.now()))
		return nil
	}
	src := patch.Sources{InternalOnly: job.Sources.InternalOnly}
	if j.Sources != nil {
		if src, err = j.Sources(ctx, job); err != nil {
			j.logf("job %s not started: repositories: %v", job.ID, err)
			j.send(ctx, job.ID, refusal(jobsig.ReasonSources, j.now()))
			return nil
		}
	}
	if err := j.beforeApply(job); err != nil {
		j.refuse(ctx, job.ID, err)
		return nil
	}
	soak, _ := jobsig.SoakDuration(job.Soak)
	checks := make([]patch.Check, 0, len(job.Checks)+len(j.Local.Checks))
	for _, c := range job.Checks {
		c.Local = false
		checks = append(checks, c)
	}
	checks = append(checks, j.Local.Checks...)
	tx, err := j.Engine.Apply(ctx, patch.Request{
		Targets: job.Pkgs(), Sources: src, Checks: checks, Soak: soak,
		Stateful: j.Local.Stateful, Origin: "job:" + job.ID,
	})
	if err != nil {
		j.logf("job %s: %v", job.ID, err)
	}
	j.reportTx(ctx, job.ID, tx)
	return nil
}

// Reload after the claim and repository lookup, even for the second job
// in a poll. Keep reporting to the server that signed this particular job.
func (j *Jobs) beforeApply(job jobsig.Job) error {
	if j.loadLocal != nil {
		cfg, err := j.loadLocal()
		if err != nil {
			j.logf("local checks configuration invalid: %v", err)
			return &jobsig.Error{Key: ReasonInvalidConfig}
		}
		j.Local = cfg
		if eng, ok := j.Engine.(*patch.Engine); ok {
			eng.Hooks = cfg.EngineHooks()
		}
	}
	c := j.Config
	if j.configPath != "" {
		current, err := Load(j.configPath)
		if err != nil || current.ServerKey != c.ServerKey || current.Server != c.Server || current.Token != c.Token {
			return &jobsig.Error{Key: ReasonInvalidConfig}
		}
		c = current
	}
	if !c.AllowPatch {
		return &jobsig.Error{Key: jobsig.ReasonAllowPatch}
	}
	if j.ConfigInvalid {
		return &jobsig.Error{Key: ReasonInvalidConfig}
	}
	return jobsig.Check(job, j.MachineID, j.now(), nil)
}

// A running job is never applied again. A failed journal read or a
// nonterminal transaction is not evidence that installation never began.
func (j *Jobs) recoverClaim(ctx context.Context, job jobsig.Job) error {
	if err := j.remember(job); err != nil {
		return err
	}
	eng := j.journal
	if eng == nil {
		eng = j.Engine
	}
	if eng != nil {
		txs, err := eng.List()
		if err != nil {
			return err
		}
		for _, tx := range txs {
			if tx.Request.Origin == "job:"+job.ID {
				if patch.Terminal(tx.State) {
					return j.reportTx(ctx, job.ID, tx)
				}
				return nil
			}
		}
	}
	return j.send(ctx, job.ID, refusal("job.reason.notStarted", j.now()))
}

// reportTx sends the events of a transaction and, when it is final, its state.
func (j *Jobs) reportTx(ctx context.Context, id string, tx patch.Tx) error {
	r := Report{Events: tx.Events, Tx: tx.ID}
	if r.Events == nil {
		r.Events = []patch.Event{}
	}
	if patch.Terminal(tx.State) {
		r.State = tx.State
		r.RebootRequired = r.measuredReboot(tx.RebootRequired)
	}
	return j.send(ctx, id, r)
}

func (j *Jobs) attempts() int {
	if j.Attempts > 0 {
		return j.Attempts
	}
	return 5
}

var errPermanent = errors.New("the server rejected the report")

func (j *Jobs) sendReport(ctx context.Context, id string, r Report, stripped bool) error {
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	delay := time.Second
	for attempt := 0; attempt < j.attempts(); attempt++ {
		if attempt > 0 {
			if err = j.sleep(ctx, delay); err != nil {
				break
			}
			delay = min(delay*2, time.Minute)
		}
		var res *http.Response
		res, err = call(ctx, j.Client, j.Config, "POST", "jobs/"+id+"/events", body)
		if err != nil {
			continue
		}
		res.Body.Close()
		if res.StatusCode/100 == 2 {
			return nil
		}
		if res.StatusCode < 500 && res.StatusCode != http.StatusTooManyRequests {
			j.logf("job %s: the server rejected the report (%d)", id, res.StatusCode)
			if !stripped && (r.State != "" || r.Tx != "") {
				return j.sendReport(ctx, id, Report{Events: []patch.Event{}, State: r.State, Tx: r.Tx, RebootRequired: r.RebootRequired}, true)
			}
			return errPermanent
		}
		err = fmt.Errorf("server answered %d", res.StatusCode)
	}
	return err
}

// Recovered reports the final state of job transactions after a restart:
// those Recover just finished and those whose final report never reached the
// server before the agent stopped.
func (j *Jobs) Recovered(ctx context.Context, recovered []patch.Tx) {
	j.flush(ctx)
	seen, err := j.loadSeen()
	if err != nil {
		seen = map[string]seenEntry{}
	}
	candidates := slices.Clone(recovered)
	eng := j.journal
	if eng == nil {
		eng = j.Engine
	}
	if eng != nil {
		if list, err := eng.List(); err == nil {
			candidates = append(candidates, list...)
		}
	}
	done := map[string]bool{}
	for i, tx := range candidates {
		id, ok := strings.CutPrefix(tx.Request.Origin, "job:")
		if !ok || !jobsig.ValidID(id) || done[id] || !patch.Terminal(tx.State) {
			continue
		}
		if j.hasReport(id) {
			continue
		}
		if e, known := seen[id]; i >= len(recovered) && (!known || e.Reported) {
			continue
		}
		done[id] = true
		j.reportTx(ctx, id, tx)
	}
}

func (j *Jobs) loadSeen() (map[string]seenEntry, error) {
	b, err := os.ReadFile(j.SeenFile)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]seenEntry{}, nil
	}
	if err != nil {
		return nil, err
	}
	var l seenList
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	if l.Jobs == nil {
		l.Jobs = map[string]seenEntry{}
	}
	return l.Jobs, nil
}

// Only signed job times advance retention. A local clock jump cannot
// evict a live id. Malformed documents without a usable expiry stay listed.
func (j *Jobs) remember(job jobsig.Job) error {
	m, err := j.loadSeen()
	if err != nil {
		return err
	}
	if _, ok := m[job.ID]; ok {
		return nil
	}
	e := seenEntry{NotAfter: job.NotAfter}
	if job.IssuedAt.Before(job.NotAfter) && job.NotAfter.Sub(job.IssuedAt) <= jobsig.MaxLifetime && !job.IssuedAt.After(j.now().Add(jobsig.MaxSkew)) {
		e.IssuedAt = job.IssuedAt
	}
	m[job.ID] = e
	return j.saveSeen(m)
}

func latestIssue(m map[string]seenEntry) time.Time {
	var latest time.Time
	for _, e := range m {
		if e.IssuedAt.After(latest) {
			latest = e.IssuedAt
		}
	}
	return latest
}

func (j *Jobs) saveSeen(m map[string]seenEntry) error {
	latest := latestIssue(m)
	for id, e := range m {
		if e.Reported && !e.NotAfter.IsZero() && latest.After(e.NotAfter.Add(jobsig.SeenKeep)) {
			delete(m, id)
		}
	}
	b, err := json.Marshal(seenList{Jobs: m})
	if err != nil {
		return err
	}
	return writeJobFile(j.SeenFile, b)
}

func syncJobDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func writeJobFile(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := auth.CreatePrivate(filepath.Join(dir, ".jobs-seen-"+cryptorand.Text()))
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncJobDir(dir)
}

func (j *Jobs) markReported(id string) {
	seen, err := j.loadSeen()
	if err != nil {
		return
	}
	if e, ok := seen[id]; ok && !e.Reported {
		e.Reported = true
		seen[id] = e
		if err := j.saveSeen(seen); err != nil {
			j.logf("cannot update the replay list: %v", err)
		}
	}
}

// HostSources resolves a job's source choice to this host's own enabled
// repositories (M3a: the server can never name a repository).
func HostSources(pm patch.PackageManager) func(context.Context, jobsig.Job) (patch.Sources, error) {
	return func(ctx context.Context, job jobsig.Job) (patch.Sources, error) {
		repos, err := hostRepos("/")
		if err != nil {
			return patch.Sources{}, err
		}
		_, src, err := patch.SourcesForFix(ctx, pm, repos, nil, job.Sources.InternalOnly, job.Sources.AllowExternal)
		return src, err
	}
}

func hostRepos(root string) ([]repo.Repo, error) {
	o, pkgs, err := inventory.CollectHost(root, nil)
	if err != nil {
		return nil, err
	}
	if o.ID == "debian" || o.ID == "ubuntu" {
		return repo.ParseApt(root)
	}
	major, _, _ := strings.Cut(o.VersionID, ".")
	vars := map[string]string{"releasever": major}
	for _, p := range pkgs {
		if p.Arch != "" && p.Arch != "noarch" && p.Arch != "src" {
			vars["basearch"] = p.Arch
			break
		}
	}
	return repo.ParseYum(root, vars)
}

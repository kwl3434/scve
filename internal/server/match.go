package server

import (
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/repo"
	"github.com/kwl3434/scve/internal/risk"
)

type finding struct {
	risk.Finding
	Host   int64      `json:"host_id"`
	Eco    string     `json:"ecosystem"`
	CVE    string     `json:"cve_id"`
	Status string     `json:"status"`
	First  time.Time  `json:"first_seen"`
	Last   time.Time  `json:"last_seen"`
	Fixed  *time.Time `json:"fixed_at,omitempty"`
}

func readFinding(r row) finding {
	var f finding
	check(json.Unmarshal([]byte(r["data"]), &f))
	return f
}

func (q *request) ingest() any {
	if q.Header.Get("Content-Encoding") != "gzip" {
		fail(400)
	}
	gz, err := gzip.NewReader(q.Body)
	if err != nil {
		fail(400)
	}
	defer gz.Close()
	q.Body = http.MaxBytesReader(nil, gz, 32<<20)
	var p agent.Payload
	q.decode(&p)
	for _, name := range p.AutoUpdates {
		switch name {
		case "unattended-upgrades", "apt-daily-upgrade.timer", "dnf-automatic.timer", "dnf-automatic-install.timer", "yum-cron":
		default:
			fail(400)
		}
	}
	slices.Sort(p.AutoUpdates)
	p.AutoUpdates = slices.Compact(p.AutoUpdates)
	h := p.Host
	eco, ok := h.OS().Ecosystem()
	if p.Schema != "scve.inventory/v1" || !ok || strings.TrimSpace(h.MachineID) == "" || h.Hostname == "" || p.Packages == nil || p.Offers == nil || p.Repos == nil {
		fail(400)
	}
	for i, r := range p.Repos {
		clean, err := agent.PublicRepo(r)
		if err != nil {
			fail(400)
		}
		p.Repos[i] = clean
	}
	t := q.one("SELECT host_id,group_name FROM tokens WHERE id=?", q.token)
	id := number(t["host_id"])
	if id == 0 {
		if existing := q.one("SELECT id FROM hosts WHERE machine_id=?", h.MachineID); existing != nil {
			// Only a fresh, unbound credential exchanged by an active
			// administrator can take over a machine. Preserve team and group.
			if q.one(`SELECT 1 FROM tokens t JOIN users u ON u.id=t.created_by
				WHERE t.id=? AND t.kind='agent' AND t.host_id IS NULL AND u.role='admin' AND u.disabled=0`, q.token) == nil {
				fail(409)
			}
			id = number(existing["id"])
			q.exec("DELETE FROM tokens WHERE kind='agent' AND host_id=?", id)
			q.record(q.actor, q.via, "agent-reenroll", "hosts/"+existing["id"], jsonText(object{"host_id": id, "revoked_previous": true}))
		} else {
			id = q.exec("INSERT INTO hosts(machine_id,group_name) VALUES(?,?)", h.MachineID, t["group_name"])
		}
		q.exec("UPDATE tokens SET host_id=? WHERE id=?", id, q.token)
	} else if q.one("SELECT machine_id FROM hosts WHERE id=?", id)["machine_id"] != h.MachineID {
		fail(403)
	}
	// Agents before M3b send no patch part: they never accept jobs.
	pi := agent.PatchInfo{Engine: "none"}
	if p.Patch != nil {
		pi = *p.Patch
		if !slices.Contains(agent.Engines, pi.Engine) {
			fail(400)
		}
	}
	q.exec(`UPDATE hosts SET hostname=?,os=?,ecosystem=?,agent_version=?,last_seen=?,last_inventory=?,
		allow_patch=?,stateful=?,engine=?,auto_updates=? WHERE id=?`,
		h.Hostname, h.Pretty, eco, h.AgentVersion, stamp(q.now), jsonText(p), pi.AllowPatch, pi.Stateful, pi.Engine,
		jsonText(append([]string{}, p.AutoUpdates...)), id)
	q.exec("UPDATE plan_hosts SET awaiting_inventory=0 WHERE host_id=? AND awaiting_inventory<>0", id)
	q.match(id, p)
	q.rollout()
	return object{"host_id": id}
}

// Feed offers back through the public M1 loaders. Restrict interpolated fields
// to single package/version tokens, never markup or additional metadata lines.
var atom = regexp.MustCompile(`^[a-zA-Z0-9+_.:%@~^*-]+$`)

func indexes(p agent.Payload, installed map[string]bool) []*repo.Index {
	bufs := make([]strings.Builder, len(p.Repos))
	for i, r := range p.Repos {
		if r.Kind == "yum" {
			bufs[i].WriteString("<metadata>")
		} else if r.Kind != "apt" {
			fail(400)
		}
	}
	// One offer can repeat long names and source fields for every version.
	// Bound expansion while rebuilding the M1 metadata.
	remaining := 128 << 20
	for _, o := range p.Offers {
		if o.Repo < 0 || o.Repo >= len(bufs) || !atom.MatchString(o.Name) || len(o.Versions) == 0 {
			fail(400)
		}
		if !installed[o.Name] && !installed[o.Source] {
			fail(400)
		}
		b := &bufs[o.Repo]
		for _, v := range o.Versions {
			remaining -= 96 + 2*len(o.Name) + len(o.Source) + len(o.SourceVersion) + 2*len(v)
			if remaining < 0 {
				fail(413)
			}
			if !atom.MatchString(v) {
				fail(400)
			}
			if p.Repos[o.Repo].Kind == "apt" {
				src, sv := o.Source, o.SourceVersion
				if src == "" {
					src = o.Name
				}
				if sv == "" {
					sv = v
				}
				if !atom.MatchString(src) || !atom.MatchString(sv) {
					fail(400)
				}
				fmt.Fprintf(b, "Package: %s\nVersion: %s\nSource: %s (%s)\n\n", o.Name, v, src, sv)
			} else {
				epoch, ver, ok := strings.Cut(v, ":")
				if !ok {
					epoch = "0"
					ver = v
				}
				fmt.Fprintf(b, `<package><name>%s</name><version epoch="%s" ver="%s"/></package>`, o.Name, epoch, ver)
			}
		}
	}
	out := make([]*repo.Index, len(bufs))
	for i, r := range p.Repos {
		load := repo.LoadAptPackages
		if r.Kind == "yum" {
			bufs[i].WriteString("</metadata>")
			load = repo.LoadYumPrimary
		}
		idx, err := load(strings.NewReader(bufs[i].String()), r)
		if err != nil {
			fail(400)
		}
		out[i] = idx
	}
	return out
}

// The signed job is authoritative until the next real inventory. Update
// only its binaries (including architecture), without advancing last_seen.
func (q *request) recordInstalled(j row) {
	job, err := jobsig.Parse([]byte(j["document"]))
	check(err)
	id := number(j["host_id"])
	var inv agent.Payload
	check(json.Unmarshal([]byte(q.one("SELECT last_inventory FROM hosts WHERE id=?", id)["last_inventory"]), &inv))
	eco, _ := inv.Host.OS().Ecosystem()
	for _, t := range job.Targets {
		for i := range inv.Packages {
			p := &inv.Packages[i]
			if p.Name != t.Name || p.Arch != t.Arch || newer(eco, p.Version, t.Version) {
				continue
			}
			p.Version, p.SourceVersion = t.Version, t.Version
			// A Debian binary rebuild can have a distinct source version.
			if !rpmFamily(eco) {
				for _, o := range inv.Offers {
					if o.Name == p.Name && (o.Source == "" || o.Source == cmp.Or(p.Source, p.Name)) && slices.Contains(o.Versions, t.Version) && o.SourceVersion != "" {
						p.SourceVersion = o.SourceVersion
						break
					}
				}
			}
		}
	}
	q.exec("UPDATE hosts SET last_inventory=? WHERE id=?", jsonText(inv), id)
	q.exec("UPDATE plan_hosts SET awaiting_inventory=1 WHERE job_id=?", j["id"])
	// A temporarily unavailable feed must not prevent a final report.
	q.matchInventory(id, inv, true)
}

func (q *request) match(id int64, p agent.Payload) {
	q.matchInventory(id, p, false)
}

func (q *request) matchInventory(id int64, p agent.Payload, provisional bool) {
	os := p.Host.OS()
	eco, _ := os.Ecosystem()
	pkgs := make([]inventory.Package, 0, len(p.Packages))
	for _, v := range p.Packages {
		if v.Name == "" || v.Version == "" {
			fail(400)
		}
		pkgs = append(pkgs, inventory.Package{Name: v.Name, Version: v.Version, Arch: v.Arch, SourceName: v.Source, SourceVersion: v.SourceVersion, Manager: v.Manager})
	}
	names := inventory.PackageNames(pkgs)
	idx := indexes(p, names)
	db, kev, epss, err := q.feeds.LoadFor([]string{eco}, names)
	if err != nil {
		if provisional {
			return
		}
		fail(503)
	}
	// Separate the CVSS-only signal from the configurable EPSS threshold.
	matches, err := match.Match(os, pkgs, db, kev, nil)
	if err != nil {
		if provisional {
			return
		}
		fail(400)
	}
	old := map[[2]string]row{}
	for _, r := range q.rows("SELECT package,cve_id,data,urgent_sent,late_sent FROM findings WHERE host_id=?", id) {
		old[[2]string{r["package"], r["cve_id"]}] = r
	}
	policy := q.settings().Policy.risk()
	except := map[string]bool{}
	for _, x := range q.rows("SELECT cve_id,until FROM exceptions WHERE host_id IS NULL OR host_id=?", id) {
		if q.now.Before(when(x["until"])) {
			except[x["cve_id"]] = true
		}
	}
	for _, m := range matches {
		key := [2]string{m.Package, m.ID}
		r := old[key]
		delete(old, key)
		f := finding{Finding: m, Host: id, Eco: eco, CVE: m.ID, Status: "open", First: q.now, Last: q.now}
		if r != nil {
			prior := readFinding(r)
			if prior.Status != "fixed" {
				f.First = prior.First
			} else {
				r = nil
			}
		}
		if except[m.ID] {
			f.Status = "exception"
		}
		cvss := 0.0
		if m.Priority == "high" {
			cvss = 9
		}
		f.EPSS = epss[m.ID]
		risk.Prioritize(&f.Finding, cvss, f.First, policy)
		f.Fix = repo.Availability(f.Finding, eco, idx)
		q.save(f, r)
	}
	for _, r := range old {
		f := readFinding(r)
		if f.Status == "fixed" {
			continue
		}
		f.Status = "fixed"
		f.Fixed = &q.now
		q.save(f, r)
	}
}

func (q *request) save(f finding, r row) {
	var prior finding
	if r != nil {
		prior = readFinding(r)
	}
	if r == nil || prior.Status != f.Status || prior.Priority != f.Priority {
		q.exec("INSERT INTO history VALUES(?,?,?,?,?,?,?)", f.Host, f.Package, f.CVE, f.Priority, f.Status, q.now.UnixNano(), f.First.UnixNano())
	}
	urgent, late := r["urgent_sent"] == "1", r["late_sent"] == "1"
	if f.Status == "open" {
		if f.Priority == "urgent" && !urgent {
			q.queue("new_urgent", f)
			urgent = true
		}
		if q.now.After(f.Due) && !late {
			q.queue("past_due", f)
			late = true
		}
	}
	q.exec("INSERT OR REPLACE INTO findings(host_id,package,cve_id,data,urgent_sent,late_sent) VALUES(?,?,?,?,?,?)", f.Host, f.Package, f.CVE, jsonText(f), urgent, late)
}

func (s *Server) RematchAll(ctx context.Context) error {
	s.matching.Lock()
	defer s.matching.Unlock()
	s.importMu.RLock()
	defer s.importMu.RUnlock()
	var hosts []row
	var version string
	if err := s.transaction(ctx, func(q *request) {
		version = q.matchVersion()
		hosts = q.rows("SELECT id FROM hosts ORDER BY id")
	}); err != nil {
		return err
	}
	// Read the most recent inventory within each write transaction. This also
	// lets unrelated API requests run between hosts and bounds memory usage.
	var firstErr error
	for _, host := range hosts {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := s.transaction(ctx, func(q *request) {
			r := q.one("SELECT id,last_inventory FROM hosts WHERE id=?", host["id"])
			if r == nil {
				return
			}
			var p agent.Payload
			check(json.Unmarshal([]byte(r["last_inventory"]), &p))
			q.match(number(r["id"]), p)
			q.audit("system", "api", "rematch", "hosts/"+r["id"])
		})
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return firstErr
	}
	return s.transaction(ctx, func(q *request) {
		q.set("matched_version", version)
		q.set("rematch_error", "")
		q.daily()
		q.rollout()
	})
}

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
	"github.com/kwl3434/scve/internal/winhost"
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
	// Place is empty for a package of the operating system.
	Place     string `json:"place,omitempty"`
	Container string `json:"container,omitempty"`
}

func readFinding(r row) finding {
	var f finding
	check(json.Unmarshal([]byte(r["data"]), &f))
	return f
}

func (q *request) decodeGzip(v any, limit int64) {
	if q.Header.Get("Content-Encoding") != "gzip" {
		fail(400)
	}
	gz, err := gzip.NewReader(q.Body)
	if err != nil {
		fail(400)
	}
	defer gz.Close()
	q.Body = http.MaxBytesReader(nil, gz, limit)
	q.decode(v)
}

func (q *request) ingest() any {
	var p agent.Payload
	q.decodeGzip(&p, 32<<20)
	p.AutoUpdates = normalizeAutoUpdates(p.AutoUpdates)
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
	checkExtras(p)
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
			q.removeGateway(id)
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
	// A real inventory replaces the versions recorded from finished jobs.
	q.exec(`UPDATE hosts SET hostname=?,os=?,ecosystem=?,agent_version=?,last_seen=?,last_inventory=?,
		allow_patch=?,stateful=?,engine=?,auto_updates=?,recorded='[]' WHERE id=?`,
		h.Hostname, h.Pretty, eco, h.AgentVersion, stamp(q.now), jsonText(p), pi.AllowPatch, pi.Stateful, pi.Engine,
		jsonText(p.AutoUpdates), id)
	if p.RebootRequired != nil {
		q.exec("UPDATE hosts SET reboot_required=? WHERE id=?", *p.RebootRequired, id)
	}
	q.exec("UPDATE plan_hosts SET awaiting_inventory=0 WHERE host_id=? AND awaiting_inventory<>0", id)
	if !q.match(id, p) {
		q.wait(h, eco)
		q.errorCode = agent.NoVulnData
		fail(503)
	}
	delete(q.noData, h.MachineID)
	q.rollout()
	return object{"host_id": id}
}

// normalizeAutoUpdates fails closed: an omitted or null list (agents from
// before auto_updates) and updater names this server does not know are
// stored as "unknown", never as "none". An explicit [] stays empty. The
// inventory itself is always accepted.
func normalizeAutoUpdates(names []string) []string {
	if names == nil {
		return []string{agent.AutoUpdatesUnknown}
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		if !slices.Contains(agent.KnownAutoUpdaters, name) {
			name = agent.AutoUpdatesUnknown
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return slices.Compact(out)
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

// The signed job is authoritative until the next real inventory. Its targets
// are recorded apart from the real inventory (without advancing last_seen):
// they keep plans from repeating the job, but findings, their first_seen,
// due dates and notification state only ever follow real inventories.
func (q *request) recordInstalled(j row) {
	job, err := jobsig.Parse([]byte(j["document"]))
	check(err)
	id := number(j["host_id"])
	h := q.one("SELECT recorded FROM hosts WHERE id=?", id)
	if h == nil {
		return
	}
	var rec []jobsig.Target
	if h["recorded"] != "" {
		check(json.Unmarshal([]byte(h["recorded"]), &rec))
	}
	rec = append(rec, job.Targets...)
	q.exec("UPDATE hosts SET recorded=? WHERE id=?", jsonText(rec), id)
	q.exec("UPDATE plan_hosts SET awaiting_inventory=1 WHERE job_id=?", j["id"])
}

// sideBySide reports packages that the package manager installs next to
// older versions instead of replacing them (kernels: dnf installonlypkgs,
// Debian ABI-named kernel images). A recorded new version is added to these.
func sideBySide(name string) bool {
	for _, prefix := range []string{"linux-image-unsigned-", "linux-image-", "linux-modules-extra-", "linux-modules-"} {
		if rest, ok := strings.CutPrefix(name, prefix); ok {
			// linux-image-amd64 and similar metapackages are upgraded in place.
			return rest != "" && rest[0] >= '0' && rest[0] <= '9'
		}
	}
	if name == "kernel" || name == "kernel-core" || name == "kernel-devel" || strings.HasPrefix(name, "kernel-modules") {
		return true
	}
	for _, variant := range []string{"kernel-debug", "kernel-rt", "kernel-uek", "kernel-64k", "kernel-zfcpdump", "kernel-PAE"} {
		if name == variant || strings.HasPrefix(name, variant+"-") {
			return true
		}
	}
	return false
}

// withRecorded applies versions recorded from finished jobs to an inventory.
// Packages installed side by side gain an entry; others are updated in place
// (never downgraded).
func withRecorded(inv agent.Payload, rec []jobsig.Target) agent.Payload {
	if len(rec) == 0 {
		return inv
	}
	eco, _ := inv.Host.OS().Ecosystem()
	// A Debian binary rebuild can have a distinct source version.
	source := func(p agent.Package, version string) string {
		if !rpmFamily(eco) {
			for _, o := range inv.Offers {
				if o.Name == p.Name && (o.Source == "" || o.Source == cmp.Or(p.Source, p.Name)) && slices.Contains(o.Versions, version) && o.SourceVersion != "" {
					return o.SourceVersion
				}
			}
		}
		return version
	}
	pkgs := slices.Clone(inv.Packages)
	if windowsHost(eco) {
		for _, t := range rec {
			for i := range pkgs {
				if newer(eco, t.Version, pkgs[i].Version) {
					pkgs[i].Version, pkgs[i].SourceVersion = t.Version, t.Version
				}
			}
		}
		inv.Packages = pkgs
		return inv
	}
	for _, t := range rec {
		same := func(p agent.Package) bool { return p.Name == t.Name && p.Arch == t.Arch }
		if sideBySide(t.Name) {
			i := slices.IndexFunc(pkgs, same)
			if i < 0 || slices.ContainsFunc(pkgs, func(p agent.Package) bool { return same(p) && p.Version == t.Version }) {
				continue
			}
			p := pkgs[i]
			p.Version, p.SourceVersion = t.Version, source(p, t.Version)
			pkgs = append(pkgs, p)
			continue
		}
		for i := range pkgs {
			p := &pkgs[i]
			if !same(*p) || newer(eco, p.Version, t.Version) {
				continue
			}
			p.Version, p.SourceVersion = t.Version, source(*p, t.Version)
		}
	}
	inv.Packages = pkgs
	return inv
}

// effectiveInventory is what rollout decisions and the host view use: the last
// real inventory with the versions recorded from jobs finished since then.
// recorded reports whether any such version exists.
func (q *request) effectiveInventory(host any) (inv agent.Payload, recorded bool) {
	h := q.one("SELECT last_inventory,recorded FROM hosts WHERE id=?", host)
	if h == nil {
		return inv, false
	}
	if h["last_inventory"] != "" {
		check(json.Unmarshal([]byte(h["last_inventory"]), &inv))
	}
	var rec []jobsig.Target
	if h["recorded"] != "" {
		check(json.Unmarshal([]byte(h["recorded"]), &rec))
	}
	return withRecorded(inv, rec), len(rec) > 0
}

// stillMatching matches an inventory in memory, without touching stored
// findings, and returns the (package, id) pairs that are still affected.
// ok is false when that cannot be evaluated now (no feed).
func (q *request) stillMatching(p agent.Payload) (keys map[[2]string]bool, ok bool) {
	osInfo := p.Host.OS()
	eco, known := osInfo.Ecosystem()
	if !known {
		return nil, false
	}
	pkgs := make([]inventory.Package, 0, len(p.Packages))
	for _, v := range p.Packages {
		pkgs = append(pkgs, inventory.Package{Name: v.Name, Version: v.Version, Arch: v.Arch, SourceName: v.Source, SourceVersion: v.SourceVersion, Manager: v.Manager})
	}
	db, kev, _, err := q.feeds.LoadFor([]string{eco}, inventory.PackageNames(pkgs))
	if err != nil {
		return nil, false
	}
	matches, err := match.Match(osInfo, pkgs, db, kev, nil)
	if err != nil {
		return nil, false
	}
	keys = make(map[[2]string]bool, len(matches))
	for _, m := range matches {
		keys[[2]string{m.Package, m.ID}] = true
	}
	return keys, true
}

// windowsOffers lists the builds that Windows Update offers a host, and
// whether they come from the company or from Microsoft.
func windowsOffers(p agent.Payload, builds map[string]string) (offered []string, location string) {
	for _, r := range p.Repos {
		location = r.Location
	}
	for _, o := range p.Offers {
		b := builds[o.Name]
		if b == "" && len(o.Versions) > 0 {
			b = o.Versions[0]
		}
		offered = append(offered, b)
	}
	return offered, location
}

func inventoryPackages(list []agent.Package) []inventory.Package {
	out := make([]inventory.Package, 0, len(list))
	for _, v := range list {
		out = append(out, inventory.Package{Name: v.Name, Version: v.Version, Arch: v.Arch, SourceName: v.Source, SourceVersion: v.SourceVersion, Manager: v.Manager})
	}
	return out
}

// match stores the findings of a host. It changes nothing and returns false
// when the vulnerability data for the system of the host cannot be loaded.
func (q *request) match(id int64, p agent.Payload) bool {
	h := p.Host
	os := h.OS()
	eco, _ := os.Ecosystem()
	for _, v := range p.Packages {
		if v.Name == "" || v.Version == "" {
			fail(400)
		}
	}
	pkgs := inventoryPackages(p.Packages)
	names := inventory.PackageNames(pkgs)
	windows := h.ID == "windows"
	var idx []*repo.Index
	if !windows {
		idx = indexes(p, names)
	}
	db, kev, epss, err := q.feeds.LoadFor([]string{eco}, names)
	if err != nil {
		return false
	}
	// Separate the CVSS-only signal from the configurable EPSS threshold.
	matches, err := match.Match(os, pkgs, db, kev, nil)
	if err != nil {
		fail(400)
	}
	cfg := q.settings()
	if !cfg.Discovery.Libraries {
		q.removeExtras(id, placeLibrary)
		p.Libraries = nil
		for i := range p.Containers {
			p.Containers[i].Libraries = nil
		}
	}
	if !cfg.Discovery.Containers {
		q.removeExtras(id, placeContainer)
		p.Containers = nil
	}
	extra := q.extras(p)
	q.exec("UPDATE hosts SET extra_ecosystems=?,missing_data=? WHERE id=?", jsonText(extra.used), jsonText(extra.missing), id)
	// As for findings, an omitted list means the agent could not read it.
	// An explicit empty list or turning discovery off clears the image names.
	if p.Containers != nil || !cfg.Discovery.Containers {
		q.exec("UPDATE hosts SET images=? WHERE id=?", jsonText(extra.images), id)
	}
	old := map[[3]string]row{}
	for _, r := range q.rows("SELECT place,package,cve_id,data,urgent_sent,late_sent FROM findings WHERE host_id=?", id) {
		old[[3]string{r["place"], r["package"], r["cve_id"]}] = r
	}
	policy := cfg.Policy.risk()
	except := map[string]bool{}
	for _, x := range q.rows("SELECT cve_id,until FROM exceptions WHERE host_id IS NULL OR host_id=?", id) {
		if q.now.Before(when(x["until"])) {
			except[x["cve_id"]] = true
		}
	}
	available := func(f finding) string { return repo.Availability(f.Finding, eco, idx) }
	if windows {
		offered, location := windowsOffers(p, db.UpdateBuilds(eco))
		// Later decisions read the builds from the stored inventory.
		for i, o := range p.Offers {
			if i < len(offered) {
				p.Offers[i] = agent.Offer{Repo: o.Repo, Name: o.Name, Versions: []string{offered[i]}}
			}
		}
		q.exec("UPDATE hosts SET last_inventory=? WHERE id=?", jsonText(p), id)
		available = func(f finding) string { return winhost.Availability(f.Finding, eco, offered, location) }
	}
	prepare := func(f finding) (finding, row) {
		key := [3]string{f.place(), f.Package, f.ID}
		r := old[key]
		delete(old, key)
		f.Host, f.CVE, f.Status, f.First, f.Last = id, f.ID, "open", q.now, q.now
		if r != nil {
			prior := readFinding(r)
			if prior.Status != "fixed" {
				f.First = prior.First
			} else {
				r = nil
			}
		}
		if except[f.ID] {
			f.Status = "exception"
		}
		return f, r
	}
	for _, m := range matches {
		f, r := prepare(finding{Finding: m, Eco: eco})
		cvss := 0.0
		if m.Priority == "high" {
			cvss = 9
		}
		f.EPSS = epss[m.ID]
		risk.Prioritize(&f.Finding, cvss, f.First, policy)
		f.Fix = available(f)
		q.save(f, r)
	}
	for _, f := range extra.findings {
		f, r := prepare(f)
		keepPriority(&f, policy)
		q.save(f, r)
	}
	for _, r := range old {
		f := readFinding(r)
		if f.Status == "fixed" || extra.unknown(f) {
			continue
		}
		// Earlier versions reported the kernel headers of images. Nobody
		// fixed these: they never were a problem of the image.
		if f.Place == placeContainer && inventory.KernelPackage(f.Package) {
			q.history(f, "removed")
			q.exec("DELETE FROM findings WHERE host_id=? AND place=? AND package=? AND cve_id=?", id, f.place(), f.Package, f.CVE)
			continue
		}
		f.Status = "fixed"
		f.Fixed = &q.now
		q.save(f, r)
	}
	return true
}

func (q *request) save(f finding, r row) {
	var prior finding
	if r != nil {
		prior = readFinding(r)
	}
	if r == nil || prior.Status != f.Status || prior.Priority != f.Priority {
		q.history(f, f.Status)
	}
	urgent, late := r["urgent_sent"] == "1", r["late_sent"] == "1"
	if f.Status == "open" {
		if f.Priority == "urgent" && !urgent {
			q.queue("new_urgent", f)
			q.newUrgent = append(q.newUrgent, urgentKey{f.Host, f.Package, f.CVE, stamp(f.First), f.place()})
			urgent = true
		}
		if q.now.After(f.Due) && !late {
			q.queue("past_due", f)
			late = true
		}
	}
	q.exec("INSERT OR REPLACE INTO findings(host_id,place,package,cve_id,data,urgent_sent,late_sent) VALUES(?,?,?,?,?,?,?)", f.Host, f.place(), f.Package, f.CVE, jsonText(f), urgent, late)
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
	var urgent []urgentKey
	for _, host := range hosts {
		if ctx.Err() != nil {
			firstErr = ctx.Err()
			break
		}
		var pending []urgentKey
		err := s.transaction(ctx, func(q *request) {
			r := q.one("SELECT id,last_inventory FROM hosts WHERE id=?", host["id"])
			if r == nil {
				return
			}
			var p agent.Payload
			check(json.Unmarshal([]byte(r["last_inventory"]), &p))
			if !q.match(number(r["id"]), p) {
				fail(503)
			}
			// Defer the team notification to the end of this rematch.
			pending, q.newUrgent = q.newUrgent, nil
			q.audit("system", "api", "rematch", "hosts/"+r["id"])
		})
		if err == nil {
			urgent = append(urgent, pending...)
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = s.transaction(ctx, func(q *request) {
			q.set("matched_version", version)
			q.set("rematch_error", "")
			q.daily()
			q.rollout()
			q.newUrgent = urgent
		})
	}
	// Even an interrupted run may have committed urgent_sent for some hosts.
	if firstErr != nil && len(urgent) > 0 {
		s.transaction(s.ctx, func(q *request) { q.newUrgent = urgent })
	}
	return firstErr
}

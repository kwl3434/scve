package server

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"fmt"
	"slices"
	"strings"
	"time"
)

type upgrade struct {
	Eco      string   `json:"ecosystem"`
	Package  string   `json:"package"`
	Target   string   `json:"target_version"`
	Version  string   `json:"version,omitempty"`
	Hosts    []int64  `json:"hosts"`
	CVEs     []string `json:"cves"`
	Priority string   `json:"priority"`
	// Place is "library" or "container" for what scve does not patch, with the
	// applications or images in Where.
	Place string   `json:"place,omitempty"`
	Where []string `json:"where,omitempty"`
}

func group(fs []finding, mode string) []*upgrade {
	out := []*upgrade{}
	by := map[[4]string]*upgrade{}
	rank := map[string]int{"normal": 1, "high": 2, "urgent": 3}
	for _, f := range fs {
		if f.Status != "open" || f.FixedVersion == "" || mode == "urgent" && f.Priority != "urgent" || mode == "imports" && f.Fix != "needs-import" {
			continue
		}
		k := [4]string{f.Eco, f.Package, f.FixedVersion, f.Place}
		g := by[k]
		if g == nil {
			g = &upgrade{Eco: f.Eco, Package: f.Package, Target: f.FixedVersion, Place: f.Place}
			if mode == "imports" {
				g.Version = f.FixedVersion
			}
			by[k] = g
			out = append(out, g)
		}
		if rank[f.Priority] > rank[g.Priority] {
			g.Priority = f.Priority
		}
		if !slices.Contains(g.Hosts, f.Host) {
			g.Hosts = append(g.Hosts, f.Host)
		}
		if w := cmp.Or(f.Container, f.Location); w != "" && len(g.Where) < 20 && !slices.Contains(g.Where, w) {
			g.Where = append(g.Where, w)
		}
		if !slices.Contains(g.CVEs, f.CVE) {
			g.CVEs = append(g.CVEs, f.CVE)
		}
	}
	slices.SortStableFunc(out, func(a, b *upgrade) int { return rank[b.Priority] - rank[a.Priority] })
	return out
}

func (q *request) findings() ([]finding, int64) {
	from := " FROM findings f JOIN hosts h ON h.id=f.host_id WHERE " + visible
	args := []any{q.role, q.uid}
	if strings.HasPrefix(q.path, "findings") {
		params := q.URL.Query()
		for _, filter := range [][2]string{{"priority", "f.priority"}, {"status", "f.status"}, {"fix", "f.fix"}, {"host", "f.host_id"}, {"team", "h.owner_team_id"}, {"cve", "f.cve_id"}} {
			if v := params.Get(filter[0]); v != "" {
				from += " AND " + filter[1] + "=?"
				args = append(args, v)
			}
		}
		switch v := params.Get("place"); v {
		case "":
		case "os":
			from += " AND f.place=''"
		case placeLibrary, placeContainer:
			from += " AND f.place LIKE '" + v + "|%'"
		default:
			fail(400)
		}
	} else if strings.HasPrefix(q.path, "cves/") {
		from += " AND f.cve_id=?"
		args = append(args, q.id)
	}
	query := "SELECT f.data" + from + " ORDER BY f.host_id,f.place,f.package,f.cve_id"
	var total int64
	if q.path == "findings" {
		total = number(q.one("SELECT count(*) AS n"+from, args...)["n"])
		page, n := q.param("page", 1, 1000000), q.param("limit", 100, 1000)
		query += " LIMIT ? OFFSET ?"
		args = append(args, n, (page-1)*n)
	}
	fs := []finding{}
	for _, r := range q.rows(query, args...) {
		fs = append(fs, readFinding(r))
	}
	return fs, total
}

func (q *request) today(fs []finding) object {
	counts := map[string]int{"urgent_open": 0, "waiting_import": 0, "past_due": 0, "exceptions_expiring": 0}
	for _, f := range fs {
		if f.Status != "open" {
			continue
		}
		if f.Priority == "urgent" {
			counts["urgent_open"]++
		}
		if f.Fix == "needs-import" {
			counts["waiting_import"]++
		}
		if f.Due.Before(q.now) {
			counts["past_due"]++
		}
	}
	for _, x := range q.exceptionList() {
		d := when(x["until"]).Sub(q.now)
		if d > 0 && d <= 24*time.Hour {
			counts["exceptions_expiring"]++
		}
	}
	return object{"counts": counts, "urgent": group(fs, "urgent")}
}

func (q *request) param(key string, def, limit int) int {
	s := q.URL.Query().Get(key)
	if s == "" {
		return def
	}
	v := number(s)
	if v < 1 || v > int64(limit) {
		fail(400)
	}
	return int(v)
}

func (q *request) reports() any {
	if q.path == "trends" {
		return q.trends()
	}
	fs, total := q.findings()
	switch q.path {
	case "findings":
		return object{"items": fs, "total": total, "page": q.param("page", 1, 1000000)}
	case "findings.json":
		return fs
	case "findings.csv", "imports.csv":
		return export(fs, q.path == "imports.csv")
	case "today":
		return q.today(fs)
	case "imports", "upgrades":
		return group(fs, q.path)
	default:
		if strings.HasPrefix(q.path, "cves/") {
			hs := []int64{}
			affected := []finding{}
			for _, f := range fs {
				if f.CVE == q.id && f.Status != "fixed" {
					if !slices.Contains(hs, f.Host) {
						hs = append(hs, f.Host)
					}
					affected = append(affected, f)
				}
			}
			if len(hs) > 0 {
				return object{"id": q.id, "hosts": hs, "findings": affected}
			}
		}
	}
	fail(404)
	return nil
}

func export(fs []finding, imports bool) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	write := func(fields ...string) {
		for i, v := range fields {
			if t := strings.TrimSpace(v); len(t) > 0 && strings.ContainsRune("=+-@", rune(t[0])) {
				fields[i] = "'" + v
			}
		}
		check(w.Write(fields))
	}
	if imports {
		write("ecosystem", "package", "version", "hosts")
		for _, g := range group(fs, "imports") {
			write(g.Eco, g.Package, g.Version, fmt.Sprint(g.Hosts))
		}
	} else {
		write("host_id", "ecosystem", "package", "source", "installed_version", "cve_id", "advisories", "fixed_version", "kev", "epss", "priority", "due", "fix", "status", "first_seen", "last_seen", "fixed_at", "place", "container", "location")
		for _, f := range fs {
			fixed := ""
			if f.Fixed != nil {
				fixed = stamp(*f.Fixed)
			}
			write(fmt.Sprint(f.Host), f.Eco, f.Package, f.Source, f.InstalledVersion, f.CVE, strings.Join(f.Advisories, " "), f.FixedVersion, fmt.Sprint(f.KEV), fmt.Sprint(f.EPSS), f.Priority, stamp(f.Due), f.Fix, f.Status, stamp(f.First), stamp(f.Last), fixed, f.Place, f.Container, f.Location)
		}
	}
	w.Flush()
	check(w.Error())
	return b.Bytes()
}

func (q *request) trends() any {
	days := q.param("days", 30, 3660)
	start := q.now.Truncate(24*time.Hour).AddDate(0, 0, 1-days)
	events := q.rows("SELECT e.* FROM history e JOIN hosts h ON h.id=e.host_id WHERE "+visible+" ORDER BY changed,e.rowid", q.role, q.uid)
	state := map[[4]string]string{}
	counts := map[string]int{"urgent": 0, "high": 0, "normal": 0}
	total := map[string]float64{}
	n := map[string]int{}
	daily := []object{}
	for day := start; !day.After(q.now); day = day.AddDate(0, 0, 1) {
		end := day.AddDate(0, 0, 1).UnixNano()
		for len(events) > 0 && number(events[0]["changed"]) < end {
			r := events[0]
			events = events[1:]
			k := [4]string{r["host_id"], r["package"], r["cve_id"], r["place"]}
			p := r["priority"]
			if old := state[k]; old != "" {
				counts[old]--
				delete(state, k)
			}
			if r["status"] == "open" {
				state[k] = p
				counts[p]++
			}
			if r["status"] == "fixed" && number(r["changed"]) >= start.UnixNano() {
				total[p] += time.Duration(number(r["changed"]) - number(r["first_seen"])).Hours()
				n[p]++
			}
		}
		daily = append(daily, object{"date": day.Format(time.DateOnly), "urgent": counts["urgent"], "high": counts["high"], "normal": counts["normal"]})
	}
	for p, v := range total {
		total[p] = v / float64(n[p])
	}
	return object{"daily": daily, "mean_time_to_fix_hours": total}
}

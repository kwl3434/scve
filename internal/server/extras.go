package server

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/kube"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/risk"
	"github.com/kwl3434/scve/internal/vulndb"
)

// Findings outside the packages of the operating system. They are shown and
// mailed, but never planned: the owner of the application builds it again.
const (
	placeLibrary   = "library"
	placeContainer = "container"
)

// place is the part of the key that tells the same package and CVE apart.
func (f finding) place() string {
	if f.Place == "" {
		return ""
	}
	key := f.Place + "|" + f.Container + "|" + f.Location
	if f.Location != "" {
		key += "|" + f.Eco
	}
	return key
}

// where names the place of a finding for people.
func (f finding) where() string {
	return strings.TrimSpace(f.Container + " " + f.Location)
}

// imageName is how people know a container image.
func imageName(i agent.Image) string {
	c := i.Containers[0]
	return cmp.Or(c.Image, c.Label())
}

type feedData struct {
	db  *vulndb.DB
	kev map[string]vulndb.KEV
}

const maxExtraResults = 5000

// extraFindings matches one image or library list. Servers often run the same
// images, and a report rarely changes: results for the current data are kept.
func (q *request) extraFindings(feed, ecosystem string, input any, names map[string]bool, run func(feedData) ([]match.Finding, error)) ([]match.Finding, bool) {
	b, err := json.Marshal(input)
	check(err)
	key := sha256.Sum256(append([]byte(ecosystem+"\x00"+feed+"\x00"), b...))
	if found, ok := q.extraResults[key]; ok {
		return found, true
	}
	db, kev, epss, err := q.feeds.LoadFor([]string{ecosystem}, names)
	if err != nil {
		return nil, false
	}
	found, err := run(feedData{db, kev})
	if err != nil {
		return nil, false
	}
	// Matched without EPSS, so that high means a severe CVSS score only.
	for i := range found {
		found[i].EPSS = epss[found[i].ID]
	}
	if len(q.extraResults) >= maxExtraResults {
		clear(q.extraResults)
	}
	q.extraResults[key] = found
	return found, true
}

type extraResult struct {
	findings []finding
	images   []inventoryImage
	used     []string // ecosystems that need data
	missing  []string // those without data
	unknown  func(finding) bool
}

// extras returns the findings in containers and libraries. unknown tells which
// places could not be judged now, so that their findings stay as they are.
func (q *request) extras(p agent.Payload) extraResult {
	res := extraResult{used: []string{}, missing: []string{}, images: []inventoryImage{}}
	add := func(list *[]string, eco string) {
		if !slices.Contains(*list, eco) {
			*list = append(*list, eco)
		}
	}
	type part struct{ place, container, eco string }
	skipped := map[part]bool{}
	feed := ""
	if m, err := q.feeds.Status(); err == nil {
		feed = jsonText(m)
	}
	libraries := func(list []agent.Library, place, container string) bool {
		complete := true
		by := map[string][]match.Library{}
		for _, l := range list {
			by[l.Ecosystem] = append(by[l.Ecosystem], l.Match())
		}
		for _, eco := range slices.Sorted(maps.Keys(by)) {
			add(&res.used, eco)
			names := map[string]bool{}
			for _, l := range by[eco] {
				names[l.Name] = true
			}
			found, ok := q.extraFindings(feed, eco, by[eco], names, func(d feedData) ([]match.Finding, error) {
				return match.Libraries(by[eco], d.db, d.kev, nil)
			})
			if !ok {
				add(&res.missing, eco)
				skipped[part{place, container, eco}] = true
				complete = false
			}
			for _, f := range found {
				res.findings = append(res.findings, finding{Finding: f, Eco: eco, Place: place, Container: container})
			}
		}
		return complete
	}
	libraries(p.Libraries, placeLibrary, "")
	for _, image := range p.Containers {
		name := imageName(image)
		// A count requires data for every reported package ecosystem.
		complete := image.Problem == "" && (len(image.Packages) > 0 || len(image.Libraries) > 0)
		if eco, ok := image.OS().ImageEcosystem(); ok && len(image.Packages) > 0 {
			add(&res.used, eco)
			pkgs := inventory.WithoutKernel(inventoryPackages(image.Packages))
			found, ok := q.extraFindings(feed, eco, image.Packages, inventory.PackageNames(pkgs), func(d feedData) ([]match.Finding, error) {
				return match.Match(image.OS(), pkgs, d.db, d.kev, nil)
			})
			if !ok {
				add(&res.missing, eco)
				skipped[part{placeContainer, name, eco}] = true
				complete = false
			}
			for _, f := range found {
				f.Fix = "no-fix"
				if f.FixedVersion != "" {
					f.Fix = match.NeedsRebuild
				}
				res.findings = append(res.findings, finding{Finding: f, Eco: eco, Place: placeContainer, Container: name})
			}
		} else if len(image.Packages) > 0 {
			complete = false
		}
		if !libraries(image.Libraries, placeContainer, name) {
			complete = false
		}
		var names []string
		for _, c := range image.Containers {
			if c.Image != "" {
				names = append(names, kube.NormalizeImage(c.Image))
			}
		}
		if len(names) > 0 {
			slices.Sort(names)
			res.images = append(res.images, inventoryImage{Container: name, Names: slices.Compact(names), Unknown: !complete})
		}
	}
	res.findings = oneForEach(res.findings)
	res.unknown = func(f finding) bool {
		switch f.Place {
		case "":
			return false
		case placeLibrary:
			if p.Libraries == nil {
				return true
			}
		case placeContainer:
			if p.Containers == nil {
				return true
			}
		}
		return skipped[part{f.Place, f.Container, f.Eco}]
	}
	return res
}

// oneForEach joins the same problem of several versions in one place, such as
// two copies of a library in one application.
func oneForEach(list []finding) []finding {
	at := map[[3]string]int{}
	out := list[:0]
	for _, f := range list {
		key := [3]string{f.place(), f.Package, f.ID}
		i, ok := at[key]
		if !ok {
			at[key] = len(out)
			out = append(out, f)
			continue
		}
		have := &out[i]
		if !slices.Contains(strings.Split(have.InstalledVersion, ", "), f.InstalledVersion) {
			have.InstalledVersion += ", " + f.InstalledVersion
		}
		if f.FixedVersion != "" && (have.FixedVersion == "" || newer(f.Eco, f.FixedVersion, have.FixedVersion)) {
			have.FixedVersion, have.Fix = f.FixedVersion, f.Fix
		}
		if priorityRank[f.Priority] > priorityRank[have.Priority] {
			have.Priority = f.Priority
		}
	}
	return out
}

// removeExtras forgets places that agents no longer look at. They are neither
// open nor fixed.
func (q *request) removeExtras(host int64, place string) {
	for _, r := range q.rows("SELECT data FROM findings WHERE host_id=? AND place LIKE ?", host, place+"|%") {
		if f := readFinding(r); f.Status != "fixed" {
			q.history(f, "removed")
		}
	}
	q.exec("DELETE FROM findings WHERE host_id=? AND place LIKE ?", host, place+"|%")
}

func (q *request) history(f finding, status string) {
	q.exec("INSERT INTO history(host_id,package,cve_id,priority,status,changed,first_seen,place) VALUES(?,?,?,?,?,?,?,?)",
		f.Host, f.Package, f.CVE, f.Priority, status, q.now.UnixNano(), f.First.UnixNano(), f.place())
}

func checkExtras(p agent.Payload) {
	libraries := func(list []agent.Library) {
		for _, l := range list {
			if !agent.KnownLibrary(l.Ecosystem) || l.Name == "" || l.Version == "" {
				fail(400)
			}
		}
	}
	libraries(p.Libraries)
	for _, i := range p.Containers {
		if len(i.Containers) == 0 || i.Containers[0].ID == "" {
			fail(400)
		}
		for _, v := range i.Packages {
			if v.Name == "" || v.Version == "" {
				fail(400)
			}
		}
		libraries(i.Libraries)
	}
}

// keepPriority applies the thresholds of the manager. Malware stays urgent.
func keepPriority(f *finding, policy risk.Policy) {
	malware := f.Priority == "urgent" && !f.KEV
	cvss := 0.0
	if f.Priority == "high" {
		cvss = 9
	}
	risk.Prioritize(&f.Finding, cvss, f.First, policy)
	if malware {
		f.Priority, f.Due = "urgent", f.First.Add(policy.UrgentDue)
	}
}

// images lists the containers of a host without their packages.
func images(list []agent.Image) []object {
	out := []object{}
	for _, i := range list {
		eco, _ := i.OS().ImageEcosystem()
		out = append(out, object{"name": imageName(i), "containers": i.Containers, "os": i.Pretty, "ecosystem": eco,
			"packages": len(i.Packages), "libraries": len(i.Libraries), "problem": i.Problem})
	}
	return out
}

// extraEcosystems joins one of the ecosystem lists of all hosts.
func (q *request) extraEcosystems(column string) []string {
	out := []string{}
	for _, r := range q.rows("SELECT DISTINCT e.value AS eco FROM hosts h, json_each(h." + column + ") e ORDER BY eco") {
		out = append(out, r["eco"])
	}
	return out
}

package vulndb

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Microsoft publishes one document for each month, without a key:
// https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API
// scve keeps the fixes of Windows Server in the same form as OSV records. The
// system is one package: every cumulative update replaces the build number,
// and Microsoft names the first build with the fix of each CVE.
const MSRCURL = "https://api.msrc.microsoft.com/cvrf/v3.0/"

const (
	// WindowsPackage is the system itself.
	WindowsPackage = "Windows"
	// WindowsHotpatch is the system on the hotpatch line, whose builds are
	// lower than those of the cumulative update with the same fixes.
	WindowsHotpatch = "Windows (hotpatch)"
	// windowsBuilds lists the builds that hotpatches installed.
	windowsBuilds = "hotpatch builds"
)

// WindowsNames are the packages to look up for a Windows host.
var WindowsNames = []string{WindowsPackage, WindowsHotpatch, windowsBuilds}

// windowsReleases maps the build of a release to its name.
var windowsReleases = map[string]string{
	"14393": "Server 2016", "17763": "Server 2019", "20348": "Server 2022", "25398": "Server 23H2", "26100": "Server 2025",
}

// WindowsRelease names a Windows Server release by its build, "" for others.
func WindowsRelease(build string) string { return windowsReleases[build] }

func windowsEcosystems() []string {
	var out []string
	for _, name := range windowsReleases {
		out = append(out, "Windows:"+name)
	}
	slices.Sort(out)
	return out
}

// firstMonth is before the release of Windows Server 2016.
var firstMonth = time.Date(2016, 9, 1, 0, 0, 0, 0, time.UTC)

type cvrfMonth struct {
	ID      string    `json:"ID"`
	Initial time.Time `json:"InitialReleaseDate"`
	Current time.Time `json:"CurrentReleaseDate"`
}

type cvrfText struct{ Value string }

type cvrfDocument struct {
	ProductTree struct {
		FullProductName []struct{ ProductID, Value string }
	}
	Vulnerability []struct {
		CVE          string
		Title        cvrfText
		Remediations []struct {
			Type                int
			SubType, FixedBuild string
			Description         cvrfText
			ProductID           []string
		}
		CVSSScoreSets []struct {
			BaseScore float64
			Vector    string
			ProductID []string
		}
	}
}

var windowsBuild = regexp.MustCompile(`^10\.0\.([0-9]+)\.([0-9]+)$`)

// records turns one month into records for Windows Server.
func (d *cvrfDocument) records(modified time.Time) []Vuln {
	server := map[string]bool{}
	for _, p := range d.ProductTree.FullProductName {
		// ".NET Framework ... on Windows Server 2022" has versions of its own.
		server[p.ProductID] = strings.HasPrefix(p.Value, "Windows Server")
	}
	concerns := func(ids []string) bool { return slices.ContainsFunc(ids, func(id string) bool { return server[id] }) }
	hot := map[string][]string{}
	var out []Vuln
	for _, v := range d.Vulnerability {
		if !cveID.MatchString(v.CVE) {
			continue
		}
		type fix struct{ build, kb string }
		fixes, patches := map[string]fix{}, map[string]fix{}
		for _, r := range v.Remediations {
			m := windowsBuild.FindStringSubmatch(r.FixedBuild)
			if r.Type != 2 || m == nil || !concerns(r.ProductID) || strings.Contains(r.SubType, "Servicing Stack") {
				continue // a servicing stack does not change the build
			}
			release := windowsReleases[m[1]]
			if release == "" {
				continue
			}
			to := fixes
			if strings.Contains(r.SubType, "Hotpatch") {
				to = patches
				if !slices.Contains(hot[release], r.FixedBuild) {
					hot[release] = append(hot[release], r.FixedBuild)
				}
			}
			// A later update for the same CVE completes the fix.
			if have, ok := to[release]; !ok || lowerBuild(have.build, r.FixedBuild) {
				to[release] = fix{r.FixedBuild, updateName(r.Description.Value)}
			}
		}
		rec := Vuln{ID: v.CVE, Summary: v.Title.Value, Modified: modified}
		add := func(release, name string, f fix) {
			rec.Affected = append(rec.Affected, Affected{Package: Package{"Windows:" + release, name}, Update: f.kb,
				Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: f.build}}}}})
		}
		for _, release := range slices.Sorted(maps.Keys(fixes)) {
			add(release, WindowsPackage, fixes[release])
			f, ok := patches[release]
			if !ok {
				f = fixes[release]
			}
			add(release, WindowsHotpatch, f)
		}
		if len(rec.Affected) == 0 {
			continue
		}
		best := -1.0
		for _, s := range v.CVSSScoreSets {
			if s.BaseScore > best && concerns(s.ProductID) {
				best = s.BaseScore
				rec.Severity = []Severity{{Type: "CVSS_V3", Score: s.Vector}}
				rec.DatabaseSpecific = DatabaseScores{"cvss_score": strconv.FormatFloat(s.BaseScore, 'f', 1, 64)}
			}
		}
		out = append(out, rec)
	}
	if len(hot) > 0 {
		rec := Vuln{Modified: modified}
		for _, release := range slices.Sorted(maps.Keys(hot)) {
			slices.Sort(hot[release])
			rec.Affected = append(rec.Affected, Affected{Package: Package{"Windows:" + release, windowsBuilds}, Versions: hot[release]})
		}
		out = append(out, rec) // named by the caller
	}
	return out
}

var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func updateName(kb string) string {
	kb = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(kb)), "KB")
	if _, err := strconv.Atoi(kb); err != nil {
		return ""
	}
	return "KB" + kb
}

func lowerBuild(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range min(len(x), len(y)) {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m < n
		}
	}
	return len(x) < len(y)
}

// IsHotpatch reports whether a hotpatch installed this build.
func (db *DB) IsHotpatch(ecosystem, build string) bool {
	for _, v := range db.index[Package{ecosystem, windowsBuilds}] {
		for _, a := range v.Affected {
			if a.Package.Ecosystem == ecosystem && slices.Contains(a.Versions, build) {
				return true
			}
		}
	}
	return false
}

// UpdateBuilds maps the updates of a release, such as KB5133464, to the builds
// they install.
func (db *DB) UpdateBuilds(ecosystem string) map[string]string {
	out := map[string]string{}
	for _, name := range []string{WindowsPackage, WindowsHotpatch} {
		for _, v := range db.index[Package{ecosystem, name}] {
			for _, a := range v.Affected {
				if a.Update == "" || a.Package.Ecosystem != ecosystem || a.Package.Name != name || len(a.Ranges) == 0 {
					continue
				}
				if b := a.Ranges[0].Events[len(a.Ranges[0].Events)-1].Fixed; out[a.Update] == "" || lowerBuild(out[a.Update], b) {
					out[a.Update] = b
				}
			}
		}
	}
	return out
}

// Each month is one folder of the bucket, named with its last change. Months
// that did not change are copied: all of them together are over a gigabyte.
func monthFolder(m cvrfMonth) string {
	return "msrc-" + m.ID + "-" + strconv.FormatInt(m.Current.Unix(), 10)
}

// windowsData writes a bucket with all months to w. old is the stored bucket,
// or nil.
func windowsData(ctx context.Context, get func(ctx context.Context, path string, v any) error, old *zip.Reader, w io.Writer) error {
	var index struct{ Value []cvrfMonth }
	if err := get(ctx, "updates", &index); err != nil {
		return err
	}
	months := slices.DeleteFunc(index.Value, func(m cvrfMonth) bool { return m.Initial.Before(firstMonth) || m.ID == "" })
	if len(months) == 0 {
		return fmt.Errorf("Microsoft lists no monthly updates")
	}
	slices.SortFunc(months, func(a, b cvrfMonth) int { return a.Initial.Compare(b.Initial) })
	have := map[string][]Vuln{}
	if old != nil {
		for _, f := range old.File {
			folder, _, ok := strings.Cut(f.Name, "/")
			if !ok || !strings.HasSuffix(f.Name, ".json") {
				continue
			}
			r, err := f.Open()
			if err != nil {
				return err
			}
			var v Vuln
			err = json.NewDecoder(io.LimitReader(r, maxEntry)).Decode(&v)
			r.Close()
			if err != nil {
				return err
			}
			// Undo the names given below.
			if len(v.Aliases) == 1 && strings.HasPrefix(v.ID, "MSRC-") {
				v.ID, v.Aliases = v.Aliases[0], nil
			}
			have[folder] = append(have[folder], v)
		}
	}
	found := make([][]Vuln, len(months))
	errs := make([]error, len(months))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for i, m := range months {
		if found[i] = have[monthFolder(m)]; found[i] != nil {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			var d cvrfDocument
			if errs[i] = get(ctx, "cvrf/"+m.ID, &d); errs[i] != nil {
				cancel()
				return
			}
			found[i] = d.records(m.Current)
			for j := range found[i] {
				if found[i][j].ID == "" {
					found[i][j].ID = "HOTPATCH-" + m.ID
				}
			}
		})
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil && ctx.Err() != nil && err == ctx.Err() {
			continue
		}
		if err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The same CVE in a later month completes an earlier fix.
	latest := map[string]map[Package]string{}
	for _, list := range found {
		for _, v := range list {
			for _, a := range v.Affected {
				if len(a.Ranges) == 0 {
					continue
				}
				fixed := a.Ranges[0].Events[1].Fixed
				if latest[v.ID] == nil {
					latest[v.ID] = map[Package]string{}
				}
				if b := latest[v.ID][a.Package]; b == "" || lowerBuild(b, fixed) {
					latest[v.ID][a.Package] = fixed
				}
			}
		}
	}
	zw := zip.NewWriter(w)
	for i, m := range months {
		for _, v := range found[i] {
			// IDs are unique in a bucket: a record keeps the products whose
			// last fix is of this month, under the ID of the month if needed.
			v.Affected = slices.DeleteFunc(slices.Clone(v.Affected), func(a Affected) bool {
				return len(a.Ranges) > 0 && latest[v.ID][a.Package] != a.Ranges[0].Events[1].Fixed
			})
			if len(v.Affected) == 0 {
				continue
			}
			if cveID.MatchString(v.ID) {
				v.Aliases = []string{v.ID}
				v.ID = "MSRC-" + m.ID + "-" + v.ID
			}
			data, err := json.Marshal(v)
			if err != nil {
				return err
			}
			e, err := zw.Create(monthFolder(m) + "/" + v.ID + ".json")
			if err != nil {
				return err
			}
			if _, err := e.Write(data); err != nil {
				return err
			}
		}
	}
	return zw.Close()
}

// updateWindows downloads the changed months and hands the bucket to the
// normal checks.
func (t *stage) updateWindows(ctx context.Context, client *http.Client, name string) error {
	get := func(ctx context.Context, path string, v any) error {
		var last error
		for try := range 3 {
			if try > 0 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(time.Duration(try) * 2 * time.Second):
				}
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, MSRCURL+path, nil)
			if err != nil {
				return err
			}
			req.Header.Set("Accept", "application/json")
			res, err := client.Do(req)
			if err != nil {
				last = err
				continue
			}
			if res.StatusCode != http.StatusOK {
				res.Body.Close()
				last = fmt.Errorf("Microsoft security updates: HTTP %d", res.StatusCode)
				if res.StatusCode < 500 && res.StatusCode != http.StatusTooManyRequests {
					return last
				}
				continue
			}
			err = json.NewDecoder(io.LimitReader(res.Body, 512<<20)).Decode(v)
			res.Body.Close()
			if err == nil {
				return nil
			}
			last = err
		}
		return last
	}
	var old *zip.Reader
	if f, err := t.root.Open(name); err == nil {
		defer f.Close()
		if z, err := new(zipBudget).open(f); err == nil {
			old = z
		}
	}
	tmp := t.prefix + "windows.zip"
	f, err := t.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer t.root.Remove(tmp)
	defer f.Close()
	if err := windowsData(ctx, get, old, f); err != nil {
		return err
	}
	return t.fromFile(name, f)
}

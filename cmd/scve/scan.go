package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/library"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/repo"
	"github.com/kwl3434/scve/internal/vulndb"
)

type Report struct {
	Schema      string    `json:"schema"`
	GeneratedAt time.Time `json:"generated_at"`
	Host        struct {
		OS        string `json:"os"`
		Ecosystem string `json:"ecosystem"`
	} `json:"host"`
	DB       updated         `json:"db"`
	Repos    []Repository    `json:"repos"`
	Findings []match.Finding `json:"findings"`
	Notes    []string        `json:"notes"`
	// Libraries is null unless the scan asked for language packages.
	Libraries []match.Finding `json:"library_findings,omitzero"`
	// Containers is null unless the scan asked for running containers.
	Containers []ContainerReport `json:"containers,omitzero"`
}

type Repository struct {
	Kind     string `json:"kind"`
	URL      string `json:"url"`
	Location string `json:"location"`
	Enabled  bool   `json:"enabled"`
}

type updated struct {
	OSV  time.Time `json:"osv_updated_at"`
	KEV  time.Time `json:"kev_updated_at"`
	EPSS time.Time `json:"epss_updated_at"`
}

func timestamps(store vulndb.Store, eco string) (updated, error) {
	m, err := store.Status()
	bucket, _, _ := strings.Cut(eco, ":")
	// A later update for another distribution must not hide stale data.
	t := updated{
		OSV:  m.Files["osv/"+bucket+".zip"].FetchedAt,
		KEV:  m.Files["kev.json"].FetchedAt,
		EPSS: m.Files["epss.csv"].FetchedAt,
	}
	if err == nil && (t.OSV.IsZero() || t.KEV.IsZero() || t.EPSS.IsZero()) {
		err = os.ErrInvalid
	}
	return t, err
}

func (o options) collect() (inventory.OS, []inventory.Package, error) {
	if o.sbom == "" && o.rpm == "" {
		return inventory.CollectHost(o.root, nil)
	}
	f, err := os.Open(cmp.Or(o.sbom, o.rpm))
	if err != nil {
		return inventory.OS{}, nil, err
	}
	defer f.Close()
	if o.sbom != "" {
		return inventory.ParseCycloneDX(f)
	}
	return inventory.Collect(o.root, f)
}

func repositories(root string, info inventory.OS, pkgs []inventory.Package) ([]repo.Repo, error) {
	if info.ID == "debian" || info.ID == "ubuntu" {
		return repo.ParseApt(root)
	}
	major, _, _ := strings.Cut(info.VersionID, ".")
	vars := map[string]string{"releasever": major}
	for _, p := range pkgs {
		if p.Arch != "" && p.Arch != "noarch" && p.Arch != "src" {
			vars["basearch"] = p.Arch
			break
		}
	}
	return repo.ParseYum(root, vars)
}

// Keep credentials out of reports while retaining mirror selectors.
func displayURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return "-"
	}
	u.User = nil
	u.Fragment = ""
	q := u.Query()
	for k := range q {
		switch strings.ToLower(k) {
		case "arch", "repo", "release", "releasever", "basearch", "os", "infra", "protocol":
		default:
			q.Set(k, "REDACTED")
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

var priorities = []string{"urgent", "high", "normal"}
var fixes = []string{"fixable-internal", "fixable-external", "needs-import", "no-fix"}

func (o options) scan(store vulndb.Store) string {
	info, pkgs, err := o.collect()
	eco, ok := info.Ecosystem()
	if !ok && (info.ID != "" || err == nil) {
		return "unsupported"
	}
	if err != nil {
		if o.sbom != "" {
			return "sbomHint"
		}
		if o.rpm != "" || ok && info.ID != "debian" && info.ID != "ubuntu" {
			return "rpmListHint"
		}
		return "inventoryHint"
	}
	db, kev, epss, err := store.LoadFor([]string{eco}, inventory.PackageNames(pkgs))
	if err != nil {
		return "dbHint"
	}
	r := Report{Schema: "scve.report/v1", Repos: []Repository{}, Notes: []string{}}
	r.Host.OS = cmp.Or(info.PrettyName, strings.TrimSpace(info.ID+" "+info.VersionID))
	r.Host.Ecosystem = eco
	r.DB, err = timestamps(store, eco)
	if err != nil {
		return "dbHint"
	}
	if info.ID == "windows" {
		return o.scanWindows(store, r, info, pkgs, db, kev, epss)
	}
	repos, err := repositories(o.root, info, pkgs)
	if err != nil {
		return "repoHint"
	}
	for i := range repos {
		rp := &repos[i]
		rp.Location = repo.Classify(rp.URL, o.suffixes)
		r.Repos = append(r.Repos, Repository{rp.Kind, displayURL(rp.URL), rp.Location, rp.Enabled})
	}
	indexes, skipped, err := repo.LocalIndexes(o.root, repos)
	if err != nil {
		return "cacheError"
	}
	for _, path := range skipped {
		r.Notes = append(r.Notes, o.t("skipped", path))
	}
	if len(indexes) == 0 {
		r.Notes = append(r.Notes, o.t("cacheHint"))
	}
	r.GeneratedAt = time.Now().UTC()
	r.Findings, err = match.Match(info, pkgs, db, kev, epss)
	if err != nil {
		return "matchError"
	}
	for i, f := range r.Findings {
		r.Findings[i].Fix = repo.Availability(f, eco, indexes)
	}
	slices.SortStableFunc(r.Findings, byUrgency)
	if o.libraries {
		var notes []string
		var problem string
		if r.Libraries, notes, problem = o.scanLibraries(store); problem != "" {
			return problem
		}
		r.Notes = append(r.Notes, notes...)
	}
	if o.containers {
		if r.Containers, err = o.scanContainers(store); err != nil {
			return "containerError"
		}
	}
	return o.write(r)
}

func (o options) write(r Report) string {
	var buf bytes.Buffer
	var err error
	if o.json {
		if json.NewEncoder(&buf).Encode(r) != nil {
			return "outputError"
		}
	} else {
		o.table(&buf, r)
	}
	if o.out != "" {
		err = os.WriteFile(o.out, buf.Bytes(), 0600)
	} else {
		_, err = buf.WriteTo(os.Stdout)
	}
	if err != nil {
		return "outputError"
	}
	return ""
}

// The translated headings and labels contain double-width CJK characters.
func width(s string) int {
	n := 0
	for _, r := range s {
		n++
		if unicode.In(r, unicode.Han, unicode.Hangul, unicode.Hiragana, unicode.Katakana) || r == 'ー' {
			n++
		}
	}
	return n
}

func byUrgency(a, b match.Finding) int {
	return cmp.Or(
		cmp.Compare(slices.Index(priorities, a.Priority), slices.Index(priorities, b.Priority)),
		a.Due.Compare(b.Due),
		cmp.Compare(a.Package, b.Package),
		cmp.Compare(a.ID, b.ID),
		cmp.Compare(a.Location, b.Location),
	)
}

// scanLibraries finds language packages and matches each ecosystem with its own
// data: one advisory can describe packages of several ecosystems.
func (o options) scanLibraries(store vulndb.Store) (findings []match.Finding, notes []string, problem string) {
	res, err := library.Scan(o.root)
	if err != nil {
		return nil, nil, "libraryError"
	}
	return o.matchLibraries(store, res)
}

func (o options) matchLibraries(store vulndb.Store, res library.Result) (findings []match.Finding, notes []string, problem string) {
	byEco := map[string][]match.Library{}
	for _, l := range res.Libraries {
		byEco[l.Ecosystem] = append(byEco[l.Ecosystem], l)
	}
	findings = []match.Finding{}
	for _, eco := range library.Ecosystems {
		if len(byEco[eco]) == 0 {
			continue
		}
		names := map[string]bool{}
		for _, l := range byEco[eco] {
			names[l.Name] = true
		}
		db, kev, epss, err := store.LoadFor([]string{eco}, names)
		if err != nil {
			return nil, nil, "libraryHint"
		}
		found, err := match.Libraries(byEco[eco], db, kev, epss)
		if err != nil {
			return nil, nil, "matchError"
		}
		findings = append(findings, found...)
	}
	slices.SortStableFunc(findings, byUrgency)
	notes = append(notes, o.t("libraryCount", len(res.Libraries)))
	if res.OwnerUnknown {
		notes = append(notes, o.t("libraryOwner"))
	}
	if res.Unreadable > 0 {
		notes = append(notes, o.t("libraryUnreadable", res.Unreadable))
	}
	return findings, notes, ""
}

func align(buf *bytes.Buffer, rows [][]string) {
	widths := make([]int, len(rows[0]))
	for _, row := range rows {
		for i, s := range row {
			widths[i] = max(widths[i], width(s))
		}
	}
	for _, row := range rows {
		for i, s := range row {
			buf.WriteString(s)
			if i < len(row)-1 {
				buf.WriteString(strings.Repeat(" ", widths[i]-width(s)+2))
			}
		}
		buf.WriteByte('\n')
	}
}

func (o options) libraryTable(buf *bytes.Buffer, findings []match.Finding) {
	rows := [][]string{{o.t("priority"), o.t("due"), o.t("ecosystem"), o.t("package"), o.t("installed"), o.t("finding-id"), o.t("fixed"), o.t("location")}}
	for _, f := range findings {
		rows = append(rows, []string{o.t(f.Priority), f.Due.UTC().Format("2006-01-02 15:04"), f.Ecosystem, f.Package, f.InstalledVersion, f.ID, cmp.Or(f.FixedVersion, "-"), f.Location})
	}
	align(buf, rows)
}

func (o options) table(buf *bytes.Buffer, r Report) {
	rows := [][]string{{o.t("priority"), o.t("due"), o.t("package"), o.t("installed"), o.t("finding-id"), o.t("fixed"), o.t("availability")}}
	counts := map[string]int{}
	upgrades := map[[2]string]struct{}{}
	fixedCVEs := map[string]struct{}{}
	for _, f := range r.Findings {
		rows = append(rows, []string{o.t(f.Priority), f.Due.UTC().Format("2006-01-02 15:04"), f.Package, f.InstalledVersion, f.ID, cmp.Or(f.FixedVersion, "-"), o.t(f.Fix)})
		counts[f.Priority]++
		counts[f.Fix]++
		if f.FixedVersion != "" {
			upgrades[[2]string{f.Package, f.FixedVersion}] = struct{}{}
			if strings.HasPrefix(f.ID, "CVE-") {
				fixedCVEs[f.ID] = struct{}{}
			}
		}
	}
	align(buf, rows)
	var groups []string
	for _, keys := range [][]string{priorities, fixes} {
		var fields []string
		for _, key := range keys {
			fields = append(fields, fmt.Sprintf("%s %d", o.t(key), counts[key]))
		}
		groups = append(groups, strings.Join(fields, ", "))
	}
	groups = append(groups, o.t("upgrades", len(upgrades), len(fixedCVEs)))
	fmt.Fprintln(buf, strings.Join(groups, "  |  "))
	if r.Libraries != nil {
		fmt.Fprintf(buf, "\n%s\n", o.t("libraries"))
		o.libraryTable(buf, r.Libraries)
		fmt.Fprintln(buf, o.t("libraryAdvice"))
	}
	if r.Containers != nil {
		o.containerTable(buf, r.Containers)
	}
	for _, note := range r.Notes {
		fmt.Fprintln(buf, note)
	}
}

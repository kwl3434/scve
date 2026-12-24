package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/kwl3434/scve/internal/container"
	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/library"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/vulndb"
)

// ContainerReport describes the containers that run the same image files.
type ContainerReport struct {
	Containers []container.Container `json:"containers"`
	OS         string                `json:"os,omitempty"`
	Ecosystem  string                `json:"ecosystem,omitempty"`
	Packages   int                   `json:"packages"`
	Findings   []match.Finding       `json:"findings"`
	Libraries  []match.Finding       `json:"library_findings,omitzero"`
	Notes      []string              `json:"notes"`
}

func containerEcosystems() ([]string, error) {
	groups, err := container.Running()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, g := range groups {
		info, _, _ := inventory.CollectImage(g.Containers[0].Root())
		if eco, ok := info.ImageEcosystem(); ok && !slices.Contains(out, eco) {
			out = append(out, eco)
		}
	}
	return out, nil
}

func (o options) scanContainers(store vulndb.Store) ([]ContainerReport, error) {
	groups, err := container.Running()
	if err != nil {
		return nil, err
	}
	out := []ContainerReport{}
	for _, g := range groups {
		out = append(out, o.scanContainer(store, g))
	}
	return out, nil
}

// A problem with one container is a note: the others are still reported.
func (o options) scanContainer(store vulndb.Store, g container.Group) ContainerReport {
	r := ContainerReport{Containers: g.Containers, Findings: []match.Finding{}, Notes: []string{}}
	note := func(key string, args ...any) { r.Notes = append(r.Notes, o.t(key, args...)) }
	c := g.Containers[0]
	info, pkgs, err := inventory.CollectImage(c.Root())
	r.OS = cmp.Or(info.PrettyName, strings.TrimSpace(info.ID+" "+info.VersionID))
	eco, known := info.ImageEcosystem()
	switch {
	case errors.Is(err, fs.ErrPermission):
		note("containerRead")
		return r
	case err != nil && !known && r.OS != "":
		note("containerSystem", r.OS)
	case err != nil:
		note("containerRead")
	case len(pkgs) == 0:
		note("containerPackages")
	default:
		r.Ecosystem, r.Packages = eco, len(pkgs)
		db, kev, epss, err := store.LoadFor([]string{eco}, inventory.PackageNames(pkgs))
		if err != nil {
			note("containerData", eco)
			break
		}
		found, err := match.Match(info, inventory.WithoutKernel(pkgs), db, kev, epss)
		if err != nil {
			note("matchError")
			break
		}
		for _, f := range found {
			f.Fix = "no-fix"
			if f.FixedVersion != "" {
				f.Fix = match.NeedsRebuild
			}
			r.Findings = append(r.Findings, f)
		}
		slices.SortStableFunc(r.Findings, byUrgency)
	}
	if o.libraries {
		res, err := library.ScanContainer(c.Root(), c.Mounts())
		if err != nil {
			note("libraryError")
			return r
		}
		found, notes, problem := o.matchLibraries(store, res)
		if problem != "" {
			note(problem)
			return r
		}
		r.Libraries, r.Notes = found, append(r.Notes, notes...)
	}
	return r
}

func (o options) containerTable(buf *bytes.Buffer, reports []ContainerReport) {
	fmt.Fprintf(buf, "\n%s\n", o.t("containers"))
	if len(reports) == 0 {
		fmt.Fprintln(buf, o.t("containerNone"))
		return
	}
	important := func(list []match.Finding) []match.Finding {
		return slices.DeleteFunc(slices.Clone(list), func(f match.Finding) bool { return f.Priority == "normal" })
	}
	for _, r := range reports {
		var names []string
		for _, c := range r.Containers {
			names = append(names, c.Label())
		}
		fmt.Fprintf(buf, "\n== %s", strings.Join(names, ", "))
		if image := r.Containers[0].Image; image != "" {
			fmt.Fprintf(buf, " | %s", image)
		}
		if r.OS != "" {
			fmt.Fprintf(buf, " | %s", r.OS)
		}
		buf.WriteByte('\n')
		if len(r.Containers) > 1 {
			fmt.Fprintln(buf, o.t("containerSame", len(r.Containers)))
		}
		counts := map[string]int{}
		for _, f := range append(slices.Clone(r.Findings), r.Libraries...) {
			counts[f.Priority]++
		}
		if rows := important(r.Findings); len(rows) > 0 {
			lines := [][]string{{o.t("priority"), o.t("due"), o.t("package"), o.t("installed"), o.t("finding-id"), o.t("fixed")}}
			for _, f := range rows {
				lines = append(lines, []string{o.t(f.Priority), f.Due.UTC().Format("2006-01-02 15:04"), f.Package, f.InstalledVersion, f.ID, cmp.Or(f.FixedVersion, "-")})
			}
			align(buf, lines)
		}
		if rows := important(r.Libraries); len(rows) > 0 {
			o.libraryTable(buf, rows)
		}
		fmt.Fprintln(buf, o.t("containerCounts", o.t("urgent"), counts["urgent"], o.t("high"), counts["high"], o.t("normal"), counts["normal"]))
		for _, n := range r.Notes {
			fmt.Fprintln(buf, n)
		}
	}
	fmt.Fprintf(buf, "\n%s\n", o.t("containerAdvice"))
}

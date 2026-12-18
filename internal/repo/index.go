package repo

import (
	"bytes"
	"encoding/xml"
	"io"
	"io/fs"
	"strings"

	"github.com/kwl3434/scve/internal/match"
)

type Entry struct{ Version, Source, SourceVersion string }

type Index struct {
	repo     Repo
	packages map[string][]Entry
	sources  map[string][]string
}

func LoadAptPackages(r io.Reader, repo Repo) (*Index, error) {
	idx := &Index{repo: repo, packages: make(map[string][]Entry), sources: make(map[string][]string)}
	err := paragraphs(r, []string{"package", "version", "source"}, func(f map[string]string) {
		name, v := f["package"], f["version"]
		if name == "" || v == "" {
			return
		}
		e := Entry{Version: v, Source: name, SourceVersion: v}
		if source := f["source"]; source != "" {
			pkg, version, explicit := strings.Cut(source, "(")
			e.Source = strings.TrimSpace(pkg)
			if explicit {
				e.SourceVersion = strings.TrimSpace(strings.TrimSuffix(version, ")"))
			}
		}
		idx.packages[name] = append(idx.packages[name], e)
		idx.sources[e.Source] = append(idx.sources[e.Source], e.SourceVersion)
	})
	if err != nil {
		return nil, err
	}
	return idx, nil
}

type rpmPackage struct {
	Name    string `xml:"name"`
	Arch    string `xml:"arch"`
	Version struct {
		Epoch string `xml:"epoch,attr"`
		Ver   string `xml:"ver,attr"`
		Rel   string `xml:"rel,attr"`
	} `xml:"version"`
}

// Decode one package at a time so the full XML tree never resides in memory.
func LoadYumPrimary(r io.Reader, repo Repo) (*Index, error) {
	idx := &Index{repo: repo, packages: make(map[string][]Entry)}
	d := xml.NewDecoder(r)
	depth := 0
	seen := false
	for {
		token, err := d.Token()
		if err == io.EOF {
			if !seen {
				return nil, fs.ErrInvalid
			}
			return idx, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := token.(type) {
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) != 0 {
				return nil, fs.ErrInvalid
			}
		case xml.StartElement:
			if depth == 0 {
				if seen || t.Name.Local != "metadata" {
					return nil, fs.ErrInvalid
				}
				seen = true
			}
			if depth != 1 || t.Name.Local != "package" {
				depth++
				continue
			}
			var p rpmPackage
			if err := d.DecodeElement(&p, &t); err != nil {
				return nil, err
			}
			p.Name = strings.TrimSpace(p.Name)
			p.Arch = strings.TrimSpace(p.Arch)
			v := p.Version
			if p.Name == "" || v.Ver == "" || p.Arch == "src" || p.Arch == "nosrc" {
				continue
			}
			if v.Epoch == "" {
				v.Epoch = "0"
			}
			version := v.Epoch + ":" + v.Ver
			if v.Rel != "" {
				version += "-" + v.Rel
			}
			idx.packages[p.Name] = append(idx.packages[p.Name], Entry{Version: version})
		case xml.EndElement:
			depth--
		}
	}
}

func Availability(f match.Finding, ecosystem string, indexes []*Index) string {
	if f.FixedVersion == "" {
		return "no-fix"
	}
	source := f.Source
	if source == "" {
		source = f.Package
	}
	fixed := func(v string) bool {
		order, err := match.CompareVersions(ecosystem, v, f.FixedVersion)
		return err == nil && order >= 0
	}
	offers := func(idx *Index) bool {
		for _, e := range idx.packages[f.Package] {
			// A Debian binary rebuild (+bN) can still use the vulnerable
			// source. Compare matching sources by source version below.
			if e.Source == source && e.Source != "" {
				continue
			}
			if fixed(e.Version) {
				return true
			}
		}
		for _, v := range idx.sources[source] {
			if fixed(v) {
				return true
			}
		}
		return false
	}
	result := "needs-import"
	family, _, _ := strings.Cut(ecosystem, ":")
	apt := family == "Debian" || family == "Ubuntu"
	for _, idx := range indexes {
		if idx == nil || !idx.repo.Enabled || (idx.sources != nil) != apt || !offers(idx) {
			continue
		}
		switch idx.repo.Location {
		case "internal":
			return "fixable-internal"
		case "external":
			result = "fixable-external"
		}
	}
	return result
}

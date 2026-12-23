package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"slices"

	"github.com/kwl3434/scve/internal/container"
	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/library"
	"github.com/kwl3434/scve/internal/match"
)

// Library is a language package that an application brought along.
type Library struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Location  string `json:"location"`
}

// Image describes the running containers that share the same files.
type Image struct {
	Containers []container.Container `json:"containers"`
	ID         string                `json:"os_id"`
	Version    string                `json:"version_id"`
	Pretty     string                `json:"pretty_name"`
	Packages   []Package             `json:"packages"`
	Libraries  []Library             `json:"libraries,omitzero"`
	// Problem is "unsupported" or "unreadable" when the packages are not known.
	Problem string `json:"problem,omitempty"`
}

func (i Image) OS() inventory.OS {
	return inventory.OS{ID: i.ID, VersionID: i.Version, PrettyName: i.Pretty}
}

// Discovery is what the manager asks its agents to look for besides the
// packages of the operating system.
type Discovery struct {
	Libraries  bool `json:"libraries"`
	Containers bool `json:"containers"`
}

// discovery asks the manager. An older manager does not know the question and
// refuses unknown inventory fields, so nothing is looked for then.
func discovery(ctx context.Context, client *http.Client, cfg Config) (Discovery, error) {
	res, err := call(ctx, client, cfg, "GET", "settings", nil)
	if err != nil {
		return Discovery{}, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusForbidden {
		return Discovery{}, nil
	}
	var reply struct {
		Discovery Discovery `json:"discovery"`
	}
	if res.StatusCode != http.StatusOK {
		return Discovery{}, errRequest
	}
	err = json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&reply)
	return reply.Discovery, err
}

type extras struct {
	Libraries  []Library
	Containers []Image
}

// The manager accepts 32 MiB. A host far beyond these numbers is a build
// machine full of caches.
const (
	maxLibraries = 50000
	maxImages    = 500
)

func libraries(res library.Result) []Library {
	out := []Library{}
	for _, l := range res.Libraries[:min(len(res.Libraries), maxLibraries)] {
		out = append(out, Library(l))
	}
	return out
}

// find reads what d asks for. A list stays nil, "not known", when it cannot
// be read, and the manager keeps what it knew.
func find(d Discovery, logf func(string, ...any)) extras {
	var out extras
	left := maxLibraries
	if d.Libraries {
		if res, err := library.Scan("/"); err != nil {
			logf("cannot search for language packages: %v", err)
		} else {
			out.Libraries = libraries(res)
			left -= len(out.Libraries)
		}
	}
	if !d.Containers {
		return out
	}
	groups, err := container.Running()
	if err != nil {
		logf("cannot list containers: %v", err)
		return out
	}
	out.Containers = []Image{}
	for _, g := range groups[:min(len(groups), maxImages)] {
		image := readImage(g, d.Libraries && left > 0)
		if len(image.Libraries) > left {
			image.Libraries = image.Libraries[:left]
		}
		left -= len(image.Libraries)
		out.Containers = append(out.Containers, image)
	}
	return out
}

func readImage(g container.Group, withLibraries bool) Image {
	c := g.Containers[0]
	image := Image{Containers: g.Containers, Packages: []Package{}}
	o, pkgs, err := inventory.CollectImage(c.Root())
	image.ID, image.Version, image.Pretty = o.ID, o.VersionID, o.PrettyName
	if _, known := o.ImageEcosystem(); err != nil && !errors.Is(err, fs.ErrPermission) && o.ID != "" && !known {
		image.Problem = "unsupported"
	} else if err != nil {
		image.Problem = "unreadable"
	}
	for _, v := range pkgs {
		image.Packages = append(image.Packages, Package{v.Name, v.Version, v.Arch, v.SourceName, v.SourceVersion, v.Manager})
	}
	if withLibraries {
		if res, err := library.ScanContainer(c.Root(), c.Mounts()); err == nil {
			image.Libraries = libraries(res)
		}
	}
	return image
}

// Match converts what an agent sent for the matcher.
func (l Library) Match() match.Library { return match.Library(l) }

// KnownLibrary reports whether the ecosystem is one that agents look for.
func KnownLibrary(ecosystem string) bool { return slices.Contains(library.Ecosystems, ecosystem) }

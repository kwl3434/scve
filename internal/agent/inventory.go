package agent

import (
	"io"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/repo"
	"github.com/kwl3434/scve/internal/winhost"
)

type Collector struct {
	Root      string
	RPMList   io.Reader
	Systemctl func(verb, unit string) (string, int, error)
	Updates   func() (winhost.Updates, error) // nil = ask the Windows Update Agent
}

type Host struct {
	Hostname     string `json:"hostname"`
	MachineID    string `json:"machine_id"`
	ID           string `json:"id"`
	Like         string `json:"id_like"`
	Version      string `json:"version_id"`
	Codename     string `json:"version_codename"`
	Pretty       string `json:"pretty_name"`
	AgentVersion string `json:"agent_version"`
}

func (h Host) OS() inventory.OS {
	return inventory.OS{ID: h.ID, IDLike: h.Like, VersionID: h.Version, VersionCodename: h.Codename, PrettyName: h.Pretty}
}

// PublicRepo strips local config paths and credentials both before transmission
// and before storing an inventory supplied by another client.
func PublicRepo(r repo.Repo) (repo.Repo, error) {
	u, err := url.Parse(r.URL)
	if err != nil || u.Opaque != "" {
		return repo.Repo{}, os.ErrInvalid
	}
	u.User = nil
	u.RawQuery, u.Fragment, u.RawFragment = "", "", ""
	u.ForceQuery = false
	r.URL = u.String()
	r.File = ""
	return r, nil
}

type Package struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Arch          string `json:"arch"`
	Source        string `json:"source"`
	SourceVersion string `json:"source_version"`
	Manager       string `json:"manager"`
}

type Offer struct {
	Repo          int      `json:"repo"`
	Name          string   `json:"name"`
	Versions      []string `json:"versions"`
	Source        string   `json:"source"`
	SourceVersion string   `json:"source_version"`
}

type Payload struct {
	Schema   string      `json:"schema"`
	Host     Host        `json:"host"`
	Packages []Package   `json:"packages"`
	Repos    []repo.Repo `json:"repos"`
	Offers   []Offer     `json:"offers"`
	Patch    *PatchInfo  `json:"patch,omitempty"`
	// AutoUpdates is always sent: [] means no other updater is active,
	// ["unknown"] that it could not be determined. The server treats an
	// omitted or null field (older agents) as unknown.
	AutoUpdates []string `json:"auto_updates"`
	// Sent only when the manager asks for them; missing means not known.
	Libraries  []Library `json:"libraries,omitzero"`
	Containers []Image   `json:"containers,omitzero"`
	// RebootRequired is sent by Windows hosts.
	RebootRequired *bool `json:"reboot_required,omitempty"`
}

// PatchInfo is the M3b "patch" part of the inventory. AllowPatch comes only
// from the local agent.json, Stateful from the local checks file and Engine
// is the detected package manager ("apt", "dnf", "yum" or "none").
type PatchInfo struct {
	AllowPatch bool   `json:"allow_patch"`
	Stateful   bool   `json:"stateful"`
	Engine     string `json:"engine"`
}

// Engines lists the values PatchInfo.Engine may take.
var Engines = []string{"apt", "dnf", "yum", "windows", "none"}

func Inventory(c Collector) (Payload, error) {
	p := Payload{Schema: "scve.inventory/v1", Packages: []Package{}, Repos: []repo.Repo{}, Offers: []Offer{}}
	o, pkgs, err := inventory.CollectHost(c.Root, c.RPMList)
	apt := o.ID == "debian" || o.ID == "ubuntu"
	if err != nil {
		return p, err
	}
	if o.ID == "windows" {
		return windowsInventory(p, o, pkgs, c.Updates)
	}
	root, err := os.OpenRoot(c.Root)
	if err != nil {
		return p, err
	}
	defer root.Close()
	mid, err := root.ReadFile("etc/machine-id")
	if err != nil && (c.Root == "/" || !os.IsNotExist(err)) {
		return p, err
	}
	hostname, _ := os.Hostname()
	if h, e := root.ReadFile("etc/hostname"); e == nil && strings.TrimSpace(string(h)) != "" {
		hostname = strings.TrimSpace(string(h))
	}
	p.Host = Host{hostname, strings.TrimSpace(string(mid)), o.ID, o.IDLike, o.VersionID, o.VersionCodename, o.PrettyName, Version()}
	p.AutoUpdates = DetectAutoUpdates(c.Root, o, c.Systemctl)
	major, _, _ := strings.Cut(o.VersionID, ".")
	vars := map[string]string{"releasever": major}
	for _, v := range pkgs {
		p.Packages = append(p.Packages, Package{v.Name, v.Version, v.Arch, v.SourceName, v.SourceVersion, v.Manager})
		if vars["basearch"] == "" && v.Arch != "noarch" && v.Arch != "src" {
			vars["basearch"] = v.Arch
		}
	}
	var rs []repo.Repo
	if apt {
		rs, err = repo.ParseApt(c.Root)
	} else {
		rs, err = repo.ParseYum(c.Root, vars)
	}
	if err != nil {
		return p, err
	}
	names := inventory.PackageNames(pkgs)
	for i, r := range rs {
		r.Location = repo.Classify(r.URL, nil)
		indexes, _, e := repo.LocalIndexes(c.Root, []repo.Repo{r})
		if e != nil {
			return p, e
		}
		r, e = PublicRepo(r)
		if e != nil {
			return p, e
		}
		p.Repos = append(p.Repos, r)
		for _, idx := range indexes {
			if err := appendOffers(&p, i, idx, names); err != nil {
				return p, err
			}
		}
	}
	sort.Slice(p.Offers, func(i, j int) bool {
		a, b := p.Offers[i], p.Offers[j]
		if a.Repo != b.Repo {
			return a.Repo < b.Repo
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Versions[0] < b.Versions[0]
	})
	return p, nil
}

// M1 has no public index iterator. Read only the Entry fields, without unsafe
// or a second metadata parser. Fail closed if M1 changes the index layout.
func appendOffers(p *Payload, i int, idx *repo.Index, names map[string]bool) error {
	m := reflect.ValueOf(idx).Elem().FieldByName("packages")
	if !m.IsValid() || m.Type() != reflect.TypeOf(map[string][]repo.Entry{}) {
		return os.ErrInvalid
	}
	iter := m.MapRange()
	for iter.Next() {
		name, entries := iter.Key().String(), iter.Value()
		for j := 0; j < entries.Len(); j++ {
			v := entries.Index(j)
			src := v.FieldByName("Source").String()
			if !names[name] && !names[src] {
				continue
			}
			if src == name {
				src = ""
			}
			p.Offers = append(p.Offers, Offer{i, name, []string{v.FieldByName("Version").String()}, src, v.FieldByName("SourceVersion").String()})
		}
	}
	return nil
}

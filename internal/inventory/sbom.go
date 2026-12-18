package inventory

import (
	"cmp"
	"encoding/json"
	"io"
	"net/url"
	"path"
	"strings"
)

type component struct {
	Type, Name, Version, PURL string
	Properties                []struct{ Name, Value string }
	Components                []component
}

func distro(name, version string) OS {
	id := strings.ToLower(name)
	switch id {
	case "rockylinux", "rocky linux":
		id = "rocky"
	case "redhat", "red hat enterprise linux":
		id = "rhel"
	case "alma linux":
		id = "almalinux"
	}
	return OS{ID: id, VersionID: version, PrettyName: strings.TrimSpace(name + " " + version)}
}

// Trivy can split epochs from both deb and rpm versions. Keep an inline
// epoch intact and only supply an implicit zero for RPM.
func withEpoch(version, epoch string) string {
	if version == "" || epoch == "" || strings.Contains(version, ":") {
		return version
	}
	return epoch + ":" + version
}

func ParseCycloneDX(r io.Reader) (OS, []Package, error) {
	var doc struct {
		Metadata struct {
			Component  component
			Properties []struct{ Name, Value string }
		}
		Components []component
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return OS{}, nil, err
	}
	var o OS
	var out []Package
	doc.Metadata.Component.Properties = append(doc.Metadata.Component.Properties, doc.Metadata.Properties...)
	queue := append(doc.Components, doc.Metadata.Component)
	for len(queue) > 0 {
		c := queue[0]
		queue = append(queue[1:], c.Components...)
		props := map[string]string{}
		for _, v := range c.Properties {
			props[strings.ToLower(v.Name[strings.LastIndexByte(v.Name, ':')+1:])] = v.Value
		}
		if c.Type == "operating-system" || props["versionid"] != "" && props["id"] != "" {
			d := distro(cmp.Or(props["id"], c.Name), cmp.Or(props["versionid"], c.Version))
			d.PrettyName = cmp.Or(props["prettyname"], d.PrettyName)
			d.VersionCodename = props["versioncodename"]
			if _, ok := d.Ecosystem(); ok || o.ID == "" {
				o = d
			}
		}
		typ, rest, _ := strings.Cut(c.PURL, "/")
		if typ != "pkg:deb" && typ != "pkg:rpm" {
			continue
		}
		raw, query, _ := strings.Cut(rest, "?")
		q, err := url.ParseQuery(strings.ReplaceAll(query, "+", "%2B"))
		if err != nil {
			return OS{}, nil, err
		}
		if _, ok := o.Ecosystem(); !ok {
			id, v, _ := strings.Cut(q.Get("distro"), "-")
			if v == "" {
				id, v, _ = strings.Cut(id, ":")
			}
			if v == "" {
				id, v, _ = strings.Cut(id, "@")
			}
			if v == "" {
				v = map[string]string{"bookworm": "12", "bullseye": "11", "trixie": "13", "jammy": "22.04", "noble": "24.04", "focal": "20.04"}[id]
				id, _, _ = strings.Cut(raw, "/")
			}
			o = distro(id, v)
		}
		n, v, _ := strings.Cut(path.Base(raw), "@")
		name, err := url.PathUnescape(n)
		if err != nil {
			return OS{}, nil, err
		}
		version, err := url.PathUnescape(v)
		if err != nil {
			return OS{}, nil, err
		}
		p := Package{Name: name, Version: cmp.Or(version, c.Version), Manager: "dpkg", Arch: cmp.Or(q.Get("arch"), props["architecture"])}
		up, sv, _ := strings.Cut(q.Get("upstream"), "@")
		p.SourceName = cmp.Or(up, props["srcname"], props["source"])
		p.SourceVersion = cmp.Or(sv, props["sourceversion"], props["srcversion"])
		if p.SourceVersion != "" && props["srcrelease"] != "" {
			p.SourceVersion += "-" + props["srcrelease"]
		}
		epoch := q.Get("epoch")
		if inline, _, ok := strings.Cut(c.Version, ":"); ok {
			epoch = cmp.Or(epoch, inline)
		}
		if typ == "pkg:rpm" {
			p.Manager = "rpm"
			epoch = cmp.Or(epoch, "0")
		}
		p.Version = withEpoch(p.Version, epoch)
		if inline, _, ok := strings.Cut(p.Version, ":"); ok {
			epoch = inline
		}
		p.SourceVersion = withEpoch(p.SourceVersion, cmp.Or(props["srcepoch"], epoch))
		if typ == "pkg:rpm" {
			p.sourceRPM(cmp.Or(props["sourcerpm"], up))
		}
		p.defaults()
		out = append(out, p)
	}
	return o, out, nil
}

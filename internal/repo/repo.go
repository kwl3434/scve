// Package repo reads repository configuration and metadata without contacting mirrors.
package repo

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

type Repo struct {
	Kind       string   `json:"kind"`
	URL        string   `json:"url"`
	Suite      string   `json:"suite,omitempty"`
	Components []string `json:"components,omitempty"`
	Enabled    bool     `json:"enabled"`
	Location   string   `json:"location"`
	File       string   `json:"file"`
	yumID      string   // Section name, retained for matching cache directories.
}

func Classify(rawURL string, internalSuffixes []string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" {
		return "unknown"
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || strings.ContainsAny(host, "$\t ") {
		return "unknown"
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return "internal"
		}
		return "external"
	}
	if strings.ContainsAny(host, ":[]") || strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return "unknown"
	}
	if !strings.Contains(host, ".") {
		return "internal"
	}
	for _, suffix := range internalSuffixes {
		suffix = strings.Trim(strings.ToLower(strings.TrimSpace(suffix)), ".")
		if suffix != "" && (host == suffix || strings.HasSuffix(host, "."+suffix)) {
			return "internal"
		}
	}
	switch host {
	case "deb.debian.org", "security.debian.org", "archive.ubuntu.com", "security.ubuntu.com",
		"mirrors.rockylinux.org", "dl.rockylinux.org", "repo.almalinux.org", "mirrors.almalinux.org", "cdn.redhat.com":
		return "external"
	}
	switch host[strings.LastIndexByte(host, '.'):] {
	case ".local", ".internal", ".corp", ".lan":
		return "internal"
	}
	return "external"
}

func enabled(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "0", "no", "false", "off":
		return false
	}
	return true
}

func scanner(r io.Reader) *bufio.Scanner {
	s := bufio.NewScanner(r)
	s.Buffer(nil, 4<<20)
	return s
}

// Read only the fields we need, one control paragraph at a time.
func paragraphs(r io.Reader, keep []string, visit func(map[string]string)) error {
	s := scanner(r)
	fields := make(map[string]string)
	key := ""
	for s.Scan() {
		line := s.Text()
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.TrimSpace(line) == "" {
			if len(fields) > 0 {
				visit(fields)
				clear(fields)
			}
			key = ""
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if key != "" {
				fields[key] += " " + strings.TrimSpace(line)
			}
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		key = ""
		if ok && slices.Contains(keep, strings.ToLower(name)) {
			key = strings.ToLower(name)
			fields[key] = strings.TrimSpace(value)
		}
	}
	if err := s.Err(); err != nil {
		return err
	}
	if len(fields) > 0 {
		visit(fields)
	}
	return nil
}

func readConfigs(root, dir string, extensions []string, parse func(io.Reader, string) error) error {
	base, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer base.Close()
	files := base.FS()
	read := func(name string) error {
		info, err := fs.Stat(files, name)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		f, err := files.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		return parse(f, name)
	}
	if dir == "etc/apt/sources.list.d" {
		if err := read("etc/apt/sources.list"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	entries, err := fs.ReadDir(files, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !slices.Contains(extensions, path.Ext(e.Name())) {
			continue
		}
		name := path.Join(dir, e.Name())
		if err := read(name); err != nil {
			return err
		}
	}
	return nil
}

func ParseApt(root string) ([]Repo, error) {
	var out []Repo
	err := readConfigs(root, "etc/apt/sources.list.d", []string{".list", ".sources"}, func(r io.Reader, file string) error {
		add := func(uri, suite string, components []string, on bool) {
			out = append(out, Repo{Kind: "apt", URL: uri, Suite: suite, Components: components, Enabled: on, Location: Classify(uri, nil), File: file})
		}
		if path.Ext(file) == ".sources" {
			return paragraphs(r, []string{"types", "uris", "suites", "components", "enabled"}, func(f map[string]string) {
				if !slices.Contains(strings.Fields(f["types"]), "deb") {
					return
				}
				for _, uri := range strings.Fields(f["uris"]) {
					for _, suite := range strings.Fields(f["suites"]) {
						add(uri, suite, strings.Fields(f["components"]), enabled(f["enabled"]))
					}
				}
			})
		}
		s := scanner(r)
		for s.Scan() {
			line, _, _ := strings.Cut(s.Text(), "#")
			parts := strings.Fields(line)
			if len(parts) < 3 || parts[0] != "deb" {
				continue
			}
			parts = parts[1:]
			if strings.HasPrefix(parts[0], "[") {
				_, rest, ok := strings.Cut(line, "]")
				if !ok {
					continue
				}
				parts = strings.Fields(rest)
			}
			if len(parts) >= 2 {
				add(parts[0], parts[1], parts[2:], true)
			}
		}
		return s.Err()
	})
	return out, err
}

var variable = regexp.MustCompile(`\$(?:\{[a-zA-Z0-9_]+\}|[a-zA-Z0-9_]+)`)

func ParseYum(root string, vars map[string]string) ([]Repo, error) {
	expand := func(token string) string {
		if v, ok := vars[strings.Trim(token[1:], "{}")]; ok {
			return v
		}
		return token
	}
	var out []Repo
	err := readConfigs(root, "etc/yum.repos.d", []string{".repo"}, func(r io.Reader, file string) error {
		var id string
		var urls []string
		on, continuation := true, false
		flush := func() {
			if id == "" || id == "main" {
				return
			}
			for _, raw := range urls {
				uri := variable.ReplaceAllStringFunc(raw, expand)
				out = append(out, Repo{Kind: "yum", URL: uri, Enabled: on, Location: Classify(uri, nil), File: file, yumID: id})
			}
		}
		s := scanner(r)
		for s.Scan() {
			raw := s.Text()
			line := strings.TrimSpace(raw)
			for i, ch := range line {
				if (ch == '#' || ch == ';') && i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
					line = strings.TrimSpace(line[:i])
					break
				}
			}
			if line == "" || line[0] == '#' || line[0] == ';' {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				flush()
				id = strings.TrimSpace(line[1 : len(line)-1])
				urls = nil
				on, continuation = true, false
				continue
			}
			// A continued URL can contain '=' in its query string.
			scheme, _, hasScheme := strings.Cut(line, "://")
			if continuation && (raw[0] == ' ' || raw[0] == '\t') && hasScheme && !strings.Contains(scheme, "=") {
				urls = append(urls, strings.Fields(line)...)
				continue
			}
			continuation = false
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "enabled":
				on = enabled(value)
			case "baseurl", "mirrorlist", "metalink":
				urls = append(urls, strings.Fields(value)...)
				continuation = true
			}
		}
		flush()
		return s.Err()
	})
	return out, err
}

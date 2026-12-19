package patch

import (
	"context"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kwl3434/scve/internal/repo"
)

// A redirect by a trusted base server is that operator's decision. A
// mirrorlist/metalink delegates the actual selection to arbitrary hosts.
func safeEndpoints(sec yumSection, suffixes []string) bool {
	if sec.mirror {
		return false
	}
	for _, key := range sec.keys {
		for _, k := range strings.Split(key, ",") {
			u, err := url.Parse(k)
			if err != nil {
				return false
			}
			if u.Scheme == "file" && u.Host == "" && strings.HasPrefix(u.Path, "/") {
				continue
			}
			if repo.Classify(k, suffixes) != "internal" {
				return false
			}
		}
	}
	for _, u := range sec.urls {
		if repo.Classify(u, suffixes) != "internal" {
			return false
		}
	}
	return true
}

// Intersect configured entries with the tool's final view before enabling
// any id. Never apply --enablerepo during inspection. Cache-only prevents
// an excluded repository being contacted during its own validation.
// https://dnf5.readthedocs.io/en/latest/dnf5.8.html#options
// https://github.com/rpm-software-management/dnf5/blob/main/dnf5/main.cpp
// https://dnf.readthedocs.io/en/latest/command_ref.html#repolist-command
// https://github.com/rpm-software-management/dnf/blob/master/dnf/cli/commands/repolist.py
// https://dnf-plugins-core.readthedocs.io/en/latest/config_manager.html
// https://github.com/rpm-software-management/dnf-plugins-core/blob/master/plugins/config_manager.py
func (d *dnf) repositoryView(ctx context.Context, ids []string, internalOnly bool) ([]yumSection, error) {
	// DNF4 repolist -v activates the package sack and may fail before
	// the first makecache. Dump just the effective configuration instead.
	args := append([]string{"config-manager", "--dump", "--cacheonly", "--setopt=exit_on_lock=True"}, ids...)
	five := d.isDnf5(ctx)
	if five {
		opts, cleanup, err := d.queryOptions(ctx, false)
		if err != nil {
			return nil, err
		}
		defer cleanup()
		args = append([]string{"--dump-repo-config=" + strings.Join(ids, ","), "--cacheonly"}, opts...)
	}
	b, err := run(ctx, d.run, rpmEnv, "", d.Name(), args...)
	// Older systems may lack dnf-plugins-core. Only a missing plugin
	// permits fallback. Never substitute raw files for an effective view.
	var ce *cmdError
	var effective []yumSection
	if !five && errors.As(err, &ce) && strings.Contains(ce.stderr, "No such command: config-manager") {
		// repolist -v omits gpgkey. Neither the filename nor keys from
		// another reposdir prove the effective key list.
		// https://dnf.readthedocs.io/en/latest/conf_ref.html#reposdir
		if internalOnly {
			return nil, detailError("patch.noRepo", d.Name())
		}
		effective, err = d.dnf4RepoList(ctx)
	} else if err == nil {
		effective = effectiveSections(b, true)
	}
	return effective, err
}

func (d *dnf) effectiveIDs(ctx context.Context, s Sources, ids, suffixes []string) ([]string, error) {
	effective, err := d.repositoryView(ctx, ids, s.InternalOnly)
	if err != nil {
		return nil, err
	}
	host, err := yumSections(d.root)
	if err != nil {
		return nil, err
	}
	var allowed []string
	for _, sec := range effective {
		if !sec.hasEnabled || !sec.enabled || !slices.Contains(ids, sec.id) || len(sec.urls) == 0 {
			continue
		}
		if s.InternalOnly && !safeEndpoints(sec, suffixes) {
			continue
		}
		i := slices.IndexFunc(host, func(h yumSection) bool { return h.id == sec.id })
		if i < 0 {
			continue
		}
		valid := true
		for _, u := range sec.urls {
			if !slices.ContainsFunc(host[i].urls, func(raw string) bool { return urlMatches(raw, u) }) ||
				len(s.Repos) > 0 && !slices.ContainsFunc(s.Repos, func(r repo.Repo) bool {
					return (r.Kind == "" || r.Kind == "yum") && r.Suite == "" && len(r.Components) == 0 && (urlMatches(r.URL, u) || urlMatches(u, r.URL))
				}) {
				valid = false
				break
			}
		}
		if valid {
			allowed = appendNew(allowed, sec.id)
		}
	}
	if len(allowed) == 0 {
		return nil, detailError("patch.noRepo", "dnf")
	}
	return allowed, nil
}

// EffectiveRepositories resolves config-manager overrides before the CLI
// decides whether internal-only is the default. A missing status must not
// silently turn an internal host into an external one.
// https://dnf5.readthedocs.io/en/latest/dnf5_plugins/config-manager.8.html
func EffectiveRepositories(ctx context.Context, pm PackageManager, repos []repo.Repo) ([]repo.Repo, error) {
	d, ok := pm.(*dnf)
	if !ok {
		return repos, nil
	}
	if err := checkDNFVariables(); err != nil {
		return nil, err
	}
	if d.yum {
		return repos, nil
	}
	ctx, cancel := withDefault(ctx, defaultLockWait)
	defer cancel()
	five, err := d.detectDnf5(ctx)
	if err != nil || !five {
		return repos, err
	}
	host, err := yumSections(d.root)
	if err != nil {
		return nil, err
	}
	// Match configuredIDs: an ambiguous id is unusable, but has no
	// bearing on the enabled status of other repositories.
	counts := sectionCounts(host)
	var ids []string
	for _, sec := range host {
		if sec.id == "main" || len(sec.urls) == 0 || counts[sec.id] != 1 {
			continue
		}
		if !ValidName(sec.id) {
			return nil, detailError("patch.invalidRepo", sec.id)
		}
		ids = append(ids, sec.id)
	}
	var effective []yumSection
	if len(ids) > 0 {
		effective, err = d.repositoryView(ctx, ids, false)
		if err != nil {
			return nil, err
		}
	}
	out := slices.Clone(repos)
	for i, r := range out {
		if r.Kind != "yum" {
			continue
		}
		out[i].Enabled = false
		for _, sec := range host {
			if counts[sec.id] != 1 || sec.id == "main" || sec.file != r.File || !slices.ContainsFunc(sec.urls, func(u string) bool { return urlMatches(u, r.URL) }) {
				continue
			}
			idx := slices.IndexFunc(effective, func(e yumSection) bool { return e.id == sec.id && e.hasEnabled })
			if idx < 0 {
				return nil, detailError("patch.noRepo", d.Name())
			}
			out[i].Enabled = out[i].Enabled || effective[idx].enabled
		}
	}
	return out, nil
}

// Nonverbose repolist shows enabled status without loading metadata.
// The verbose pass also prints configured URLs for disabled repositories.
// Disable all for that invocation only, so it never needs a warm cache.
// https://github.com/rpm-software-management/dnf/blob/master/dnf/cli/commands/repolist.py
// https://dnf.readthedocs.io/en/latest/command_ref.html#options
func (d *dnf) dnf4RepoList(ctx context.Context) ([]yumSection, error) {
	args := []string{"repolist", "--all", "--cacheonly", "--setopt=exit_on_lock=True"}
	status, err := run(ctx, d.run, rpmEnv, "", d.Name(), args...)
	if err != nil {
		return nil, err
	}
	enabled := make(map[string]bool)
	for _, line := range lines(status) {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[len(fields)-1] == "enabled" {
			enabled[fields[0]] = true
		}
	}
	b, err := run(ctx, d.run, rpmEnv, "", d.Name(), append(args, "-v", "--disablerepo=*")...)
	if err != nil {
		return nil, err
	}
	sections := effectiveSections(b, false)
	for i, sec := range sections {
		sections[i].enabled = enabled[sec.id] && !sec.enabled
	}
	return sections, nil
}

func effectiveSections(b []byte, dump bool) []yumSection {
	var ini strings.Builder
	continuation := ""
	for _, raw := range lines(b) {
		l := strings.TrimSpace(raw)
		if dump {
			if strings.HasPrefix(l, `======== "`) {
				_, rest, _ := strings.Cut(l, `"`)
				id, _, _ := strings.Cut(rest, `"`)
				l = "[" + id + "]"
			}
			// A list may be comma delimited. Keep each endpoint separate.
			if key, value, ok := strings.Cut(l, "="); ok {
				switch strings.TrimSpace(key) {
				case "baseurl", "gpgkey":
					l = key + "=" + strings.ReplaceAll(value, ",", " ")
				}
			}
			// Preserve indentation on wrapped URL lists.
			if len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t') {
				ini.WriteByte(' ')
			}
			ini.WriteString(l + "\n")
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		k = strings.TrimSpace(k)
		// DNF4 can wrap a long list with an empty label on the next line.
		if k == "" {
			k = continuation
		}
		continuation = ""
		switch k {
		case "Repo-id":
			ini.WriteString("[" + v + "]\n")
		case "Repo-status":
			if v == "enabled" {
				ini.WriteString("enabled=1\n")
			} else {
				ini.WriteString("enabled=0\n")
			}
		case "Repo-baseurl":
			continuation = k
			ini.WriteString("baseurl=" + strings.ReplaceAll(v, ",", " ") + "\n")
		case "Repo-mirrors", "Repo-mirrorlist", "Repo-metalink":
			ini.WriteString("mirrorlist=" + v + "\n")
		}
	}
	return parseRepoFile([]byte(ini.String()), "")
}

// Redirect both known lock locations (see repoLockPaths) as well as
// both cache options (including root's cache), and seed read-only queries
// from host metadata. Never symlink the writable cache to the host.
// https://dnf5.readthedocs.io/en/latest/dnf5.conf.5.html
// https://github.com/rpm-software-management/dnf5/blob/main/libdnf5/base/base.cpp
func (d *dnf) queryOptions(ctx context.Context, metadata bool) ([]string, func(), error) {
	noop := func() {}
	five, err := d.detectDnf5(ctx)
	if err != nil {
		return nil, noop, err
	}
	if !five {
		return d.lockOpts(ctx), noop, nil
	}
	tmp, err := os.MkdirTemp("", "scve-dnf-query-")
	if err != nil {
		return nil, noop, err
	}
	cleanup := func() { _ = os.RemoveAll(tmp) }
	opts := []string{"--setopt=cachedir=" + tmp, "--setopt=system_cachedir=" + tmp,
		"--setopt=persistdir=" + tmp, "--setopt=system_state_dir=" + tmp, "--setopt=logdir=" + tmp}
	if !metadata {
		return opts, cleanup, nil
	}
	// The logger is opened even before dumping the configuration. Leave
	// cachedir intact here to discover the host metadata directory.
	// https://github.com/rpm-software-management/dnf5/blob/main/dnf5/main.cpp
	b, err := run(ctx, d.run, rpmEnv, "", d.Name(), "--dump-main-config", "--setopt=logdir="+tmp)
	if err != nil {
		cleanup()
		return nil, noop, err
	}
	cache := "/var/cache/libdnf5"
	for _, line := range lines(b) {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "cachedir":
			if strings.TrimSpace(v) != "" {
				cache = strings.TrimSpace(v)
			}
		case "skip_system_repo_lock":
			// Supported alongside the move to system_state_dir. Never
			// pass this to a write, or to releases lacking the option.
			// https://github.com/rpm-software-management/dnf5/blob/main/CHANGELOG.md
			opts = append(opts, "--setopt=skip_system_repo_lock=true")
		}
	}
	if err := d.copyMetadata(ctx, tmp, cache); err != nil {
		cleanup()
		return nil, noop, err
	}
	return opts, cleanup, nil
}

func (d *dnf) copyMetadata(ctx context.Context, tmp, cache string) error {
	root := filepath.Join(d.root, cache)
	if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if path == tmp || entry.IsDir() && entry.Name() == "packages" {
			return fs.SkipDir
		}
		if entry.IsDir() || !entry.Type().IsRegular() || strings.HasSuffix(entry.Name(), ".lock") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		dir := filepath.Dir(filepath.Join(tmp, rel))
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		_, err = copyInto(dir, path)
		return err
	})
}

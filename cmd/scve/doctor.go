package main

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/repo"
	"github.com/kwl3434/scve/internal/vulndb"
)

func (o options) doctor(store vulndb.Store) int {
	code := 0
	check := func(status, label, hint string) {
		if status == "FAIL" {
			code = 3
		}
		if hint != "" {
			label += " — " + o.t(hint)
		}
		fmt.Println(status, label)
	}
	info, pkgs, err := inventory.CollectHost(o.root, nil)
	eco, supported := info.Ecosystem()
	if supported {
		check("OK", o.t("system", eco), "")
		if info.ID == "windows" {
			o.doctorWindows(check)
		} else if updates := agent.DetectAutoUpdates(o.root, info, nil); len(updates) > 0 {
			check("WARN", o.t("autoUpdates", strings.Join(updates, ", ")), "")
		}
	} else {
		check("FAIL", o.t("system", "-"), "osHint")
	}
	// A mounted RPM host can supply the exported list without running host binaries.
	rpm := supported && info.ID != "debian" && info.ID != "ubuntu" && info.ID != "windows"
	if rpm && o.root != "/" {
		if root, e := os.OpenRoot(o.root); e == nil {
			defer root.Close()
			if f, e := root.Open("rpm-qa.txt"); e == nil {
				defer f.Close()
				pkgs, err = inventory.ParseRPMList(f)
			}
		}
	}
	label := o.t("inventory", len(pkgs))
	switch {
	case rpm && (err != nil || len(pkgs) == 0):
		check("FAIL", label, "rpmHint")
	case err != nil:
		check("FAIL", label, "inventoryHint")
	case len(pkgs) == 0:
		check("WARN", label, "inventoryHint")
	default:
		check("OK", label, "")
	}
	label = o.t("data", o.data)
	if writable(o.data) {
		check("OK", label, "")
	} else {
		check("FAIL", label, "dataHint")
	}

	times, metaErr := timestamps(store, eco)
	// An empty set reads and validates every stored record.
	_, _, _, loadErr := store.LoadFor([]string{eco}, map[string]bool{})
	oldest := times.OSV
	for _, t := range []time.Time{times.KEV, times.EPSS} {
		if t.Before(oldest) {
			oldest = t
		}
	}
	age := time.Since(oldest)
	if metaErr != nil || loadErr != nil {
		check("FAIL", o.t("database"), "dbHint")
	} else if age > 48*time.Hour {
		check("WARN", o.t("age", int(age.Hours())), "dbHint")
	} else {
		check("OK", o.t("age", int(age.Hours())), "")
	}

	if info.ID == "windows" {
		return code
	}
	repos, err := repositories(o.root, info, pkgs)
	enabled := 0
	for _, r := range repos {
		if r.Enabled {
			enabled++
		}
	}
	label = o.t("repos", enabled)
	switch {
	case err != nil:
		check("FAIL", label, "repoHint")
	case enabled == 0:
		check("WARN", label, "repoHint")
	default:
		check("OK", label, "")
	}
	for _, r := range repos {
		if !r.Enabled {
			continue
		}
		label = o.t(r.Location) + " " + displayURL(r.URL)
		if r.Location == "unknown" {
			check("WARN", label, "repoHint")
		} else {
			check("OK", label, "")
		}
	}
	indexes, skipped, err := repo.LocalIndexes(o.root, repos)
	label = o.t("cache", len(indexes))
	switch {
	case err != nil:
		check("FAIL", label, "cacheError")
	case len(indexes) == 0:
		check("WARN", label, "cacheHint")
	default:
		check("OK", label, "")
	}
	for _, file := range skipped {
		check("WARN", o.t("skipped", file), "")
	}
	if !o.offline {
		client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		for _, endpoint := range []string{vulndb.OSVURL, vulndb.KEVURL, vulndb.EPSSURL} {
			// Any HTTPS response establishes host reachability, even if HEAD is denied.
			resp, err := client.Head(endpoint)
			if err != nil {
				check("FAIL", endpoint, "networkHint")
				continue
			}
			resp.Body.Close()
			check("OK", endpoint, "")
		}
	}
	return code
}

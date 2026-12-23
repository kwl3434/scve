package main

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/vulndb"
	"github.com/kwl3434/scve/internal/winhost"
)

// scanWindows finishes a scan of a Windows host: the fixes come from Windows
// Update or the company's WSUS instead of package repositories.
func (o options) scanWindows(store vulndb.Store, r Report, info inventory.OS, pkgs []inventory.Package, db *vulndb.DB, kev map[string]vulndb.KEV, epss map[string]float64) string {
	u, err := winhost.Search(context.Background())
	if err != nil {
		u.Error = err.Error()
	}
	if u.Error != "" {
		r.Notes = append(r.Notes, o.t("windowsSearch", u.Error))
	}
	if u.RebootPending {
		r.Notes = append(r.Notes, o.t("windowsReboot"))
	}
	source := u.Repo()
	r.Repos = append(r.Repos, Repository{source.Kind, displayURL(source.URL), source.Location, source.Enabled})
	builds := db.UpdateBuilds(r.Host.Ecosystem)
	var offered []string
	for _, offer := range u.Offers {
		if b := offer.Build(builds); b != "" {
			offered = append(offered, b)
		}
	}
	r.GeneratedAt = time.Now().UTC()
	if r.Findings, err = match.Match(info, pkgs, db, kev, epss); err != nil {
		return "matchError"
	}
	updates := map[string]int{}
	for i, f := range r.Findings {
		r.Findings[i].Fix = winhost.Availability(f, r.Host.Ecosystem, offered, source.Location)
		if f.Update != "" {
			updates[f.Update]++
		}
	}
	slices.SortStableFunc(r.Findings, byUrgency)
	for _, kb := range slices.SortedFunc(maps.Keys(updates), func(a, b string) int { return updates[b] - updates[a] }) {
		r.Notes = append(r.Notes, o.t("windowsUpdate", kb, builds[kb], updates[kb]))
	}
	return o.write(r)
}

func (o options) doctorWindows(check func(status, label, hint string)) {
	u, err := winhost.Search(context.Background())
	source := u.Repo()
	label := fmt.Sprintf("Windows Update %s %s", o.t(source.Location), displayURL(source.URL))
	switch {
	case err != nil:
		check("FAIL", label+": "+err.Error(), "")
	case u.Error != "":
		check("FAIL", label+": "+u.Error, "")
	default:
		check("OK", label, "")
	}
	if u.Automatic && err == nil {
		check("WARN", o.t("autoUpdates", "windows-update"), "")
	}
	if u.RebootPending {
		check("WARN", o.t("windowsReboot"), "")
	}
}

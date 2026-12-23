package agent

import (
	"context"
	"log"
	"os"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/repo"
	"github.com/kwl3434/scve/internal/winhost"
)

// windowsInventory reports the build of the system and what Windows Update or
// the WSUS of the company offers. Without an answer from the Windows Update
// Agent the build is still reported.
func windowsInventory(p Payload, o inventory.OS, pkgs []inventory.Package, search func() (winhost.Updates, error)) (Payload, error) {
	if search == nil {
		search = func() (winhost.Updates, error) { return winhost.Search(context.Background()) }
	}
	id, err := inventory.WindowsID()
	if err != nil {
		return p, err
	}
	name, err := os.Hostname()
	if err != nil {
		return p, err
	}
	p.Host = Host{name, id, o.ID, o.IDLike, o.VersionID, o.VersionCodename, o.PrettyName, Version()}
	for _, v := range pkgs {
		p.Packages = append(p.Packages, Package{v.Name, v.Version, v.Arch, v.SourceName, v.SourceVersion, v.Manager})
	}
	p.AutoUpdates = []string{AutoUpdatesUnknown}
	u, err := search()
	if err != nil {
		log.Printf("scve agent: cannot ask the Windows Update Agent: %v", err)
		return p, nil
	}
	if u.Error != "" {
		log.Printf("scve agent: the Windows Update Agent cannot search: %s", u.Error)
	}
	p.AutoUpdates = []string{}
	if u.Automatic {
		p.AutoUpdates = append(p.AutoUpdates, "windows-update")
	}
	p.RebootRequired = &u.RebootPending
	r, err := PublicRepo(u.Repo())
	if err != nil {
		return p, err
	}
	p.Repos = []repo.Repo{r}
	for _, offer := range u.Offers {
		p.Offers = append(p.Offers, Offer{Name: offer.KB, Versions: []string{offer.Build(nil)}})
	}
	return p, nil
}

package inventory

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/kwl3434/scve/internal/vulndb"
)

// Windows is what the registry says about a Windows host. The system counts
// as one package: a cumulative update replaces all of it, and its version is
// the build number, such as 10.0.20348.6016.
type Windows struct {
	Build        string // CurrentBuild, such as 20348
	Revision     uint64 // UBR
	Installation string // InstallationType: Server, Server Core, Client
	Product      string // ProductName
	Display      string // DisplayVersion, such as 21H2
}

// OS describes the system for the matcher. Client editions have no release,
// so scve refuses them like any unsupported system.
func (w Windows) OS() OS {
	o := OS{ID: "windows", PrettyName: strings.TrimSpace(w.Product + " " + w.Display)}
	if strings.HasPrefix(w.Installation, "Server") {
		o.VersionID = vulndb.WindowsRelease(w.Build)
	}
	if w.Installation == "Server Core" {
		o.PrettyName += " (Server Core)"
	}
	return o
}

// Packages returns the system as one package.
func (w Windows) Packages() []Package {
	version := fmt.Sprintf("10.0.%s.%d", w.Build, w.Revision)
	return []Package{{Name: vulndb.WindowsPackage, Version: version, Arch: runtime.GOARCH, SourceName: vulndb.WindowsPackage, SourceVersion: version, Manager: "windows"}}
}

func collectWindows() (OS, []Package, error) {
	w, err := ReadWindows()
	if err != nil {
		return OS{}, nil, err
	}
	return w.OS(), w.Packages(), nil
}

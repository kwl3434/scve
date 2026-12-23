package inventory

import (
	"bytes"
	"io"
	"os/exec"
	"runtime"
)

// RPMQueryFormat is the rpm -qa format ParseRPMList reads.
const RPMQueryFormat = `%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n`

// CollectHost is Collect for the running host: on an rpm system scanned at
// root "/" without a list, it runs rpm -qa itself. A mounted image (any other
// root) is never queried with the host's rpm binary.
func CollectHost(root string, rpmList io.Reader) (OS, []Package, error) {
	if runtime.GOOS == "windows" && root == "/" && rpmList == nil {
		return collectWindows()
	}
	o, pkgs, err := Collect(root, rpmList)
	apt := o.ID == "debian" || o.ID == "ubuntu"
	if _, ok := o.Ecosystem(); ok && !apt && rpmList == nil && root == "/" {
		out, e := exec.Command("rpm", "-qa", "--qf", RPMQueryFormat).Output()
		if e != nil {
			return o, nil, e
		}
		return Collect(root, bytes.NewReader(out))
	}
	return o, pkgs, err
}

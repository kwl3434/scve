package patch

// Test-only constructors for the external test package (patch_test): the
// backends with a fake host root, so the host's repository configuration can
// be written into a temporary directory instead of read from "/".

// NewAptAt is NewApt reading the host configuration below root.
func NewAptAt(run Runner, root string) PackageManager { return &apt{run: run, root: root} }

// NewDnfAt is NewDnf reading the host configuration below root.
func NewDnfAt(run Runner, yum bool, root string) PackageManager {
	return &dnf{run: run, yum: yum, root: root}
}

package inventory

import "golang.org/x/sys/windows/registry"

// ReadWindows reads the registry of this host.
func ReadWindows() (Windows, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return Windows{}, err
	}
	defer k.Close()
	var s Windows
	if s.Build, _, err = k.GetStringValue("CurrentBuild"); err != nil {
		return s, err
	}
	if s.Revision, _, err = k.GetIntegerValue("UBR"); err != nil {
		return s, err
	}
	s.Installation, _, _ = k.GetStringValue("InstallationType")
	s.Product, _, _ = k.GetStringValue("ProductName")
	s.Display, _, _ = k.GetStringValue("DisplayVersion")
	return s, nil
}

// WindowsID is the ID that Windows Setup gave this installation.
func WindowsID() (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "", err
	}
	defer k.Close()
	id, _, err := k.GetStringValue("MachineGuid")
	return id, err
}

package inventory

import "testing"

func TestWindowsReleases(t *testing.T) {
	for _, c := range []struct {
		w         Windows
		eco, name string
	}{
		{Windows{"20348", 5870, "Server", "Windows Server 2022 Standard", "21H2"}, "Windows:Server 2022", "Windows Server 2022 Standard 21H2"},
		{Windows{"26100", 1, "Server Core", "Windows Server 2025 Datacenter", "24H2"}, "Windows:Server 2025", "Windows Server 2025 Datacenter 24H2 (Server Core)"},
		{Windows{"14393", 1, "Server", "Windows Server 2016 Standard", ""}, "Windows:Server 2016", "Windows Server 2016 Standard"},
		// Windows 11 has the build of Windows Server 2025 and calls itself 10.
		{Windows{"26100", 1, "Client", "Windows 10 Pro", "24H2"}, "", "Windows 10 Pro 24H2"},
		{Windows{"99999", 1, "Server", "Windows Server 2099", ""}, "", "Windows Server 2099"},
	} {
		eco, ok := c.w.OS().Ecosystem()
		if !ok {
			eco = ""
		}
		if eco != c.eco || c.w.OS().PrettyName != c.name {
			t.Errorf("%+v: %q %q", c.w, eco, c.w.OS().PrettyName)
		}
	}
	if v := (Windows{Build: "20348", Revision: 5870}).Packages()[0].Version; v != "10.0.20348.5870" {
		t.Error(v)
	}
}

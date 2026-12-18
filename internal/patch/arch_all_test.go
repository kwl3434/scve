package patch

import "testing"

// Found on a real Ubuntu 24.04 host: madison lists nginx-common (Architecture:
// all) under the amd64 index, and the plan refused because the old version
// seemed unavailable for rollback.
func TestMadisonIndexArchMatchesArchAllPackage(t *testing.T) {
	offers := parseMadison([]byte("nginx-common | 1.24.0-2ubuntu7 | http://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n"))
	if len(offers) != 1 {
		t.Fatalf("offers %v", offers)
	}
	o := offers[0]
	if !offerArch(o.Arch, "all") {
		t.Fatalf("offer arch %q must match installed arch all", o.Arch)
	}
	if offerArch("arm64", "amd64") {
		t.Fatal("different real architectures must not match")
	}
}

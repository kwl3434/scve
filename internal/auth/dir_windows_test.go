package auth

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestPrivateDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "scve")
	elevated := windows.GetCurrentProcessToken().IsElevated()
	err := PrivateDir(dir)
	if !elevated {
		// Only an administrator may give a folder to Administrators.
		if err == nil {
			t.Error("a folder was given away without rights")
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := PrivateDir(dir); !errors.Is(err, ErrUnsafeDir) {
			t.Errorf("a folder of an ordinary user was accepted: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := TrustedOwner(dir); err != nil {
		t.Error(err)
	}
	if err := PrivateDir(dir); err != nil {
		t.Errorf("again: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if c, _, _ := sd.Control(); c&windows.SE_DACL_PROTECTED == 0 {
		t.Error("the folder inherits the rights of ordinary users")
	}
}

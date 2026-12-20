package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kwl3434/scve/internal/i18n"
	"golang.org/x/sys/windows"
)

func TestSigningKeyRejectsBroadWindowsACL(t *testing.T) {
	// Exercise the ACL check on a dummy file, never a real signing key.
	path := filepath.Join(t.TempDir(), SigningKeyFile)
	if err := os.WriteFile(path, []byte("dummy"), 0600); err != nil {
		t.Fatal(err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;" + u.User.Sid.String() + ")(A;;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := readSigningKey(path); err == nil || err.Error() != i18n.T(i18n.Lang(""), permissionHint) {
		t.Fatal("the key must be rejected for its permissions before decoding")
	}
}

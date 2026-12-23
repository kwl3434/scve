package auth

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrUnsafeDir means that someone other than an administrator could change
// what the agent, which runs as SYSTEM, reads from a folder.
var ErrUnsafeDir = errors.New("the folder must belong to Administrators or SYSTEM")

// Any user may create folders in ProgramData and then owns them. The folder
// of scve is created for administrators only, and an existing one is accepted
// only from them.
func PrivateDir(path string) error {
	sd, err := windows.SecurityDescriptorFromString("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	err = windows.CreateDirectory(name, &sa)
	if err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	if err := TrustedOwner(path); err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// TrustedOwner refuses links and what does not belong to Administrators,
// SYSTEM or the account that runs scve as an administrator.
func TrustedOwner(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return fmt.Errorf("%s: %w", path, ErrUnsafeDir)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.IsWellKnown(windows.WinLocalSystemSid) {
		return nil
	}
	// With user account control off, or for the built-in administrator, new
	// files can belong to the account itself.
	token := windows.GetCurrentProcessToken()
	if u, err := token.GetTokenUser(); err == nil && token.IsElevated() && owner.Equals(u.User.Sid) {
		return nil
	}
	return fmt.Errorf("%s: %w", path, ErrUnsafeDir)
}

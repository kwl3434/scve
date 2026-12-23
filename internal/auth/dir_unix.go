//go:build !windows

package auth

import "os"

// PrivateDir creates a folder for its owner only. An existing one is left as
// it is: /etc and /var/lib belong to root already.
func PrivateDir(path string) error { return os.MkdirAll(path, 0700) }

// TrustedOwner matters where any user can create folders next to those of
// the system.
func TrustedOwner(string) error { return nil }

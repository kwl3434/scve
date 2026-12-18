//go:build !windows

package auth

import "os"

// CreatePrivate creates a new file without exposing its contents to other users.
func CreatePrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
}

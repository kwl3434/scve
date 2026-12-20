//go:build !windows

package server

import "os"

const permissionHint = "server.signingPermissions"

func privateSigningKey(_ *os.File, mode os.FileMode) bool {
	return mode.Perm()&^0600 == 0
}

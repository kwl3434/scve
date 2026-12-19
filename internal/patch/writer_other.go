//go:build !linux

package patch

import (
	"os"
	"os/exec"
)

// Package transactions are Linux-only. Other platforms run fake backends.
func isolateWriter(*exec.Cmd)    {}
func checkRepoLock(string) error { return nil }

// ExecDNFWriter refuses before this on other platforms.
func replaceProcess(string, []string, []string) error { return os.ErrInvalid }

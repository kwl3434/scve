//go:build !linux

package patch

import "os/exec"

// Package transactions are Linux-only. Other platforms run fake backends.
func isolateWriter(*exec.Cmd)    {}
func checkRepoLock(string) error { return nil }

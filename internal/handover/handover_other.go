//go:build !linux

package handover

import "os"

// Current returns nil: only Linux services continue as a new version.
func Current() *Binary { return nil }

func (b *Binary) Exec(listener, state *os.File) error { return os.ErrInvalid }

func closeOnExec(int) {}

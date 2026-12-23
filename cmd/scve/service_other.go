//go:build !windows

package main

import (
	"context"
	"errors"
)

// The packages for Linux bring a systemd unit.
var errNoService = errors.New("services are installed on Windows only")

func isService() bool { return false }

func runService(run func(context.Context) error) error { return run(context.Background()) }

func installService() error { return errNoService }

func removeService() error { return errNoService }

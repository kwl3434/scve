package winhost

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// Shell is the path of Windows PowerShell; PATH is not trusted.
func Shell() (string, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe")
	_, err = os.Stat(p)
	return p, err
}

// Search asks the Windows Update Agent what it offers.
func Search(ctx context.Context) (Updates, error) {
	shell, err := Shell()
	if err != nil {
		return Updates{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, shell, PowerShell(searchScript)...).Output()
	if err != nil {
		if ctx.Err() != nil {
			return Updates{}, errors.New("the Windows Update Agent did not answer in 15 minutes")
		}
		return Updates{}, err
	}
	return ParseUpdates(out)
}

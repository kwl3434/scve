package winhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/patch"
)

// Local changes this host. It implements winpatch.Host.
type Local struct{}

func (Local) Build() (string, error) {
	w, err := inventory.ReadWindows()
	if err != nil {
		return "", err
	}
	return w.Packages()[0].Version, nil
}

// Boot is a counter that Windows raises with every start.
func (Local) Boot() (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`, registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()
	n, _, err := k.GetIntegerValue("BootId")
	return strconv.FormatUint(n, 10), err
}

func (Local) Search(ctx context.Context) (Updates, error) { return Search(ctx) }

func script(ctx context.Context, limit time.Duration, text string) error {
	shell, err := Shell()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	out, err := exec.CommandContext(ctx, shell, PowerShell(text)...).Output()
	if ctx.Err() != nil {
		return fmt.Errorf("no result after %s", limit)
	}
	var r struct{ Error string }
	if err != nil || json.Unmarshal(out, &r) != nil {
		return errors.New("Windows PowerShell gave no readable answer")
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	return nil
}

func (Local) Install(ctx context.Context, o Offer) error {
	text, err := installScript(o)
	if err != nil {
		return err
	}
	return script(ctx, 4*time.Hour, text)
}

func (Local) Remove(ctx context.Context, build string) error {
	text, err := removeScript(build)
	if err != nil {
		return err
	}
	return script(ctx, 2*time.Hour, text)
}

func (Local) Restart(ctx context.Context, reason string) error {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	// Planned: operating system, security fix.
	out, err := exec.CommandContext(ctx, filepath.Join(dir, "shutdown.exe"), "/r", "/t", "60", "/d", "p:2:18", "/c", reason).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Services answers the unit checks: a unit is the name of a Windows service.
type Services struct{}

var _ patch.Services = Services{}

func (Services) Active(_ context.Context, name string) (bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return false, err
	}
	defer s.Close()
	st, err := s.Query()
	return err == nil && st.State == svc.Running, err
}

var errNotUsed = errors.New("a restart of Windows restarts the services")

func (Services) NeedRestart(context.Context, []patch.Change) ([]string, error) {
	return nil, errNotUsed
}
func (Services) Restart(context.Context, string) error        { return errNotUsed }
func (Services) RebootRequired(context.Context) (bool, error) { return true, nil }

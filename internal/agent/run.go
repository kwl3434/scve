package agent

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/kwl3434/scve/internal/auth"
	"github.com/kwl3434/scve/internal/patch"
)

func Path() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "scve", "agent.json")
	}
	return "/etc/scve/agent.json"
}

func Save(path string, c Config) error {
	if !validServer(c.Server) || c.Token == "" {
		return os.ErrInvalid
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := auth.CreatePrivate(filepath.Join(dir, ".agent-"+cryptorand.Text()))
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(c)
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err != nil {
		return err
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}

func Load(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if json.Unmarshal(b, &c) != nil || !validServer(c.Server) || c.Token == "" {
		return Config{}, os.ErrInvalid
	}
	return c, nil
}

func Run(ctx context.Context, path string, once bool, interval time.Duration) error {
	if interval <= 0 || interval > 365*24*time.Hour {
		return os.ErrInvalid
	}
	lock, err := lockRun(path + ".lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	c, err := Load(path)
	if err != nil {
		return err
	}
	if runtime.GOOS == "linux" {
		if err := recoverHost(ctx, patch.DefaultStateDir); err != nil {
			return err
		}
	}
	client := HTTPClient(c.Fingerprint)
	defer client.CloseIdleConnections()
	for {
		p, err := Inventory(Collector{Root: "/"})
		if err != nil {
			return err
		}
		if err = Send(ctx, client, c, p); err != nil || once {
			return err
		}
		delay := interval - interval/10 + time.Duration(rand.Int64N(int64(interval/5)+1))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

// An inventory-only host may have neither patch journals nor a backend.
func recoverHost(ctx context.Context, dir string) error {
	cfg, err := patch.LoadLocalConfig(patch.LocalConfigPath)
	if err != nil {
		return err
	}
	eng := patch.HostEngine(dir, cfg, nil)
	return recoverBeforeInventory(ctx, eng)
}

func recoverBeforeInventory(ctx context.Context, eng *patch.Engine) error {
	txs, err := eng.Recover(ctx)
	if err != nil {
		return err
	}
	if patch.RecoveryCode(txs, nil) != 0 {
		return errors.New("patch recovery needs intervention")
	}
	return nil
}

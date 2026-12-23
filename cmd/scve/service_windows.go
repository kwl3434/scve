package main

import (
	"context"
	"errors"
	"log"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "scve-agent"

func isService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type service struct {
	run  func(context.Context) error
	code uint32
}

// Execute runs the agent until Windows asks it to stop. An error ends the
// service with a failure, so that Windows starts it again.
func (s *service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: accepts}
	for {
		select {
		case err := <-done:
			if err != nil {
				log.Printf("scve agent: %v", err)
				return true, 1
			}
			return false, 0
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

type eventWriter struct{ log *eventlog.Log }

func (w eventWriter) Write(b []byte) (int, error) { return len(b), w.log.Info(1, string(b)) }

// runService connects the agent to the service manager and the event log.
func runService(run func(context.Context) error) error {
	if l, err := eventlog.Open(serviceName); err == nil {
		defer l.Close()
		log.SetFlags(0)
		log.SetOutput(eventWriter{l})
	}
	return svc.Run(serviceName, &service{run: run})
}

// installService registers the agent, starts it with Windows and starts it
// again when it fails.
func installService() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err == nil {
		defer s.Close()
		c, err := s.Config()
		if err != nil {
			return err
		}
		c.BinaryPathName = windows.EscapeArg(exe) + " agent run"
		if err := s.UpdateConfig(c); err != nil {
			return err
		}
	} else {
		s, err = m.CreateService(serviceName, exe, mgr.Config{StartType: mgr.StartAutomatic, DelayedAutoStart: true,
			DisplayName: "scve agent", Description: "Reports missing security updates to the scve manager."}, "agent", "run")
		if err != nil {
			return err
		}
		defer s.Close()
	}
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 30 * time.Second}}, 86400); err != nil {
		return err
	}
	if err := eventlog.InstallAsEventCreate(serviceName, eventlog.Info|eventlog.Warning|eventlog.Error); err != nil {
		// It exists after an earlier installation.
		l, e := eventlog.Open(serviceName)
		if e != nil {
			return err
		}
		l.Close()
	}
	if err := stopService(s); err != nil {
		return err
	}
	return s.Start()
}

func stopService(s *mgr.Service) error {
	st, err := s.Control(svc.Stop)
	if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return nil
	}
	if err != nil {
		return err
	}
	for range 60 {
		if st.State == svc.Stopped {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	return errors.New("the service does not stop")
}

func removeService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := stopService(s); err != nil {
		return err
	}
	if err := s.Delete(); err != nil {
		return err
	}
	eventlog.Remove(serviceName)
	return nil
}

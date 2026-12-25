package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/handover"
	"github.com/kwl3434/scve/internal/i18n"
	"github.com/kwl3434/scve/internal/server"
	"golang.org/x/term"
)

func manager(cmd string, args []string) int {
	if len(args) > 0 && (cmd == "agent" || args[0] == "init-admin") {
		cmd += " " + args[0]
		args = args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o options
	fs.StringVar(&o.lang, "lang", "", "")
	var listen, cert, key, public, base, token, group, pin string
	var kubeconfig, kubeContext string
	var imageFrom []string
	var once, allowPatch bool
	var interval time.Duration
	if strings.HasPrefix(cmd, "serve") {
		fs.StringVar(&o.data, "data", os.Getenv("SCVE_DATA"), "")
	}
	switch cmd {
	case "serve":
		fs.StringVar(&listen, "listen", ":8443", "")
		fs.StringVar(&cert, "tls-cert", "", "")
		fs.StringVar(&key, "tls-key", "", "")
		fs.StringVar(&public, "public-url", "", "")
	case "agent enroll":
		fs.StringVar(&base, "server", "", "")
		fs.StringVar(&token, "token", "", "")
		fs.StringVar(&pin, "fingerprint", "", "")
		fs.StringVar(&group, "group", "", "")
		fs.BoolVar(&allowPatch, "allow-patch", false, "")
	case "agent run":
		fs.DurationVar(&interval, "interval", 6*time.Hour, "")
		fs.BoolVar(&once, "once", false, "")
	case "agent kubernetes":
		fs.StringVar(&kubeconfig, "kubeconfig", "", "")
		fs.StringVar(&kubeContext, "context", "", "")
	case "agent allow-deploy":
		fs.Func("image-from", "", repeat(&imageFrom))
		// The switch may come first: allow-deploy on --image-from registry.corp
		if len(args) > 0 && (args[0] == "on" || args[0] == "off") {
			args = append(slices.Clone(args[1:]), args[0])
		}
	case "serve init-admin", "agent status", "agent allow-patch", "agent allow-restart", "agent install-service", "agent remove-service":
	default:
		fmt.Fprintln(os.Stderr, i18n.T(i18n.Lang(""), "usage"))
		return 2
	}
	err := fs.Parse(args)
	o.lang = i18n.Lang(o.lang)
	var switchOn bool
	if cmd == "agent kubernetes" {
		if fs.NArg() == 1 && fs.Arg(0) == "off" {
			if kubeconfig != "" || kubeContext != "" {
				err = os.ErrInvalid
			}
		} else if fs.NArg() != 0 || kubeconfig == "" {
			err = os.ErrInvalid
		}
	} else if cmd == "agent allow-patch" || cmd == "agent allow-restart" || cmd == "agent allow-deploy" {
		// scve agent allow-patch on|off
		if fs.NArg() != 1 || fs.Arg(0) != "on" && (fs.Arg(0) != "off" || len(imageFrom) > 0) {
			err = os.ErrInvalid
		}
		switchOn = fs.Arg(0) == "on"
	} else if fs.NArg() != 0 {
		err = os.ErrInvalid
	}
	if err != nil || cmd == "agent enroll" && (base == "" || token == "") || cmd == "agent run" && interval <= 0 {
		fmt.Fprintln(os.Stderr, o.t("usage"))
		return 2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	failed := func(k string) int { fmt.Fprintln(os.Stderr, o.t(k)); return 3 }
	path := agent.Path()
	switch cmd {
	case "agent status":
		c, e := agent.Load(path)
		if e != nil {
			return failed("agentMissing")
		}
		fmt.Println(o.t("registered", c.Server))
		return 0
	case "agent enroll":
		if allowPatch && runtime.GOOS != "windows" && os.Geteuid() != 0 {
			return failed("patch.notRoot")
		}
		c, e := agent.Enroll(ctx, agent.HTTPClient(pin), base, token, group)
		if e != nil {
			return failed("enrollFailed")
		}
		c.AllowPatch = allowPatch
		if agent.Save(path, c) != nil {
			return failed("saveFailed")
		}
		fmt.Println(o.t("registered", c.Server))
		if allowPatch {
			fmt.Println(o.t("agent.allowPatchOn"))
		}
		return 0
	case "agent kubernetes", "agent allow-deploy":
		if runtime.GOOS != "linux" {
			return failed("agent.kubeLinux")
		}
		if os.Geteuid() != 0 {
			return failed("patch.notRoot")
		}
		if _, e := agent.Load(path); e != nil {
			return failed("agentMissing")
		}
		if cmd == "agent allow-deploy" {
			switch e := agent.SetAllowDeploy(path, switchOn, imageFrom...); {
			case errors.Is(e, agent.ErrKubeconfig):
				return failed("agent.kubeMissing")
			case errors.Is(e, agent.ErrImageSource):
				return failed("agent.imageSource")
			case e != nil:
				return failed("saveFailed")
			}
			if switchOn {
				fmt.Println(o.t("agent.allowDeployOn"))
				if c, e := agent.Load(path); e == nil && c.ImageSources != "" {
					fmt.Println(o.t("agent.imagesFrom", strings.ReplaceAll(c.ImageSources, " ", ", ")))
				} else {
					fmt.Println(o.t("agent.imagesSame"))
				}
			} else {
				fmt.Println(o.t("agent.allowDeployOff"))
			}
			return 0
		}
		n, e := agent.ConfigureKubernetes(ctx, path, kubeconfig, kubeContext)
		switch {
		case errors.Is(e, agent.ErrKubeconfig):
			return failed("agent.kubeUnsafe")
		case errors.Is(e, agent.ErrWorkloads):
			return failed("agent.kubeFailed")
		case e != nil:
			return failed("saveFailed")
		case kubeconfig == "":
			fmt.Println(o.t("agent.kubeOff"))
		default:
			fmt.Println(o.t("agent.kubeOn", n))
		}
		return 0
	case "agent allow-patch":
		// Only root may enable host changes (the local file is the only switch).
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			return failed("patch.notRoot")
		}
		if _, e := agent.Load(path); e != nil {
			return failed("agentMissing")
		}
		if agent.SetAllowPatch(path, switchOn) != nil {
			return failed("saveFailed")
		}
		if switchOn {
			fmt.Println(o.t("agent.allowPatchOn"))
		} else {
			fmt.Println(o.t("agent.allowPatchOff"))
		}
		return 0
	case "agent allow-restart":
		if runtime.GOOS != "windows" {
			return failed("restartWindows")
		}
		if _, e := agent.Load(path); e != nil {
			return failed("agentMissing")
		}
		if agent.SetAllowRestart(path, switchOn) != nil {
			return failed("saveFailed")
		}
		if switchOn {
			fmt.Println(o.t("agent.allowRestartOn"))
		} else {
			fmt.Println(o.t("agent.allowRestartOff"))
		}
		return 0
	case "agent install-service", "agent remove-service":
		if runtime.GOOS != "windows" {
			return failed("serviceWindows")
		}
		do, done := installService, "serviceInstalled"
		if cmd == "agent remove-service" {
			do, done = removeService, "serviceRemoved"
		} else if _, e := agent.Load(path); e != nil {
			return failed("agentMissing")
		}
		if e := do(); e != nil {
			fmt.Fprintln(os.Stderr, o.t("serviceFailed", e))
			return 3
		}
		fmt.Println(o.t(done))
		return 0
	case "agent run":
		if isService() {
			if runService(func(ctx context.Context) error { return agent.Run(ctx, path, once, interval) }) != nil {
				return 3
			}
			return 0
		}
		if agent.Run(ctx, path, once, interval) != nil && ctx.Err() == nil {
			return failed("runFailed")
		}
		return 0
	}
	if o.data == "" {
		o.data = defaultDir()
	}
	if o.data == "" {
		return failed("dataHint")
	}
	// The hint says what to do, the error before it what happened.
	stopped := func(k string, e error) int { fmt.Fprintln(os.Stderr, e); return failed(k) }
	if e := actAsOwner(o.data); e != nil {
		return stopped("dataHint", e)
	}
	if cmd == "serve init-admin" {
		exists, e := server.HasUsers(o.data)
		if e != nil {
			return stopped("dataHint", e)
		}
		if exists {
			return failed("adminExists")
		}
		fmt.Fprint(os.Stderr, o.t("adminName"))
		name, e := bufio.NewReader(os.Stdin).ReadString('\n')
		if e != nil {
			fmt.Fprintln(os.Stderr)
			return failed("adminTerminal")
		}
		name = strings.TrimSpace(name)
		if !server.ValidUserName(name) {
			return failed("adminBadName")
		}
		fmt.Fprint(os.Stderr, o.t("adminPassword"))
		pw, e := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		defer clear(pw)
		if e != nil {
			return failed("adminTerminal")
		}
		switch e = server.InitAdmin(o.data, name, string(pw)); {
		case errors.Is(e, server.ErrEmptyPassword):
			return failed("adminNoPassword")
		case errors.Is(e, server.ErrAdminExists):
			return failed("adminExists")
		case e != nil:
			return stopped("dataHint", e)
		}
		fmt.Println(o.t("adminReady"))
		return 0
	}
	s, e := server.New(server.Config{DataDir: o.data, PublicURL: public})
	if e != nil {
		return stopped("dataHint", e)
	}
	defer s.Close()
	pair, fp, e := s.Certificate(cert, key)
	if e != nil {
		return stopped("tlsFailed", e)
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute, IdleTimeout: 2 * time.Minute, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}}
	if f := handover.State(); f != nil {
		if err := s.LoadSessions(f); err != nil {
			log.Printf("scve server: sign-ins of the previous version are lost: %v", err)
		}
		f.Close()
	}
	ln, e := handover.Listen(listen)
	if e != nil {
		return stopped("serveFailed", e)
	}
	fmt.Println(o.t("fingerprint", fp))
	go func() { <-ctx.Done(); srv.Close() }()
	upgraded := make(chan error, 1)
	if bin := handover.Current(); bin != nil {
		go func() {
			for !bin.Replaced(ctx) {
				select {
				case <-ctx.Done():
					return
				case <-time.After(10 * time.Second):
				}
			}
			err := continueAs(bin, s, srv, ln)
			log.Printf("scve server: cannot continue as the new version: %v", err)
			upgraded <- err
		}()
	}
	if err := srv.ServeTLS(ln, "", ""); err != http.ErrServerClosed {
		return stopped("serveFailed", err)
	}
	if ctx.Err() == nil {
		<-upgraded
		return failed("serveFailed") // systemd starts the new version
	}
	return 0
}

// continueAs hands the open socket and the sign-ins to the newly installed
// version. Connections that arrive meanwhile wait in the socket's queue. It
// returns only on failure.
func continueAs(bin *handover.Binary, s *server.Server, srv *http.Server, ln net.Listener) error {
	log.Print("scve server: continuing as the newly installed version")
	tcp, ok := ln.(*net.TCPListener)
	if !ok {
		return os.ErrInvalid
	}
	socket, err := tcp.File() // stays open when srv closes ln
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if srv.Shutdown(ctx) != nil {
		srv.Close()
	}
	state, err := s.SaveSessions()
	if err != nil {
		log.Printf("scve server: sign-ins are lost: %v", err)
	}
	if err := s.Close(); err != nil {
		return err
	}
	return bin.Exec(socket, state)
}

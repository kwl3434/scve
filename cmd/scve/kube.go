package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/i18n"
	"github.com/kwl3434/scve/internal/kube"
)

// kubeDir belongs to the person who runs kubectl, not to the host.
func kubeDir() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "scve", "kube"), err
}

// kubeMain runs scve k8s redeploy | undo | list.
func kubeMain(args []string) int {
	var o options
	usage := func() int {
		fmt.Fprintln(os.Stderr, i18n.T(i18n.Lang(o.lang), "usage"))
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet("k8s", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.lang, "lang", "", "")
	fs.BoolVar(&o.json, "json", false, "")
	var r kube.Request
	var plan, yes bool
	what := ""
	switch cmd {
	case "redeploy":
		fs.StringVar(&r.Context, "context", "", "")
		fs.StringVar(&r.Namespace, "namespace", "", "")
		fs.StringVar(&r.Namespace, "n", "", "")
		fs.StringVar(&r.Container, "container", "", "")
		fs.StringVar(&r.Image, "image", "", "")
		fs.DurationVar(&r.Timeout, "timeout", 10*time.Minute, "")
		fs.DurationVar(&r.Soak, "soak", 5*time.Minute, "")
		fs.BoolVar(&plan, "plan", false, "")
		fs.BoolVar(&yes, "yes", false, "")
		fs.BoolVar(&r.Repair, "repair", false, "")
	case "undo":
		fs.BoolVar(&yes, "yes", false, "")
	case "list":
	default:
		return usage()
	}
	if cmd != "list" {
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return usage()
		}
		what, args = args[0], args[1:]
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 || r.Soak < 0 || r.Timeout < 0 {
		return usage()
	}
	o.lang = i18n.Lang(o.lang)
	dir, err := kubeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, o.t("dataHint"))
		return exitError
	}
	e := &kube.Engine{Kubectl: kube.Run, Dir: dir}
	if !o.json {
		e.Log = func(ev kube.Event) {
			line := ev.Time.Local().Format("15:04:05") + "  " + o.t("kube.state."+ev.State)
			if ev.Key != "" {
				line += ": " + o.kubeText(ev.Key, ev.Params)
			}
			fmt.Println(line)
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	show := func(v any) {
		b, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(b))
	}
	refused := func(err error) int {
		var p *kube.Problem
		if errors.As(err, &p) {
			fmt.Fprintln(os.Stderr, o.kubeText(p.Key, p.Params))
			return 3
		}
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(os.Stderr, o.t("kube.unknown", what))
			return 3
		}
		fmt.Fprintln(os.Stderr, err)
		return exitError
	}
	ask := func() bool {
		if yes {
			return true
		}
		fmt.Print(o.t("kube.confirm"))
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		return strings.EqualFold(strings.TrimSpace(line), "y") || strings.EqualFold(strings.TrimSpace(line), "yes")
	}
	finish := func(tx *kube.Tx, err error) int {
		if err != nil {
			return refused(err)
		}
		if o.json {
			show(tx)
		} else {
			for _, n := range tx.Notes {
				fmt.Println(o.kubeText(n, []string{tx.Restore}))
			}
			// Before a repair there was no image worth going back to.
			if tx.State == kube.StateDone && !slices.Contains(tx.Notes, kube.NoteRepair) {
				fmt.Println(o.t("kube.undoHint", tx.ID))
			}
		}
		switch tx.State {
		case kube.StateDone:
			return 0
		case kube.StateRolledBack:
			if cmd == "undo" {
				return 0
			}
			return 4
		case kube.StateRefused:
			return 3
		}
		return 5
	}

	switch cmd {
	case "list":
		list, err := e.List()
		if err != nil {
			return refused(err)
		}
		if o.json {
			if list == nil {
				list = []kube.Tx{}
			}
			show(list)
			return 0
		}
		for _, tx := range list {
			fmt.Printf("%s  %s  %s/%s %s  %s → %s\n", tx.ID, o.t("kube.state."+tx.State), tx.Request.Kind, tx.Request.Name, tx.Request.Namespace, tx.Before, tx.After)
		}
		return 0
	case "undo":
		if !ask() {
			return 3
		}
		return finish(e.Undo(ctx, what))
	}
	var ok bool
	if r.Kind, r.Name, ok = kube.ParseWorkload(what); !ok {
		return usage()
	}
	tx, err := e.Plan(ctx, r)
	if err != nil {
		return refused(err)
	}
	if o.json && plan {
		show(tx)
		return 0
	}
	if !o.json {
		fmt.Println(o.t("kube.plan", r.Kind, r.Name, tx.Request.Namespace, tx.Request.Container, tx.Before, tx.After, tx.Restore))
		for _, n := range tx.Notes {
			fmt.Println(o.kubeText(n, []string{tx.Restore}))
		}
	}
	if plan {
		return 0
	}
	if !ask() {
		return 3
	}
	return finish(e.Deploy(ctx, r))
}

// kubeText fills in the parameters of a message, as many as it has.
func (o options) kubeText(key string, params []string) string {
	args := make([]any, len(params))
	for i, p := range params {
		args[i] = p
	}
	for n := range args {
		if text := o.t(key, args[:n]...); !strings.Contains(text, "%!") {
			return text
		}
	}
	return o.t(key, args...)
}

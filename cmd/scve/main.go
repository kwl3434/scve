package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/i18n"
	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/library"
	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/vulndb"
)

func main() { os.Exit(run(os.Args[1:])) }

type options struct {
	lang, root, data, rpm, sbom, out string
	json, offline                    bool
	libraries, containers            bool
	suffixes, ecosystems             []string
}

func (o options) t(key string, args ...any) string { return i18n.T(o.lang, key, args...) }

func repeat(dst *[]string) func(string) error {
	return func(s string) error {
		if s == "" {
			return os.ErrInvalid
		}
		*dst = append(*dst, s)
		return nil
	}
}

func run(args []string) int {
	var o options
	usage := func() int {
		fmt.Fprintln(os.Stderr, i18n.T(i18n.Lang(o.lang), "usage"))
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	command, args := args[0], args[1:]
	if command == patch.DNFWriterCommand {
		// Success replaces this process, preserving the service exit code.
		err := patch.ExecDNFWriter(args)
		lang := i18n.Lang("")
		fmt.Fprintln(os.Stderr, i18n.T(lang, "patch.error", patch.ErrorText(lang, err)))
		return exitError
	}
	if command == "serve" || command == "agent" {
		return manager(command, args)
	}
	if command == "fix" || command == "rollback" || command == "tx" {
		return patchMain(command, args)
	}
	if command == "k8s" {
		return kubeMain(args)
	}
	if command == "db" {
		if len(args) == 0 {
			return usage()
		}
		command, args = "db "+args[0], args[1:]
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.lang, "lang", "", "")
	if command != "version" {
		fs.StringVar(&o.data, "data", os.Getenv("SCVE_DATA"), "")
	}
	if command == "scan" || command == "doctor" {
		fs.StringVar(&o.root, "root", "/", "")
	}
	var source string
	switch command {
	case "scan":
		fs.StringVar(&o.rpm, "rpm-list", "", "")
		fs.StringVar(&o.sbom, "sbom", "", "")
		fs.StringVar(&o.out, "out", "", "")
		fs.BoolVar(&o.json, "json", false, "")
		fs.Func("internal-suffix", "", repeat(&o.suffixes))
		fs.BoolVar(&o.libraries, "libraries", false, "")
		fs.BoolVar(&o.containers, "containers", false, "")
	case "doctor":
		fs.BoolVar(&o.offline, "offline", false, "")
	case "db update":
		fs.Func("ecosystem", "", repeat(&o.ecosystems))
		fs.BoolVar(&o.libraries, "libraries", false, "")
		fs.BoolVar(&o.containers, "containers", false, "")
	case "db import":
		fs.Func("ecosystem", "", repeat(&o.ecosystems))
		fs.BoolVar(&o.libraries, "libraries", false, "")
		fs.BoolVar(&o.containers, "containers", false, "")
		if len(args) == 0 || args[0] == "" || args[0][0] == '-' {
			return usage()
		}
		source, args = args[0], args[1:]
	case "db status", "version":
	default:
		return usage()
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 || o.sbom != "" && (o.rpm != "" || o.libraries) ||
		o.containers && command == "scan" && (o.sbom != "" || o.rpm != "" || o.root != "/") {
		return usage()
	}
	o.lang = i18n.Lang(o.lang)
	if command == "version" {
		fmt.Println("scve", agent.Version())
		return 0
	}
	if o.data == "" {
		o.data = defaultDir()
	}
	if o.data == "" {
		fmt.Fprintln(os.Stderr, o.t("dataHint"))
		return 3
	}
	store := vulndb.Store{Dir: o.data}
	var failure string
	switch command {
	case "scan":
		failure = o.scan(store)
	case "doctor":
		return o.doctor(store)
	case "db import", "db update":
		if len(o.ecosystems) == 0 {
			info, _, _ := inventory.CollectHost("/", nil)
			eco, ok := info.Ecosystem()
			if !ok {
				failure = "ecoHint"
				break
			}
			o.ecosystems = []string{eco}
		}
		if o.containers {
			found, err := containerEcosystems()
			if err != nil {
				failure = "containerError"
				break
			}
			o.ecosystems = append(o.ecosystems, found...)
		}
		if o.libraries {
			o.ecosystems = append(o.ecosystems, library.Ecosystems...)
		}
		if command == "db import" {
			// Open it first: the owner of the data may not read the folder
			// where the administrator put the file.
			src, err := os.Open(source)
			if err == nil {
				err = actAsOwner(o.data)
			}
			if err == nil {
				err = store.ImportFile(src, o.ecosystems)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				failure = "importError"
			}
			break
		}
		if err := actAsOwner(o.data); err != nil {
			fmt.Fprintln(os.Stderr, err)
			failure = "updateError"
			break
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if err := store.Update(ctx, &http.Client{Timeout: 15 * time.Minute}, o.ecosystems); err != nil {
			fmt.Fprintln(os.Stderr, err)
			failure = "updateError"
		}
	case "db status":
		meta, err := store.Status()
		if err != nil || len(meta.Files) == 0 {
			failure = "dbHint"
			break
		}
		fmt.Println(o.t("status"))
		for _, name := range slices.Sorted(maps.Keys(meta.Files)) {
			f := meta.Files[name]
			fmt.Println(name, f.FetchedAt.UTC().Format(time.RFC3339), f.Size, f.SHA256)
		}
	}
	if failure != "" {
		fmt.Fprintln(os.Stderr, o.t(failure))
		return 3
	}
	if command == "db update" || command == "db import" {
		fmt.Println(o.t("saved", o.data))
	}
	return 0
}

func defaultDir() string {
	if writable("/var/lib/scve") {
		return "/var/lib/scve"
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(config, "scve")
}

// Probe the nearest existing parent without creating a data directory during a scan.
func writable(dir string) bool {
	for {
		_, err := os.Lstat(dir)
		if !os.IsNotExist(err) {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
	f, err := os.CreateTemp(dir, ".scve-check-*")
	if err != nil {
		return false
	}
	err = f.Close()
	return os.Remove(f.Name()) == nil && err == nil
}

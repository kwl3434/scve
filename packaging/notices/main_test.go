package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A new or updated dependency needs its licence in every download.
func TestNoticesAreCurrent(t *testing.T) {
	root := filepath.Join("..", "..")
	data, err := os.ReadFile(filepath.Join(root, output))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	want, err := goNotices(root)
	if err != nil {
		t.Fatal(err)
	}
	rest, ok := strings.CutPrefix(text, want)
	if !ok {
		t.Fatalf("%s does not fit the Go modules: run go run ./packaging/notices", output)
	}

	// The npm packages are not installed where the Go tests run, so this
	// compares names and versions only.
	web, err := webComponents(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(web) == 0 {
		t.Fatal("no web packages found")
	}
	var titles, got []string
	for _, c := range web {
		titles = append(titles, title(c))
	}
	line := strings.Repeat("=", 78)
	parts := strings.Split(rest, "\n"+line+"\n")
	for i := 1; i < len(parts); i += 2 {
		got = append(got, parts[i])
		if i+1 >= len(parts) || !strings.Contains(parts[i+1], "Copyright") {
			t.Errorf("%s: no licence text", parts[i])
		}
	}
	if strings.Join(got, "\n") != strings.Join(titles, "\n") {
		t.Errorf("web packages in %s: %q, want %q: run go run ./packaging/notices", output, got, titles)
	}
}

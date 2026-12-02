package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteThenCheck(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cloudtrail")
	var stderr bytes.Buffer
	if code := run([]string{"-out", dir}, &stderr); code != 0 || !strings.Contains(stderr.String(), "fixtures ok") {
		t.Fatalf("-out: code %d, stderr %q", code, stderr.String())
	}
	records, _ := filepath.Glob(filepath.Join(dir, "*.expected.json"))
	all, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(records) == 0 || len(all) != 2*len(records) {
		t.Fatalf("want a sidecar per record, got %d sidecars of %d files", len(records), len(all))
	}
	stderr.Reset()
	if code := run([]string{"-check", dir}, &stderr); code != 0 {
		t.Fatalf("-check of a fresh write: code %d, stderr %q", code, stderr.String())
	}

	// A changed record fails the check and names the file.
	f := strings.TrimSuffix(records[0], ".expected.json") + ".json"
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := run([]string{"-check", dir}, &stderr); code != 1 || !strings.Contains(stderr.String(), filepath.Base(f)) {
		t.Fatalf("-check of a changed file: code %d, stderr %q", code, stderr.String())
	}
}

func TestCheckMissingDir(t *testing.T) {
	var stderr bytes.Buffer
	if code := run([]string{"-check", filepath.Join(t.TempDir(), "none")}, &stderr); code != 1 || !strings.HasPrefix(stderr.String(), "export-fixtures: ") {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
}

func TestWriteFailure(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := run([]string{"-out", file}, &stderr); code != 1 || !strings.Contains(stderr.String(), "export-fixtures:") {
		t.Fatalf("writing into a file path: code %d, stderr %q", code, stderr.String())
	}
}

func TestArgumentErrors(t *testing.T) {
	for _, args := range [][]string{nil, {"-out", "a", "-check", "b"}} {
		var stderr bytes.Buffer
		if code := run(args, &stderr); code != 2 || !strings.Contains(stderr.String(), "give exactly one of -out DIR or -check DIR") {
			t.Errorf("%v: code %d, stderr %q", args, code, stderr.String())
		}
	}
	var stderr bytes.Buffer
	if code := run([]string{"-bogus"}, &stderr); code != 2 || !strings.Contains(stderr.String(), "-check") {
		t.Errorf("bad flag: code %d, stderr %q", code, stderr.String())
	}
	stderr.Reset()
	if code := run([]string{"-h"}, &stderr); code != 0 || !strings.Contains(stderr.String(), "-out") {
		t.Errorf("-h: code %d, stderr %q", code, stderr.String())
	}
}

func TestMainExitsWithRunCode(t *testing.T) {
	oldArgs, oldErr, oldExit := os.Args, os.Stderr, exit
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	code := -1
	os.Args, os.Stderr = []string{"export-fixtures"}, devnull
	exit = func(c int) { code = c }
	defer func() { os.Args, os.Stderr, exit = oldArgs, oldErr, oldExit; _ = devnull.Close() }()
	main()
	if code != 2 {
		t.Fatalf("main without arguments exited %d, want 2", code)
	}
}

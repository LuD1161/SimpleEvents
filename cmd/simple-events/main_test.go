package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/version"
)

func TestRealMainVersion(t *testing.T) {
	t.Setenv("SIMPLE_EVENTS_NO_UPDATE_CHECK", "1")
	var out, errOut bytes.Buffer
	if code := realMain([]string{"--version"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), version.String()) {
		t.Fatalf("--version: code %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
}

// The binary registers every source: the scenario list names scenarios of each.
func TestRealMainRegistersSources(t *testing.T) {
	t.Setenv("SIMPLE_EVENTS_NO_UPDATE_CHECK", "1")
	var out, errOut bytes.Buffer
	if code := realMain([]string{"scenarios"}, &out, &errOut); code != 0 {
		t.Fatalf("scenarios: code %d, stderr %q", code, errOut.String())
	}
	for _, kind := range []string{"aws.cloudtrail", "gcp.audit", "okta.system_log", "github.audit", "google.workspace"} {
		if !strings.Contains(out.String(), kind) {
			t.Errorf("scenario list does not mention %s", kind)
		}
	}
}

func TestRealMainUnknownCommand(t *testing.T) {
	t.Setenv("SIMPLE_EVENTS_NO_UPDATE_CHECK", "1")
	var out, errOut bytes.Buffer
	if code := realMain([]string{"no-such-command"}, &out, &errOut); code == 0 || !strings.Contains(errOut.String(), "no-such-command") {
		t.Fatalf("code %d, stderr %q", code, errOut.String())
	}
}

func TestMainExitsWithRealMainCode(t *testing.T) {
	t.Setenv("SIMPLE_EVENTS_NO_UPDATE_CHECK", "1")
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	oldArgs, oldOut, oldErr, oldExit := os.Args, os.Stdout, os.Stderr, exit
	code := -1
	os.Args, os.Stdout, os.Stderr = []string{"simple-events", "no-such-command"}, devnull, devnull
	exit = func(c int) { code = c }
	defer func() { os.Args, os.Stdout, os.Stderr, exit = oldArgs, oldOut, oldErr, oldExit; _ = devnull.Close() }()
	main()
	if code <= 0 {
		t.Fatalf("main with an unknown command exited %d", code)
	}
}

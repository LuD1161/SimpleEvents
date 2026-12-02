package main

import (
	"os"
	"strings"
	"testing"
)

// runMain runs main with args and returns its exit code and what it wrote to stdout and stderr.
func runMain(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	out, err := os.Create(dir + "/stdout")
	if err != nil {
		t.Fatal(err)
	}
	errf, err := os.Create(dir + "/stderr")
	if err != nil {
		t.Fatal(err)
	}
	oldArgs, oldOut, oldErr, oldExit := os.Args, os.Stdout, os.Stderr, exit
	code := -1
	os.Args, os.Stdout, os.Stderr = append([]string{"corpus-tools"}, args...), out, errf
	exit = func(c int) { code = c }
	defer func() { os.Args, os.Stdout, os.Stderr, exit = oldArgs, oldOut, oldErr, oldExit }()
	main()
	_ = out.Close()
	_ = errf.Close()
	o, _ := os.ReadFile(dir + "/stdout")
	e, _ := os.ReadFile(dir + "/stderr")
	return code, string(o), string(e)
}

func TestMainPassesArgsAndExitCode(t *testing.T) {
	code, out, _ := runMain(t, "help")
	if code != 0 || !strings.Contains(out, "shapes") || !strings.Contains(out, "flaws-stats") {
		t.Fatalf("help: code %d, stdout %q", code, out)
	}
	code, out, _ = runMain(t)
	if code != 2 || !strings.Contains(out, "shapes") {
		t.Fatalf("no command: code %d, stdout %q", code, out)
	}
	code, _, errOut := runMain(t, "no-such-command")
	if code != 2 || !strings.Contains(errOut, `unknown command "no-such-command"`) {
		t.Fatalf("unknown command: code %d, stderr %q", code, errOut)
	}
}

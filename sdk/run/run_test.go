package run_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/run"
	_ "github.com/LuD1161/SimpleEvents/sources/all"
)

func TestRunMain(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run.Main(context.Background(), []string{"generate", "-n", "5", "--seed", "1", "--scenarios", "none", "--duplicates", "0", "--end", "2026-11-01T00:00:00Z"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if n := strings.Count(out.String(), "\n"); n != 5 {
		t.Fatalf("want 5 records, got %d", n)
	}
	if code := run.Main(context.Background(), []string{"nosuchcommand"}, &out, &errb); code != 2 {
		t.Fatalf("unknown command: exit %d, want 2", code)
	}
}

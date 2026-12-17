package accuracy

// Shared plumbing: the Go binary, command recording and the results document.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

const (
	// Windows of generated data are anchored so every run of this harness sees the same events.
	evalEnd  = "2026-11-01T00:00:00Z"
	evalSeed = "1"
)

// harness holds what every check needs.
type harness struct {
	root    string // repository root
	work    string // scratch directory (removed after the run)
	goBin   string
	cmds    []string // every command run, with the scratch directory shown as $WORK
	results map[string]any
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{root: root, work: t.TempDir(), results: map[string]any{}}
	h.goBin = filepath.Join(h.work, "simple-events")
	if out, err := h.run(root, nil, "go", "build", "-o", h.goBin, "./cmd/simple-events"); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return h
}

// run executes a command, records it, and returns stdout. A non-zero exit is returned as *exec.ExitError.
func (h *harness) run(dir string, stdout *os.File, name string, args ...string) ([]byte, error) {
	h.cmds = append(h.cmds, h.show(dir, name, args))
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	var out, errb bytes.Buffer
	if stdout != nil {
		cmd.Stdout = stdout
	} else {
		cmd.Stdout = &out
	}
	cmd.Stderr = &errb
	err := cmd.Run()
	if err != nil && stdout == nil {
		out.Write(errb.Bytes())
	}
	return out.Bytes(), err
}

func (h *harness) show(dir, name string, args []string) string {
	s := name + " " + strings.Join(args, " ")
	s = strings.ReplaceAll(s, h.work, "$WORK")
	s = strings.ReplaceAll(s, h.root, "$REPO")
	if dir != h.root {
		s = "(cd " + strings.ReplaceAll(strings.ReplaceAll(dir, h.root, "$REPO"), h.work, "$WORK") + ") " + s
	}
	return s
}

func (h *harness) goCLI(args ...string) ([]byte, error) {
	return h.run(h.root, nil, h.goBin, args...)
}

// gen is one generated data set: events and the labels written next to them (one per event plus label-only NoEvent
// lines; join on event_id).
type gen struct {
	Events [][]byte
	Labels []map[string]any
	Raw    []byte // labels file bytes
}

// generate runs `generate` with the given extra flags and reads both files back.
func (h *harness) generate(tag string, flags ...string) (*gen, error) {
	ev := filepath.Join(h.work, tag+".events.jsonl")
	lb := filepath.Join(h.work, tag+".labels.jsonl")
	args := append([]string{"generate", "--scenarios", "all", "-q", "--end", evalEnd, "--seed", evalSeed, "-o", ev, "--labels", lb}, flags...)
	out, err := h.goCLI(args...)
	if err != nil {
		return nil, fmt.Errorf("generate %s: %w\n%s", tag, err, out)
	}
	g := &gen{}
	if g.Events, err = readLines(ev, true); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(lb)
	if err != nil {
		return nil, err
	}
	g.Raw = raw
	ls, err := readLines(lb, false)
	if err != nil {
		return nil, err
	}
	for i, l := range ls {
		var m map[string]any
		if err := json.Unmarshal(l, &m); err != nil {
			return nil, fmt.Errorf("%s line %d: %w", lb, i+1, err)
		}
		g.Labels = append(g.Labels, m)
	}
	return g, nil
}

// readLines reads a JSONL file. With keepBlank, blank lines are kept (an event file may hold blank poison lines).
func readLines(path string, keepBlank bool) ([][]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out [][]byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		if t := bytes.TrimSpace(sc.Bytes()); len(t) > 0 || keepBlank {
			out = append(out, append([]byte(nil), t...))
		}
	}
	return out, sc.Err()
}

func writeLines(path string, rows []any) error {
	var b bytes.Buffer
	for _, r := range rows {
		j, err := json.Marshal(r)
		if err != nil {
			return err
		}
		b.Write(j)
		b.WriteByte('\n')
	}
	return os.WriteFile(path, b.Bytes(), 0o644)
}

// machine records where the numbers came from.
func (h *harness) machine() map[string]any {
	sh := func(name string, args ...string) string {
		out, err := exec.Command(name, args...).Output()
		if err != nil {
			return "unknown"
		}
		return strings.TrimSpace(string(out))
	}
	cpu := "unknown"
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "model name") {
				if _, v, ok := strings.Cut(l, ":"); ok {
					cpu = strings.TrimSpace(v)
				}
				break
			}
		}
	}
	dirty := sh("git", "-C", h.root, "status", "--porcelain", "--", ".", ":!eval/results") != ""
	return map[string]any{
		"commit":        sh("git", "-C", h.root, "rev-parse", "HEAD"),
		"tree_dirty":    dirty,
		"go_version":    runtime.Version(),
		"uname":         sh("uname", "-srm"),
		"cpu_model":     cpu,
		"cpus":          runtime.NumCPU(),
		"generated_at":  time.Now().UTC().Format(time.RFC3339),
		"seed":          evalSeed,
		"window_end":    evalEnd,
		"eval_version":  1,
		"env_gate":      "SIMPLE_EVENTS_EVAL=1",
		"results_files": []string{"eval/results/accuracy.json", "eval/results/accuracy.md"},
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

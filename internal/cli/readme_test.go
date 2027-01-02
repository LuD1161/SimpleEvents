package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// quickstartMarker precedes each fenced block of the README quick start that this test runs.
const quickstartMarker = "<!-- quickstart:"

// standInJQ is the README's stand-in predictor. The test builds the same file in Go (see standIn), so it needs no
// jq; if the README's command changes, this constant and standIn must change with it.
const standInJQ = `jq -c 'select(.event_id != null and .duplicate != true) | {event_id, detections}' truth.jsonl > pred.jsonl`

// quickstartClocks are the wall clocks the README quick start runs at: a weekday, a Saturday (the time of day a
// window ending "now" once opened on a quiet weekend and left a planned gcp sequence out), a Sunday and the first
// of a month. Every generate line pins --end, so each clock must give the same bytes.
var quickstartClocks = []struct{ name, now string }{
	{"weekday", "2026-12-09T15:00:00Z"},
	{"saturday", "2027-01-02T00:40:52Z"},
	{"sunday", "2027-01-03T09:00:00Z"},
	{"first of month", "2027-02-01T00:00:00Z"},
}

// TestReadmeQuickStart runs the README quick start as written: the default mix and scenario sizes must keep
// planting scenarios at the README's -n, and the stand-in predictions must pass the README's gate. Each generate
// line must pin --end, so the quick start gives the same bytes on any day ("same --seed, same bytes"); the test
// runs it at several wall clocks and compares what each generate line wrote.
func TestReadmeQuickStart(t *testing.T) {
	cmds := quickstartCommands(t, filepath.Join("..", "..", "README.md"))
	readme, _ := os.ReadFile(filepath.Join("..", "..", "README.md"))
	for _, line := range cmds {
		if strings.HasPrefix(line, "simple-events generate ") && !strings.Contains(line, " --end ") {
			t.Fatalf("README quick start generate line has no --end, so its output changes with the day it runs: %s", line)
		}
	}
	first := map[string]string{} // generate line -> what it wrote at the first clock
	for _, clock := range quickstartClocks {
		now, err := time.Parse(time.RFC3339, clock.now)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(clock.name, func(t *testing.T) { runQuickstart(t, cmds, readme, now, first) })
	}
}

// runQuickstart runs the quick start commands once with the wall clock at now. first holds, per generate line,
// the stdout and labels of the first clock's run; a later clock must write the same.
func runQuickstart(t *testing.T, cmds []string, readme []byte, now time.Time, first map[string]string) {
	dir := t.TempDir()
	ran := map[string]bool{}
	for _, line := range cmds {
		if line == standInJQ {
			standIn(t, filepath.Join(dir, "truth.jsonl"), filepath.Join(dir, "pred.jsonl"))
			ran["jq"] = true
			continue
		}
		fields := strings.Fields(line)
		if fields[0] != "simple-events" || strings.ContainsAny(line, `'"|`) {
			t.Fatalf("README quick start has a command this test cannot run; teach readme_test.go about it: %s", line)
		}
		var args []string
		redirect := ""
		for i := 1; i < len(fields); i++ {
			switch f := fields[i]; {
			case f == ">" && i+1 < len(fields):
				redirect = filepath.Join(dir, fields[i+1])
				i++
			case strings.HasSuffix(f, ".jsonl"):
				args = append(args, filepath.Join(dir, f))
			default:
				args = append(args, f)
			}
		}
		r := runAt(now, args...) // exactly as written: no --scenarios added
		if r.code != 0 || strings.Contains(r.err, "FAIL:") {
			t.Fatalf("README quick start fails: %s\nexit %d\n%s", line, r.code, r.err)
		}
		if redirect != "" {
			if err := os.WriteFile(redirect, []byte(r.out), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		switch args[0] {
		case "generate":
			got := r.out
			if i := slices.Index(args, "--labels"); i >= 0 && i+1 < len(args) {
				labels, err := os.ReadFile(args[i+1])
				if err != nil {
					t.Fatal(err)
				}
				got += "\x00" + string(labels)
			}
			if want, ok := first[line]; !ok {
				first[line] = got
			} else if got != want {
				t.Errorf("README quick start writes different bytes at %s: %s", now.Format(time.RFC3339), line)
			}
			// The README says every planted event fits, so there must be no warning about planting fewer (or none).
			if strings.Contains(r.err, "warning:") || strings.Contains(r.err, "planted no scenarios") {
				t.Fatalf("README quick start plants fewer scenarios than it promises: %s\n%s", line, r.err)
			}
			if !strings.Contains(line, "--scenarios") {
				if !strings.Contains(r.err, "no attack scenarios planted") {
					t.Errorf("README quick start run without --scenarios planted something: %s\n%s", line, r.err)
				}
				break
			}
			m := regexp.MustCompile(`from (\d+) scenarios`).FindStringSubmatch(r.err)
			if m == nil {
				t.Fatalf("generate planted no scenarios: %s", r.err)
			}
			// The summary line the README shows must name the same number of scenarios.
			if !bytes.Contains(readme, []byte(fmt.Sprintf(" from %s scenarios", m[1]))) {
				t.Errorf("README quick start shows no summary with %s scenarios for: %s", m[1], line)
			}
			if want := fmt.Sprintf("each of the %s scenarios", m[1]); strings.Contains(line, "--scenarios all") && !bytes.Contains(readme, []byte(want)) {
				t.Errorf("README quick start must say %q: --scenarios all plants %s scenarios", want, m[1])
			}
		case "score":
			if !strings.Contains(line, "--fail-under") {
				t.Errorf("README score command has no --fail-under gate to check: %s", line)
			}
			// The stand-in is a perfect detector, so every "(must be 0)" line in the report must read 0.
			for _, m := range regexp.MustCompile(`(?m)^(.*?):\s+(\d+)\s+\(must be 0\)`).FindAllStringSubmatch(r.out, -1) {
				if m[2] != "0" {
					t.Errorf("README quick start report shows %s: %s (must be 0)", strings.TrimSpace(m[1]), m[2])
				}
			}
		}
		ran[args[0]] = true
	}
	for _, want := range []string{"generate", "jq", "score"} {
		if !ran[want] {
			t.Errorf("README quick start has no %s step under a %q marker", want, quickstartMarker)
		}
	}
}

// runAt runs the command line exactly as given, with the wall clock at now.
func runAt(now time.Time, args ...string) result {
	var out, errb bytes.Buffer
	env := &Env{Ctx: context.Background(), Registry: core.Default, Stdout: &out, Stderr: &errb, Now: func() time.Time { return now }}
	code := Main(env, args)
	return result{out.String(), errb.String(), code}
}

// quickstartCommands returns the command lines of every fenced block that directly follows a quickstart marker.
func quickstartCommands(t *testing.T, path string) []string {
	t.Helper()
	var cmds []string
	// A quick start block mixes commands with comments (#) and trimmed output: only the lines that start with a
	// command run; "simple-events: ..." summary lines and anything else are output.
	for _, b := range readmeBlocks(t, path, quickstartMarker) {
		for _, line := range b.cmds {
			if strings.HasPrefix(line, "simple-events ") || line == standInJQ {
				cmds = append(cmds, line)
			}
		}
	}
	if len(cmds) == 0 {
		t.Fatalf("%s has no fenced block after a %q marker", path, quickstartMarker)
	}
	return cmds
}

// readmeBlock is one fenced command block that follows a marker, and the lines of the "output" block after it.
type readmeBlock struct {
	cmds, want []string
}

// readmeBlocks returns the fenced blocks that directly follow a line starting with marker. A block whose marker
// line ends in "output -->" holds expected output and attaches to the command block before it.
func readmeBlocks(t *testing.T, path, marker string) []readmeBlock {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var blocks []readmeBlock
	var cur *[]string
	marked, output, in := false, false, false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		switch {
		case in && line == "```":
			in = false
		case in:
			if output {
				if line != "" {
					*cur = append(*cur, line)
				}
			} else if line != "" && !strings.HasPrefix(line, "#") {
				*cur = append(*cur, line)
			}
		case strings.HasPrefix(line, marker):
			marked, output = true, strings.HasSuffix(line, "output -->")
		case marked && strings.HasPrefix(line, "```"):
			in, marked = true, false
			if output {
				if len(blocks) == 0 {
					t.Fatalf("%s: an output block under %q follows no command block", path, marker)
				}
				cur = &blocks[len(blocks)-1].want
			} else {
				blocks = append(blocks, readmeBlock{})
				cur = &blocks[len(blocks)-1].cmds
			}
		case line != "":
			marked = false
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return blocks
}

// standIn writes what standInJQ writes: one {event_id, detections} row per truth row with a non-null event_id,
// in file order, re-deliveries left out, and detections null when the row has none.
func standIn(t *testing.T, truth, out string) {
	t.Helper()
	raw, err := os.ReadFile(truth)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	for _, ln := range lines(string(raw)) {
		var row struct {
			EventID    json.RawMessage `json:"event_id"`
			Detections json.RawMessage `json:"detections"`
			Duplicate  bool            `json:"duplicate"`
		}
		if err := json.Unmarshal([]byte(ln), &row); err != nil {
			t.Fatal(err)
		}
		if len(row.EventID) == 0 || string(row.EventID) == "null" || row.Duplicate {
			continue
		}
		if len(row.Detections) == 0 {
			row.Detections = json.RawMessage("null")
		}
		fmt.Fprintf(&b, `{"event_id":%s,"detections":%s}`+"\n", row.EventID, row.Detections)
	}
	if err := os.WriteFile(out, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// firstIncidentMarker precedes each block of the README's "Your first incident" walkthrough and of the MFA example in
// docs/scoring.md, "Scoring by incident or by event".
const firstIncidentMarker = "<!-- first-incident:"

// TestReadmeFirstIncident runs the README walkthrough and the docs/scoring.md MFA example with the real jq and checks that every line the README shows
// as output is printed by the commands above it, so the example cannot drift from what the tool does.
func TestReadmeFirstIncident(t *testing.T) {
	jq, err := exec.LookPath("jq")
	if err != nil {
		t.Skip("jq is not installed; the README walkthrough uses it")
	}
	var blocks []readmeBlock
	for _, name := range []string{"README.md", filepath.Join("docs", "scoring.md")} {
		bs := readmeBlocks(t, filepath.Join("..", "..", name), firstIncidentMarker)
		if len(bs) == 0 {
			t.Fatalf("%s has no block under a %q marker", name, firstIncidentMarker)
		}
		blocks = append(blocks, bs...)
	}
	dir := t.TempDir()
	for _, b := range blocks {
		var out strings.Builder
		for _, line := range b.cmds {
			fields := strings.Fields(line)
			switch fields[0] {
			case "jq":
				cmd := exec.Command("sh", "-c", jq+line[len("jq"):])
				cmd.Dir = dir
				var stderr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &out, &stderr
				if err := cmd.Run(); err != nil {
					t.Fatalf("README walkthrough fails: %s\n%v\n%s", line, err, stderr.String())
				}
			case "simple-events":
				if strings.ContainsAny(line, `'"|`) {
					t.Fatalf("README walkthrough has a command this test cannot run: %s", line)
				}
				var args []string
				redirect := ""
				for i := 1; i < len(fields); i++ {
					switch f := fields[i]; {
					case f == ">" && i+1 < len(fields):
						redirect = filepath.Join(dir, fields[i+1])
						i++
					case strings.HasSuffix(f, ".jsonl"):
						args = append(args, filepath.Join(dir, f))
					default:
						args = append(args, f)
					}
				}
				r := run(t, args...)
				if r.code != 0 || strings.Contains(r.err, "FAIL:") {
					t.Fatalf("README walkthrough fails: %s\nexit %d\n%s", line, r.code, r.err)
				}
				if redirect != "" {
					if err := os.WriteFile(redirect, []byte(r.out), 0o644); err != nil {
						t.Fatal(err)
					}
				} else {
					out.WriteString(r.out)
				}
			default:
				t.Fatalf("README walkthrough has a command this test cannot run: %s", line)
			}
		}
		got := map[string]bool{}
		for _, ln := range strings.Split(out.String(), "\n") {
			got[strings.Join(strings.Fields(ln), " ")] = true
		}
		for _, w := range b.want {
			if !got[strings.Join(strings.Fields(w), " ")] {
				t.Errorf("README walkthrough shows output the commands no longer print:\n  %s\ncommands: %q\nactual output:\n%s", w, b.cmds, out.String())
			}
		}
	}
}

// siemMarker precedes the example rule mapping in docs/scoring.md, "From your SIEM to `score`".
const siemMarker = "<!-- siem-example:"

// siemRule is a stand-in SIEM rule set: it names the rule that fires on a record, or "". Besides the three rules
// of the README mapping it has one GitHub and one Workspace rule, so the id rule of every source is exercised.
func siemRule(r map[string]any) string {
	switch {
	case r["eventName"] == "StopLogging" || r["eventName"] == "DeleteTrail":
		return "CloudTrail logging stopped"
	case r["eventType"] == "user.mfa.factor.reset_all":
		return "Okta MFA factors reset"
	case r["action"] == "protected_branch.destroy":
		return "GitHub branch protection removed"
	case r["kind"] == "admin#reports#activity":
		evs, _ := r["events"].([]any)
		for _, e := range evs {
			if m, _ := e.(map[string]any); m["name"] == "login_success" {
				return "Workspace sign-in"
			}
		}
	}
	if pp, ok := r["protoPayload"].(map[string]any); ok && pp["methodName"] == "google.logging.v2.ConfigServiceV2.DeleteSink" {
		return "GCP log sink deleted"
	}
	return ""
}

// TestReadmeSIEMExample runs docs/examples/alerts_to_predictions.py, as docs/scoring.md shows it, on alert exports in
// each format the README documents (Splunk JSON and CSV with _raw, an Elasticsearch search response with
// kibana.alert.rule.name), built from a generated night by siemRule. Every export must give the same predictions,
// every id must be in the truth, and score must find every planted event of the five rules.
func TestReadmeSIEMExample(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed; the README SIEM example uses it")
	}
	root := filepath.Join("..", "..")
	doc := filepath.Join(root, "docs", "scoring.md")
	readme, err := os.ReadFile(doc)
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs(filepath.Join(root, "docs", "examples", "alerts_to_predictions.py"))
	if err != nil {
		t.Fatal(err)
	}
	const cmdLine = "python3 docs/examples/alerts_to_predictions.py --mapping mapping.json alerts.json > pred.jsonl"
	if !bytes.Contains(readme, []byte(cmdLine)) {
		t.Fatalf("docs/scoring.md no longer shows %q; update this test with it", cmdLine)
	}
	// The README's mapping, as written, plus the two extra rules of siemRule.
	blocks := readmeBlocks(t, doc, siemMarker)
	if len(blocks) != 1 {
		t.Fatalf("docs/scoring.md has %d blocks under a %q marker, want 1 (the mapping)", len(blocks), siemMarker)
	}
	mapping := map[string][]string{}
	if err := json.Unmarshal([]byte(strings.Join(blocks[0].cmds, "\n")), &mapping); err != nil {
		t.Fatalf("README mapping is not a JSON object of lists: %v", err)
	}
	mapping["GitHub branch protection removed"] = []string{"github_protected_branch_destroyed"}
	mapping["Workspace sign-in"] = []string{"workspace_suspicious_login"}

	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	truth := filepath.Join(dir, "truth.jsonl")
	r := run(t, "generate", "-n", "3000", "--seed", "1", "--end", "2026-11-01T00:00:00Z", "--duplicates", "0.01",
		"--sources", "aws=0.5,gcp=0.25,okta=0.25,github=0.1,workspace=0.1", "--labels", truth)
	if r.code != 0 {
		t.Fatalf("generate: exit %d\n%s", r.code, r.err)
	}
	mb, _ := json.Marshal(mapping)
	mapPath := write("mapping.json", mb)

	var splunkJSON, elastic bytes.Buffer
	var splunkCSV strings.Builder
	cw := csv.NewWriter(&splunkCSV)
	_ = cw.Write([]string{"rule", "_raw"})
	var hits []map[string]any
	for _, ln := range lines(r.out) {
		var rec map[string]any
		if json.Unmarshal([]byte(ln), &rec) != nil {
			continue // not a JSON object: a SIEM could not parse it either
		}
		rule := siemRule(rec)
		if rule == "" {
			continue
		}
		b, _ := json.Marshal(map[string]any{"preview": false, "offset": 0, "result": map[string]any{"rule": rule, "_raw": ln}})
		splunkJSON.Write(append(b, '\n'))
		_ = cw.Write([]string{rule, ln})
		rec["kibana.alert.rule.name"] = rule
		hits = append(hits, map[string]any{"_index": ".internal.alerts-security.alerts-default-000001", "_source": rec})
	}
	cw.Flush()
	b, _ := json.Marshal(map[string]any{"hits": map[string]any{"hits": hits}})
	elastic.Write(b)

	want := ""
	for _, ex := range []struct{ name, data string }{
		{"splunk.json", splunkJSON.String()}, {"splunk.csv", splunkCSV.String()}, {"elastic.json", elastic.String()},
	} {
		cmd := exec.Command(py, "-I", script, "--mapping", mapPath, write(ex.name, []byte(ex.data)))
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("%s: alerts_to_predictions.py: %v\n%s", ex.name, err, stderr.String())
		}
		if strings.Contains(stderr.String(), "warning:") {
			t.Errorf("%s: unexpected warning:\n%s", ex.name, stderr.String())
		}
		if want == "" {
			want = stdout.String()
		} else if stdout.String() != want {
			t.Errorf("%s gives other predictions than splunk.json", ex.name)
		}
	}
	if want == "" {
		t.Fatal("the stand-in rules fired on nothing")
	}
	pred := write("pred.jsonl", []byte(want))
	args := []string{"score", "--truth", truth, "--predictions", pred, "--fail-over", "unknown_predictions=0", "--fail-over", "repeated_prediction_rows=0"}
	for _, ids := range mapping {
		for _, id := range ids {
			args = append(args, "--fail-under", "detection_recall."+id+"=1")
		}
	}
	if s := run(t, args...); s.code != 0 || strings.Contains(s.err, "FAIL:") {
		t.Fatalf("score of the script's predictions fails: exit %d\n%s\n%s", s.code, s.out, s.err)
	}
}

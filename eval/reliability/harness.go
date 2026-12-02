//go:build ignore

// Reliability harness for simple-events . Run it through eval/reliability/run.sh.
//
// It is excluded from `go build ./...` and `go test ./...` on purpose: the soak runs generate millions of events.
// Sources are discovered from `generate --help`, so a newly registered source is covered with no change here.
// Everything it measures is local; nothing is sent anywhere (HTTP tests use a listener on 127.0.0.1).
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	bin     string
	work    string
	outDir  string
	quick   bool
	endTime = "2026-11-01T00:00:00Z"
)

// Check is one pass/fail result with the evidence behind it.
type Check struct {
	Name     string         `json:"name"`
	Pass     bool           `json:"pass"`
	Detail   string         `json:"detail,omitempty"`
	Commands []string       `json:"commands,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
}

var checks []Check

func record(c Check) {
	checks = append(checks, c)
	st := "PASS"
	if !c.Pass {
		st = "FAIL"
	}
	fmt.Fprintf(os.Stderr, "[%s] %s %s\n", st, c.Name, c.Detail)
}

type runResult struct {
	Cmd      string
	Stdout   []byte
	Stderr   string
	Code     int
	Wall     float64
	MaxRSSMB float64
}

// run executes the binary and returns wall time and the child's peak RSS: the VmHWM high-water mark read from
// /proc/PID/status every 5 ms (what /usr/bin/time -v reports as "Maximum resident set size"). ru_maxrss from wait4
// is not used: a forked child inherits the parent's RSS on Linux, which would taint the figure.
func run(stdout bool, args ...string) runResult {
	cmd := exec.Command(bin, args...)
	var so, se bytes.Buffer
	if stdout {
		cmd.Stdout = &so
	}
	cmd.Stderr = &se
	t0 := time.Now()
	var hwm float64
	err := cmd.Start()
	if err == nil {
		stop, fin := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(fin)
			for {
				if v := vmHWM(cmd.Process.Pid); v > hwm {
					hwm = v
				}
				select {
				case <-stop:
					return
				case <-time.After(5 * time.Millisecond):
				}
			}
		}()
		err = cmd.Wait()
		close(stop)
		<-fin
	}
	r := runResult{Cmd: "simple-events " + strings.Join(args, " "), Stdout: so.Bytes(), Stderr: se.String(), Wall: time.Since(t0).Seconds()}
	if cmd.ProcessState != nil {
		r.Code = cmd.ProcessState.ExitCode()
		r.MaxRSSMB = hwm
	}
	if err != nil && cmd.ProcessState == nil {
		r.Code = -1
		r.Stderr += err.Error()
	}
	return r
}

func crashed(s string) bool {
	return strings.Contains(s, "panic:") || strings.Contains(s, "goroutine ") || strings.Contains(s, "fatal error:")
}

func sha(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "missing"
	}
	defer f.Close()
	h := sha256.New()
	_, _ = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil))
}

func fileEq(a, b string) bool { return sha(a) == sha(b) && sha(a) != "missing" }

func p(name string) string { return filepath.Join(work, name) }

// scrub replaces the temporary directory in recorded commands and error messages with WORK, so the committed
// results never carry a local path (and with it a user or host name).
func scrub(b []byte) []byte { return bytes.ReplaceAll(b, []byte(work), []byte("WORK")) }

// ---------- discovery ----------

type mix struct{ Name, Arg string } // Arg "" means the default mix

// sourcesFlagText returns the --sources entry of `generate --help` as one line: help wraps descriptions to the
// terminal width, so a list such as "Available: aws, gcp, ..." can span lines.
func sourcesFlagText(help string) string {
	var b []string
	in := false
	for _, line := range strings.Split(help, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "--sources"):
			in = true
		case in && (t == "" || strings.HasPrefix(t, "-")):
			return strings.Join(b, " ")
		}
		if in {
			b = append(b, t)
		}
	}
	return strings.Join(b, " ")
}

func discover() (sources []string, defMix string, hasFlag map[string]bool) {
	r := run(true, "generate", "--help")
	help := string(r.Stdout) + r.Stderr
	hasFlag = map[string]bool{}
	for _, f := range []string{"--poison", "--profile", "--rate", "--telemetry", "--labels", "--no-events"} {
		hasFlag[f] = strings.Contains(help, f)
	}
	// Only the --sources flag's own entry, joined into one line: other flags mention --sources in their text
	// (--scenarios ends in "(default none)", the scenario default, not the source mix).
	for _, line := range []string{sourcesFlagText(help)} {
		if m := regexp.MustCompile(`Available: ([a-z0-9_.,\- ]+?)\.`).FindStringSubmatch(line); m != nil {
			for _, s := range strings.Split(m[1], ",") {
				sources = append(sources, strings.TrimSpace(s))
			}
		}
		if m := regexp.MustCompile(`\(default ([^)]+)\)\s*$`).FindStringSubmatch(line); m != nil {
			defMix = m[1]
		}
	}
	if m := configMix(); m != "" {
		defMix = m
	}
	sort.Strings(sources)
	return
}

// configMix reads the default source mix from the mix block of `config default` (what generate uses when
// --sources is not given), as name=weight pairs in file order, leaving out opt-in sources (weight 0). It returns ""
// when the binary has no such command or block; discover then keeps the value from generate --help.
func configMix() string {
	r := run(true, "config", "default")
	if r.Code != 0 {
		return ""
	}
	var parts []string
	in := false
	for _, line := range strings.Split(string(r.Stdout), "\n") {
		if strings.HasPrefix(line, "mix:") {
			in = true
			continue
		}
		if !in {
			continue
		}
		if t := strings.TrimSpace(line); t == "" || t[0] == '#' {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			break
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		name, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		w, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		if err != nil || w <= 0 {
			continue
		}
		parts = append(parts, strings.TrimSpace(name)+"="+strconv.FormatFloat(w, 'g', -1, 64))
	}
	return strings.Join(parts, ",")
}

func mixes(sources []string) []mix {
	out := []mix{{"default", ""}}
	for _, s := range sources {
		out = append(out, mix{s, s + "=1"})
	}
	if len(sources) > 1 {
		var parts []string
		for _, s := range sources {
			parts = append(parts, s+"=1")
		}
		out = append(out, mix{"all", strings.Join(parts, ",")})
	}
	return out
}

func genArgs(m mix, n int, seed int, profile string, extra ...string) []string {
	a := []string{"generate", "--scenarios", "all", "-q", "-n", strconv.Itoa(n), "--seed", strconv.Itoa(seed), "--end", endTime}
	if m.Arg != "" {
		a = append(a, "--sources", m.Arg)
	}
	if profile != "" && profile != "steady" {
		a = append(a, "--profile", profile)
	}
	return append(a, extra...)
}

// ---------- determinism ----------

func determinism(ms []mix, hasPoison bool) {
	n := 20000
	if quick {
		n = 3000
	}
	profiles := []string{"steady", "spiky", "outage"}
	if hasPoison {
		profiles = append(profiles, "steady+poison0.02")
	}
	cells, failed := 0, 0
	var failures []string
	seedDiff := true
	var cmds []string
	for _, m := range ms {
		for _, prof := range profiles {
			hashes := map[int]string{}
			for seed := 1; seed <= 3; seed++ {
				var ref string
				// three runs without telemetry, three with: all six must be byte-identical (events and labels).
				for i := 0; i < 6; i++ {
					tel := i >= 3
					pf, extra := prof, []string{}
					if strings.HasPrefix(prof, "steady+poison") {
						pf, extra = "steady", []string{"--poison", "0.02"}
					}
					ev, lb := p(fmt.Sprintf("d%d.jsonl", i)), p(fmt.Sprintf("d%d.labels", i))
					extra = append(extra, "-o", ev, "--labels", lb)
					if tel {
						extra = append(extra, "--telemetry", p("d.tel.json"))
					}
					args := genArgs(m, n, seed, pf, extra...)
					r := run(false, args...)
					if i == 0 && seed == 1 {
						cmds = append(cmds, r.Cmd)
					}
					cells++
					if r.Code != 0 || crashed(r.Stderr) {
						failed++
						failures = append(failures, fmt.Sprintf("%s/%s seed %d run %d exit %d: %s", m.Name, prof, seed, i, r.Code, firstLine(r.Stderr)))
						continue
					}
					h := sha(ev) + "/" + sha(lb)
					if i == 0 {
						ref = h
						hashes[seed] = h
					} else if h != ref {
						failed++
						failures = append(failures, fmt.Sprintf("%s/%s seed %d run %d (telemetry=%v) differs from run 0", m.Name, prof, seed, i, tel))
					}
				}
			}
			if hashes[1] == hashes[2] || hashes[1] == hashes[3] || hashes[2] == hashes[3] {
				seedDiff = false
				failures = append(failures, fmt.Sprintf("%s/%s: different seeds gave identical output", m.Name, prof))
			}
		}
	}
	record(Check{Name: "determinism", Pass: failed == 0 && seedDiff, Commands: firstN(cmds, 6),
		Detail: fmt.Sprintf("%d mixes x %d profiles x 3 seeds x (3 runs without + 3 with --telemetry), %d events each, fixed --end; %d runs, %d mismatches; different seeds differ: %v", len(ms), len(profiles), n, cells, failed, seedDiff),
		Data:   map[string]any{"runs": cells, "mismatches": failed, "failures": failures, "seeds_differ": seedDiff, "events_per_run": n}})
}

// ---------- validation of an output pair ----------

type validation struct {
	Events, Labels, InvalidJSON, Dups, Late, Poison, UniqueGood int
	PoisonByClass                                               map[string]int
	Problems                                                    []string
}

func openMaybeGz(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		return struct {
			io.Reader
			io.Closer
		}{zr, f}, nil
	}
	return f, nil
}

// validate reads events and labels in lock step. Every non-poison line must be valid JSON; a poison line must be
// valid JSON unless its class is truncated_json (the only class that is meant to break parsing).
func validate(events, labels string) validation {
	v := validation{PoisonByClass: map[string]int{}}
	er, err := openMaybeGz(events)
	if err != nil {
		v.Problems = append(v.Problems, err.Error())
		return v
	}
	defer er.Close()
	lr, err := openMaybeGz(labels)
	if err != nil {
		v.Problems = append(v.Problems, err.Error())
		return v
	}
	defer lr.Close()
	eb, lb := bufio.NewReaderSize(er, 1<<20), bufio.NewReaderSize(lr, 1<<20)
	for {
		el, e1 := eb.ReadBytes('\n')
		ll, e2 := lb.ReadBytes('\n')
		if len(el) == 0 && len(ll) == 0 {
			break
		}
		if len(el) > 0 {
			v.Events++
		}
		if len(ll) > 0 {
			v.Labels++
		}
		if len(el) == 0 || len(ll) == 0 {
			continue
		}
		var lab struct {
			EventID       *string `json:"event_id"`
			Duplicate     bool    `json:"duplicate"`
			DeliveredLate bool    `json:"delivered_late"`
			Poison        string  `json:"poison"`
			DerivedFrom   string  `json:"derived_from"`
		}
		if err := json.Unmarshal(ll, &lab); err != nil {
			v.Problems = append(v.Problems, fmt.Sprintf("label %d is not JSON: %v", v.Labels, err))
			continue
		}
		valid := json.Valid(bytes.TrimSpace(el))
		switch {
		case lab.Poison != "":
			v.Poison++
			v.PoisonByClass[lab.Poison]++
			if lab.Poison == "truncated_json" && valid {
				v.Problems = append(v.Problems, fmt.Sprintf("line %d labelled truncated_json parses as JSON", v.Events))
			}
			if lab.Poison != "truncated_json" && !valid {
				v.Problems = append(v.Problems, fmt.Sprintf("line %d labelled %s is not valid JSON", v.Events, lab.Poison))
			}
			if lab.DerivedFrom == "" {
				v.Problems = append(v.Problems, fmt.Sprintf("poison label %d (%s) has no derived_from", v.Labels, lab.Poison))
			}
		default:
			if !valid {
				v.InvalidJSON++
			}
			if lab.Duplicate {
				v.Dups++
			} else if lab.EventID != nil {
				v.UniqueGood++
			}
			if lab.DeliveredLate {
				v.Late++
			}
		}
		if e1 != nil && e1 != io.EOF || e2 != nil && e2 != io.EOF {
			break
		}
	}
	if v.Events != v.Labels {
		v.Problems = append(v.Problems, fmt.Sprintf("events %d != labels %d", v.Events, v.Labels))
	}
	if v.InvalidJSON > 0 {
		v.Problems = append(v.Problems, fmt.Sprintf("%d non-poison lines are not valid JSON", v.InvalidJSON))
	}
	return v
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// rateOK: observed fraction within 5 binomial standard deviations of the flag (plus a 2% relative floor).
func rateOK(obs, n int, flag float64) (bool, float64) {
	if n == 0 {
		return false, 0
	}
	got := float64(obs) / float64(n)
	sd := math.Sqrt(flag * (1 - flag) / float64(n))
	return math.Abs(got-flag) <= math.Max(5*sd, 0.02*flag), got
}

// ---------- soak ----------

func soak(ms []mix, hasPoison bool) {
	n := 1000000
	if quick {
		n = 50000
	}
	var cmds []string
	var rows []map[string]any
	allPass := true
	for _, m := range ms {
		for _, prof := range []string{"spiky", "outage"} {
			ev, lb := p("soak.jsonl.gz"), p("soak.labels")
			args := genArgs(m, n, 1, prof, "-o", ev, "--labels", lb, "--telemetry", p("soak.tel.json"))
			r := run(false, args...)
			cmds = append(cmds, r.Cmd)
			v := validate(ev, lb)
			dupOK, dupRate := rateOK(v.Dups, v.UniqueGood, 0.001)
			lateOK, lateRate := rateOK(v.Late, v.UniqueGood, 0.01)
			pass := r.Code == 0 && !crashed(r.Stderr) && len(v.Problems) == 0 && v.Events == v.Labels && v.Events >= n && dupOK && lateOK
			st, _ := os.Stat(ev)
			size := int64(0)
			if st != nil {
				size = st.Size()
			}
			row := map[string]any{"mix": m.Name, "profile": prof, "requested": n, "events": v.Events, "labels": v.Labels, "unique": v.UniqueGood,
				"duplicates": v.Dups, "duplicate_rate": dupRate, "late": v.Late, "late_rate": lateRate, "invalid_json_lines": v.InvalidJSON,
				"wall_s": round(r.Wall), "events_per_s": round(float64(v.Events) / r.Wall), "peak_rss_mb": round(r.MaxRSSMB), "gz_bytes": size,
				"pass": pass, "problems": v.Problems, "dup_in_tolerance": dupOK, "late_in_tolerance": lateOK}
			rows = append(rows, row)
			allPass = allPass && pass
			fmt.Fprintf(os.Stderr, "  soak %s/%s: %d ev, %.1fs, rss %.0fMB, dup %.5f late %.5f pass=%v\n", m.Name, prof, v.Events, r.Wall, r.MaxRSSMB, dupRate, lateRate, pass)
			_ = os.Remove(ev)
			_ = os.Remove(lb)
		}
	}
	record(Check{Name: "soak", Pass: allPass, Commands: firstN(cmds, 4), Data: map[string]any{"rows": rows},
		Detail: fmt.Sprintf("%d events per run, %d runs (profiles spiky, outage; gzip output); every line valid JSON, events == labels, duplicate and late rates within 5 sigma of --duplicates 0.001 / --late 0.01", n, len(rows))})
}

func round(f float64) float64 { return math.Round(f*100) / 100 }

// backfillBytesPerEvent bounds backfill memory growth. Backfill sorts its baseline timestamps up front, so it
// holds one float64 per baseline event by design (internal/engine/engine.go); with slice growth that is about
// 16-24 bytes per event. 64 bytes per event leaves room for the GC and fails on anything that keeps records.
const backfillBytesPerEvent = 64

// streamRate takes the --rate code path at a rate above what the generator sustains with gzip and labels (about
// 20k events/s on the reference machine), so a stream run takes about as long as a backfill of the same count.
const streamRate = "200000"

// memory: peak RSS at growing counts, writing gzip to disk. Two checks with different contracts:
//   - memory_backfill: steady, spiky and outage backfill grow by at most backfillBytesPerEvent per added event;
//   - memory_stream_flat: --rate streams must stay flat (the engine documents flat memory in stream mode), so the
//     last point must be under 2x the first.
func memory(ms []mix) {
	memoryBackfill(ms)
	memoryStream(ms)
}

func memoryStream(ms []mix) {
	counts := []int{100000, 1000000, 3000000}
	if quick {
		counts = []int{10000, 100000}
	}
	var rows []map[string]any
	var cmds []string
	var rss []float64
	pass := true
	for _, c := range counts {
		args := []string{"generate", "-q", "-n", strconv.Itoa(c), "--seed", "1", "--rate", streamRate,
			"-o", p("mem.jsonl.gz"), "--labels", p("mem.labels")}
		if ms[0].Arg != "" {
			args = append(args, "--sources", ms[0].Arg)
		}
		r := run(false, args...)
		cmds = append(cmds, r.Cmd)
		rss = append(rss, r.MaxRSSMB)
		rows = append(rows, map[string]any{"mix": ms[0].Name, "rate": streamRate, "count": c, "peak_rss_mb": round(r.MaxRSSMB), "wall_s": round(r.Wall), "exit": r.Code})
		if r.Code != 0 {
			pass = false
		}
	}
	_ = os.Remove(p("mem.jsonl.gz"))
	_ = os.Remove(p("mem.labels"))
	if rss[len(rss)-1] > 2*rss[0] {
		pass = false
	}
	record(Check{Name: "memory_stream_flat", Pass: pass, Commands: firstN(cmds, 3), Data: map[string]any{"rows": rows},
		Detail: fmt.Sprintf("--rate %s streams, default mix, peak RSS (VmHWM from /proc) at growing counts; flat means the last point is under 2x the first", streamRate)})
}

func memoryBackfill(ms []mix) {
	counts := []int{100000, 1000000}
	if quick {
		counts = []int{10000, 100000}
	}
	var rows []map[string]any
	pass := true
	var cmds []string
	mm := []mix{ms[0]}
	for _, m := range ms[1:] {
		if m.Name == "github" { // the cheapest source: lets the 3M point fit the time budget
			mm = append(mm, m)
		}
	}
	for _, pm := range mm {
		for _, prof := range []string{"steady", "spiky", "outage"} {
			var rss []float64
			var ns []int
			cc := append([]int{}, counts...)
			for i := 0; i < len(cc); i++ {
				c := cc[i]
				args := genArgs(pm, c, 1, prof, "-o", p("mem.jsonl.gz"), "--labels", p("mem.labels"))
				r := run(false, args...)
				cmds = append(cmds, r.Cmd)
				rss = append(rss, r.MaxRSSMB)
				ns = append(ns, c)
				rows = append(rows, map[string]any{"mix": pm.Name, "profile": prof, "count": c, "peak_rss_mb": round(r.MaxRSSMB), "wall_s": round(r.Wall), "exit": r.Code})
				if r.Code != 0 {
					pass = false
				}
				// add 3M when 1M took under ~40s (a 3M run then stays under about 2 minutes)
				if !quick && c == 1000000 && r.Wall < 40 {
					cc = append(cc, 3000000)
				}
			}
			_ = os.Remove(p("mem.jsonl.gz"))
			_ = os.Remove(p("mem.labels"))
			// bounded: growth per added event, between the first and the last point
			if k := len(rss) - 1; k >= 1 {
				perEvent := (rss[k] - rss[0]) * 1024 * 1024 / float64(ns[k]-ns[0])
				rows = append(rows, map[string]any{"mix": pm.Name, "profile": prof, "bytes_per_added_event": round(perEvent)})
				if perEvent > backfillBytesPerEvent {
					pass = false
				}
			}
		}
	}
	record(Check{Name: "memory_backfill", Pass: pass, Commands: firstN(cmds, 3), Data: map[string]any{"rows": rows},
		Detail: fmt.Sprintf("backfill peak RSS (VmHWM of the child process from /proc) at 100k, 1M and 3M events; growth must stay under %d bytes per added event (backfill holds one timestamp per baseline event by design)", backfillBytesPerEvent)})
}

// ---------- stream ----------

func stream() {
	cases := [][2]int{{200, 4000}, {2000, 40000}} // rate, count: nominal 20 s each
	if quick {
		cases = [][2]int{{200, 800}}
	}
	var rows []map[string]any
	pass := true
	var cmds []string
	for _, c := range cases {
		rate, n := c[0], c[1]
		args := []string{"generate", "-q", "-n", strconv.Itoa(n), "--seed", "1", "--rate", strconv.Itoa(rate), "-o", p("s.jsonl"), "--labels", p("s.labels"), "--telemetry", p("s.tel.json")}
		r := run(false, args...)
		cmds = append(cmds, r.Cmd)
		lines := countLines(p("s.jsonl"))
		nominal := float64(n) / float64(rate)
		delivered := float64(lines) / r.Wall
		timeOK := math.Abs(r.Wall-nominal) <= 0.1*nominal
		rateOK := math.Abs(delivered-float64(rate)) <= 0.1*float64(rate)
		ok := r.Code == 0 && timeOK && rateOK
		pass = pass && ok
		rows = append(rows, map[string]any{"rate": rate, "count": n, "nominal_s": nominal, "wall_s": round(r.Wall), "lines": lines, "delivered_per_s": round(delivered),
			"time_within_10pct": timeOK, "rate_within_10pct": rateOK, "exit": r.Code})
		_ = os.Remove(p("s.jsonl"))
		_ = os.Remove(p("s.labels"))
	}
	record(Check{Name: "stream_mode", Pass: pass, Commands: cmds, Data: map[string]any{"rows": rows},
		Detail: "--rate runs finish within +-10% of count/rate seconds and deliver within +-10% of the requested rate (delivered = lines written / wall time)"})
}

func countLines(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	br := bufio.NewReaderSize(f, 1<<20)
	for {
		b, err := br.ReadBytes('\n')
		if len(b) > 0 {
			n++
		}
		if err != nil {
			return n
		}
	}
}

// ---------- replay ----------

type sink struct {
	srv  *http.Server
	mu   chan struct{}
	body bytes.Buffer
	reqs int
	addr string
}

func newSink() *sink {
	s := &sink{mu: make(chan struct{}, 1)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	s.addr = "http://" + ln.Addr().String() + "/ingest"
	s.srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rd io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			rd = zr
		}
		b, _ := io.ReadAll(rd)
		s.mu <- struct{}{}
		s.body.Write(b)
		s.reqs++
		<-s.mu
		w.WriteHeader(200)
	})}
	go func() { _ = s.srv.Serve(ln) }()
	return s
}

func (s *sink) reset() { s.mu <- struct{}{}; s.body.Reset(); s.reqs = 0; <-s.mu }
func (s *sink) close() { _ = s.srv.Shutdown(context.Background()) }

func plainBytes(path string) []byte {
	r, err := openMaybeGz(path)
	if err != nil {
		return nil
	}
	defer r.Close()
	b, _ := io.ReadAll(r)
	return b
}

func replayTests(hasPoison bool) {
	n := 50000
	if quick {
		n = 5000
	}
	extra := []string{}
	if hasPoison {
		extra = []string{"--poison", "0.05"}
	}
	m := mix{"default", ""}
	g1 := run(false, genArgs(m, n, 7, "spiky", append(extra, "-o", p("r.jsonl"), "--labels", p("r.labels"))...)...)
	g2 := run(false, genArgs(m, n, 7, "spiky", append(extra, "-o", p("r.jsonl.gz"))...)...)
	orig := plainBytes(p("r.jsonl"))
	var cmds []string
	cmds = append(cmds, g1.Cmd, g2.Cmd)
	res := map[string]bool{}
	res["gz_generate_equals_plain"] = bytes.Equal(orig, plainBytes(p("r.jsonl.gz")))

	r := run(true, "replay", "-q", p("r.jsonl"))
	cmds = append(cmds, r.Cmd)
	res["replay_jsonl_stdout"] = r.Code == 0 && bytes.Equal(r.Stdout, orig)
	r = run(true, "replay", "-q", p("r.jsonl.gz"))
	cmds = append(cmds, r.Cmd)
	res["replay_gz_stdout"] = r.Code == 0 && bytes.Equal(r.Stdout, orig)
	r = run(false, "replay", "-q", p("r.jsonl.gz"), "-o", p("r2.jsonl"))
	cmds = append(cmds, r.Cmd)
	res["replay_gz_to_file"] = r.Code == 0 && bytes.Equal(plainBytes(p("r2.jsonl")), orig)
	r = run(false, "replay", "-q", p("r.jsonl"), "-o", p("r3.jsonl.gz"))
	cmds = append(cmds, r.Cmd)
	res["replay_jsonl_to_gz"] = r.Code == 0 && bytes.Equal(plainBytes(p("r3.jsonl.gz")), orig)

	s := newSink()
	defer s.close()
	for _, in := range []string{"r.jsonl", "r.jsonl.gz"} {
		s.reset()
		r = run(false, "replay", "-q", p(in), "-o", s.addr, "--batch", "500")
		cmds = append(cmds, r.Cmd+" (sink on 127.0.0.1)")
		res["replay_http_"+in] = r.Code == 0 && bytes.Equal(s.body.Bytes(), orig) && s.reqs > 1
	}
	s.reset()
	r = run(false, genArgs(m, n, 7, "spiky", append(extra, "-o", s.addr, "--batch", "500")...)...)
	cmds = append(cmds, r.Cmd+" (sink on 127.0.0.1)")
	res["generate_http_equals_file"] = r.Code == 0 && bytes.Equal(s.body.Bytes(), orig)

	pass := true
	for _, v := range res {
		pass = pass && v
	}
	record(Check{Name: "replay", Pass: pass, Commands: cmds, Data: map[string]any{"results": res, "bytes": len(orig), "poison_included": hasPoison},
		Detail: fmt.Sprintf("%d-event spiky file (poison %v): replay of .jsonl and .jsonl.gz to stdout, file, gz and HTTP is byte-identical to the input", n, hasPoison)})
}

// ---------- robustness ----------

func robustness(ms []mix, hasPoison bool) {
	if hasPoison {
		n := 100000
		if quick {
			n = 10000
		}
		pass := true
		var rows []map[string]any
		var cmds []string
		for _, m := range ms {
			for _, prof := range []string{"steady", "outage"} {
				ev, lb := p("po.jsonl"), p("po.labels")
				r := run(false, genArgs(m, n, 3, prof, "--poison", "0.05", "-o", ev, "--labels", lb, "--telemetry", p("po.tel.json"))...)
				cmds = append(cmds, r.Cmd)
				v := validate(ev, lb)
				var tel struct {
					Counts struct {
						ByPoison map[string]int `json:"by_poison_class"`
					} `json:"counts"`
				}
				tb, _ := os.ReadFile(p("po.tel.json"))
				_ = json.Unmarshal(tb, &tel)
				telOK := fmt.Sprint(sortedMap(tel.Counts.ByPoison)) == fmt.Sprint(sortedMap(v.PoisonByClass))
				rateOK, got := rateOK(v.Poison, v.Events-v.Poison, 0.05)
				ok := r.Code == 0 && !crashed(r.Stderr) && len(v.Problems) == 0 && telOK && rateOK && v.Poison > 0
				pass = pass && ok
				rows = append(rows, map[string]any{"mix": m.Name, "profile": prof, "poison_lines": v.Poison, "poison_rate": got, "classes": len(v.PoisonByClass), "telemetry_matches_labels": telOK, "problems": v.Problems, "pass": ok})
			}
		}
		_ = os.Remove(p("po.jsonl"))
		_ = os.Remove(p("po.labels"))
		record(Check{Name: "poison", Pass: pass, Commands: firstN(cmds, 2), Data: map[string]any{"rows": rows},
			Detail: "--poison 0.05: no crash; every poison label has a class and derived_from; only truncated_json lines fail to parse and every truncated_json label does; per-class counts equal telemetry; rate within tolerance"})
	} else {
		record(Check{Name: "poison", Pass: true, Detail: "SKIPPED: this build has no --poison flag"})
	}

	// generate edge flags: must not panic; a rejected value must give a clean message and a non-zero exit.
	edge := [][]string{
		{"-n", "0"}, {"-n", "1"}, {"-n", "-5"}, {"--late", "1", "--duplicates", "1"}, {"--late", "2"}, {"--duplicates", "-1"},
		{"--days", "0"}, {"--profile", "nope"}, {"--sources", "nope=1"}, {"--sources", "aws=0"}, {"--sources", ""}, {"--sources", "aws=abc"},
		{"--outage-minutes", "0", "--profile", "outage"}, {"--outage-minutes", "100000", "--profile", "outage"}, {"--rate", "-1"}, {"--seed", "-1"},
		{"--start", "garbage"}, {"-n", "99999999999999999999"},
	}
	if hasPoison {
		edge = append(edge, []string{"--poison", "1"}, []string{"--poison", "-1"}, []string{"--poison", "50", "-n", "1000"}, []string{"--poison", "nan"})
	}
	var erows []map[string]any
	epass := true
	for _, e := range edge {
		args := append([]string{"generate", "--scenarios", "all", "-q", "--end", endTime, "-o", p("e.jsonl")}, e...)
		if !contains(e, "-n") {
			args = append(args, "-n", "2000")
		}
		r := run(false, args...)
		clean := !crashed(r.Stderr) && r.Code >= 0 && r.Code <= 2
		erows = append(erows, map[string]any{"args": strings.Join(e, " "), "exit": r.Code, "clean": clean, "stderr": firstLine(r.Stderr)})
		epass = epass && clean
	}
	record(Check{Name: "generate_edge_flags", Pass: epass, Data: map[string]any{"rows": erows}, Detail: "odd flag values never panic and exit 0, 1 or 2"})

	// score with hostile prediction files
	run(false, "generate", "--scenarios", "all", "-q", "-n", "2000", "--end", endTime, "-o", p("t.jsonl"), "--labels", p("t.labels"))
	big := strings.Repeat("x", 20<<20)
	preds := map[string]string{
		"empty":            "",
		"whitespace":       "  \n\n\t\n",
		"malformed":        "{not json\n",
		"truncated":        `{"event_id":"a","detections":[`,
		"binary":           "\x00\x01\xff\xfe\n",
		"json_array":       `[{"event_id":"a"}]`,
		"null_row":         "null\n",
		"missing_event_id": `{"clickops":true}` + "\n",
		"wrong_types":      `{"event_id":123,"detections":"x"}` + "\n",
		"duplicate_rows":   `{"event_id":"a"}` + "\n" + `{"event_id":"a"}` + "\n",
		"unknown_ids":      `{"event_id":"zzz"}` + "\n",
		"huge_line_20MB":   `{"event_id":"` + big + `"}` + "\n",
		"crlf":             `{"event_id":"a"}` + "\r\n",
		"no_final_newline": `{"event_id":"a"}`,
	}
	names := make([]string, 0, len(preds))
	for k := range preds {
		names = append(names, k)
	}
	sort.Strings(names)
	var srows []map[string]any
	spass := true
	for _, k := range names {
		_ = os.WriteFile(p("pred.jsonl"), []byte(preds[k]), 0o644)
		r := run(true, "score", "--truth", p("t.labels"), "--predictions", p("pred.jsonl"))
		clean := !crashed(r.Stderr) && (r.Code == 0 || (r.Code == 1 || r.Code == 2) && strings.TrimSpace(r.Stderr) != "")
		srows = append(srows, map[string]any{"case": k, "exit": r.Code, "clean": clean, "stderr": firstLine(r.Stderr)})
		spass = spass && clean
	}
	_ = os.WriteFile(p("pred.jsonl"), []byte(`{"event_id":"a"}`+"\n"), 0o644)
	_ = os.WriteFile(p("empty.jsonl"), nil, 0o644)
	for _, c := range []struct{ name, truth, pred string }{
		{"empty_truth", p("empty.jsonl"), p("pred.jsonl")},
		{"missing_predictions_file", p("t.labels"), p("nope.jsonl")},
		{"missing_truth_file", p("nope.jsonl"), p("pred.jsonl")},
		{"predictions_is_directory", p("t.labels"), work},
		{"truth_is_predictions_file", p("t.labels"), p("t.labels")},
	} {
		r := run(true, "score", "--truth", c.truth, "--predictions", c.pred)
		clean := !crashed(r.Stderr) && (r.Code == 0 || strings.TrimSpace(r.Stderr) != "")
		srows = append(srows, map[string]any{"case": c.name, "exit": r.Code, "clean": clean, "stderr": firstLine(r.Stderr)})
		spass = spass && clean
	}
	r := run(true, "score")
	srows = append(srows, map[string]any{"case": "no_args", "exit": r.Code, "clean": !crashed(r.Stderr) && r.Code != 0, "stderr": firstLine(r.Stderr)})
	record(Check{Name: "score_hostile_inputs", Pass: spass, Data: map[string]any{"rows": srows},
		Detail: "malformed, empty, binary, oversize and mistyped prediction or truth files: no panic; a failure exits non-zero with a one-line error on stderr"})
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func sortedMap(m map[string]int) []string {
	var o []string
	for k, v := range m {
		o = append(o, fmt.Sprintf("%s=%d", k, v))
	}
	sort.Strings(o)
	return o
}

// ---------- fuzz ----------

func fuzz() {
	secs := "30s"
	if quick {
		secs = "3s"
	}
	var cmds []string
	pass := true
	var outs []string
	for _, t := range []string{"FuzzReadPredictions", "FuzzReadTruth"} {
		cmd := exec.Command("go", "test", "./eval/reliability", "-run", "^$", "-fuzz", "^"+t+"$", "-fuzztime", secs)
		cmd.Dir = repoRoot()
		cmds = append(cmds, "go test ./eval/reliability -run '^$' -fuzz '^"+t+"$' -fuzztime "+secs)
		out, err := cmd.CombinedOutput()
		last := lastLines(string(out), 3)
		outs = append(outs, t+": "+last)
		if err != nil {
			pass = false
		}
	}
	// the fuzzer may have written failing inputs; leave the tree clean either way
	_ = exec.Command("git", "-C", repoRoot(), "clean", "-fdq", "eval/reliability/testdata").Run()
	record(Check{Name: "fuzz", Pass: pass, Commands: cmds, Data: map[string]any{"output": outs},
		Detail: fmt.Sprintf("Go fuzz targets for the score readers (eval/reliability/fuzz_test.go), %s each", secs)})
}

func lastLines(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return strings.Join(ls, " | ")
}

func repoRoot() string {
	b, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return "."
	}
	return strings.TrimSpace(string(b))
}

// ---------- main ----------

func sh(name string, args ...string) string {
	b, _ := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(b))
}

func machine() map[string]any {
	cpu := ""
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "model name") {
				cpu = strings.TrimSpace(l[strings.Index(l, ":")+1:])
				break
			}
		}
	}
	ram := ""
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		ram = firstLine(string(b))
	}
	return map[string]any{"commit": sh("git", "rev-parse", "HEAD"), "git_dirty": sh("git", "status", "--porcelain", "--", ".") != "",
		"go": runtime.Version(), "uname": sh("uname", "-srm"), "cpu": cpu, "cpus": runtime.NumCPU(), "ram": ram,
		"binary_version": firstLine(sh(bin, "--version"))}
}

func main() {
	bin = os.Getenv("SE_BIN")
	outDir = os.Getenv("OUT_DIR")
	quick = os.Getenv("QUICK") == "1"
	if bin == "" || outDir == "" {
		fmt.Fprintln(os.Stderr, "run through eval/reliability/run.sh (needs SE_BIN and OUT_DIR)")
		os.Exit(2)
	}
	var err error
	work, err = os.MkdirTemp("", "reliability-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(work)
	only := os.Getenv("ONLY")
	want := func(s string) bool { return only == "" || strings.Contains(","+only+",", ","+s+",") }

	sources, defMix, flags := discover()
	ms := mixes(sources)
	hasPoison := flags["--poison"]
	fmt.Fprintf(os.Stderr, "sources %v, default mix %q, poison flag %v, quick %v\n", sources, defMix, hasPoison, quick)
	start := time.Now()
	if want("determinism") {
		determinism(ms, hasPoison)
	}
	if want("soak") {
		soak(ms, hasPoison)
	}
	if want("memory") {
		memory(ms)
	}
	if want("stream") {
		stream()
	}
	if want("replay") {
		replayTests(hasPoison)
	}
	if want("features") {
		noEventsChecks(flags["--no-events"])
		storyChecks(sources)
	}
	if want("robustness") {
		robustness(ms, hasPoison)
	}
	if want("fuzz") {
		fuzz()
	}
	all := true
	for _, c := range checks {
		all = all && c.Pass
	}
	doc := map[string]any{"schema": "simple-events/eval/reliability/v1", "pass": all, "machine": machine(), "sources": sources, "default_mix": defMix,
		"mixes": ms, "quick": quick, "harness_seconds": round(time.Since(start).Seconds()), "checks": checks,
		"command": "eval/reliability/run.sh"}
	b, _ := json.MarshalIndent(doc, "", "  ")
	_ = os.MkdirAll(outDir, 0o755)
	_ = os.WriteFile(filepath.Join(outDir, "reliability.json"), scrub(append(b, '\n')), 0o644)
	_ = os.WriteFile(filepath.Join(outDir, "reliability.md"), scrub([]byte(markdown(doc))), 0o644)
	if !all {
		os.Exit(1)
	}
}

func markdown(doc map[string]any) string {
	var b strings.Builder
	m := doc["machine"].(map[string]any)
	fmt.Fprintf(&b, "# SimpleEvents reliability results\n\nGenerated by `eval/reliability/run.sh`. Raw data: `reliability.json`. Overall: **%s**.\n\n", map[bool]string{true: "PASS", false: "FAIL"}[doc["pass"].(bool)])
	fmt.Fprintf(&b, "## Environment\n\n- commit: `%v` (tree dirty: %v)\n- binary: %v\n- Go: %v\n- uname: `%v`\n- CPU: %v (%v logical)\n- RAM: %v\n- sources registered: %v; default mix: `%v`\n- harness wall time: %vs\n\n",
		m["commit"], m["git_dirty"], m["binary_version"], m["go"], m["uname"], m["cpu"], m["cpus"], m["ram"], doc["sources"], doc["default_mix"], doc["harness_seconds"])
	b.WriteString("## Summary\n\n| Check | Result | What was measured |\n|---|---|---|\n")
	for _, c := range checks {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", c.Name, map[bool]string{true: "PASS", false: "FAIL"}[c.Pass], strings.ReplaceAll(c.Detail, "|", "/"))
	}
	for _, c := range checks {
		rows, _ := c.Data["rows"].([]map[string]any)
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n## %s\n\n", c.Name)
		var keys []string
		seen := map[string]bool{}
		for _, r := range rows { // union: summary rows can carry keys the measurement rows lack
			for k := range r {
				if seen[k] || k == "problems" || k == "stderr" && c.Name == "soak" {
					continue
				}
				seen[k] = true
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		b.WriteString("| " + strings.Join(keys, " | ") + " |\n|" + strings.Repeat("---|", len(keys)) + "\n")
		for _, r := range rows {
			var cells []string
			for _, k := range keys {
				v, ok := r[k]
				if !ok {
					cells = append(cells, "")
					continue
				}
				cells = append(cells, strings.ReplaceAll(fmt.Sprint(v), "|", "/"))
			}
			b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
		}
	}
	b.WriteString("\n## Exact commands\n\n```\n")
	for _, c := range checks {
		for _, cmd := range c.Commands {
			b.WriteString(cmd + "\n")
		}
	}
	b.WriteString("```\n\nDeterminism and soak commands vary mix, profile and seed; the first few are shown, the rest differ only in `--sources`, `--profile` and `--seed`. `WORK` stands for the harness's temporary directory. Peak RSS is `VmHWM` of the child process from /proc (what `/usr/bin/time -v` prints; that tool is not installed everywhere).\n")
	return b.String()
}

// vmHWM returns the peak resident set size of a live process in MB, or 0 when it cannot be read.
func vmHWM(pid int) float64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "VmHWM:") {
			f := strings.Fields(l)
			if len(f) >= 2 {
				kb, _ := strconv.ParseFloat(f[1], 64)
				return kb / 1024
			}
		}
	}
	return 0
}

// ---------- label-only records and cross-source stories ----------

func readLabels(path string) []map[string]any {
	var out []map[string]any
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<20)
	for {
		b, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(b)) > 0 {
			var m map[string]any
			if json.Unmarshal(b, &m) == nil {
				out = append(out, m)
			}
		}
		if err != nil {
			return out
		}
	}
}

func noEventsChecks(hasFlag bool) {
	if !hasFlag {
		record(Check{Name: "no_events", Pass: true, Detail: "SKIPPED: this build has no --no-events flag"})
		return
	}
	n := 20000
	if quick {
		n = 5000
	}
	m := mix{"default", ""}
	var problems, cmds []string
	for _, prof := range []string{"steady", "spiky", "outage"} {
		base := run(false, genArgs(m, n, 5, prof, "-o", p("ne0.jsonl"), "--labels", p("ne0.l"))...)
		a := run(false, genArgs(m, n, 5, prof, "--no-events", "0.05", "-o", p("ne1.jsonl"), "--labels", p("ne1.l"))...)
		b := run(false, genArgs(m, n, 5, prof, "--no-events", "0.05", "-o", p("ne2.jsonl"), "--labels", p("ne2.l"), "--telemetry", p("ne2.tel"))...)
		cmds = append(cmds, a.Cmd)
		if base.Code != 0 || a.Code != 0 || b.Code != 0 {
			problems = append(problems, fmt.Sprintf("%s: exit %d/%d/%d", prof, base.Code, a.Code, b.Code))
			continue
		}
		if !fileEq(p("ne0.jsonl"), p("ne1.jsonl")) {
			problems = append(problems, prof+": --no-events changed the event output (it must be labels-only)")
		}
		if !fileEq(p("ne1.l"), p("ne2.l")) || !fileEq(p("ne1.jsonl"), p("ne2.jsonl")) {
			problems = append(problems, prof+": not deterministic (with and without telemetry)")
		}
		ev, lb := countLines(p("ne1.jsonl")), readLabels(p("ne1.l"))
		extra := 0
		for _, l := range lb {
			if l["scenario"] == "no_event" {
				extra++
				if l["event_id"] != nil || l["no_event"] == nil {
					problems = append(problems, prof+": a no_event label has an event_id or no no_event block")
					break
				}
			}
		}
		if len(lb) != ev+extra {
			problems = append(problems, fmt.Sprintf("%s: labels %d != events %d + no_event %d", prof, len(lb), ev, extra))
		}
		if ok, got := rateOK(extra, ev, 0.05); !ok {
			problems = append(problems, fmt.Sprintf("%s: no_event rate %.4f far from 0.05", prof, got))
		}
	}
	// without --labels the flag must be refused cleanly
	r := run(false, genArgs(m, 1000, 5, "", "--no-events", "0.05", "-o", p("ne3.jsonl"))...)
	if r.Code == 0 || crashed(r.Stderr) || strings.TrimSpace(r.Stderr) == "" {
		problems = append(problems, "--no-events without --labels did not fail cleanly")
	}
	_ = os.Remove(p("ne0.jsonl"))
	record(Check{Name: "no_events", Pass: len(problems) == 0, Commands: cmds, Data: map[string]any{"problems": problems},
		Detail: fmt.Sprintf("--no-events 0.05, %d events, 3 profiles: event output byte-identical to a run without the flag, extra labels are label-only (null event_id, no_event block), labels == events + extras, rate within tolerance, deterministic, refused cleanly without --labels", n)})
}

func storyChecks(sources []string) {
	has := map[string]bool{}
	for _, s := range sources {
		has[s] = true
	}
	if !has["aws"] || !has["okta"] {
		record(Check{Name: "stories", Pass: true, Detail: "SKIPPED: needs both aws and okta registered"})
		return
	}
	stories := []string{"story_offboarded_still_active", "story_okta_admin_then_aws_admin"}
	var problems, cmds []string
	summary := map[string]any{}
	for seed := 1; seed <= 3; seed++ {
		args := genArgs(mix{"aws+okta", "aws=1,okta=1"}, 3000, seed, "", "--scenarios", strings.Join(stories, ","), "--labels", p("st.l"), "-o", p("st.jsonl"))
		r1 := run(false, args...)
		h1 := sha(p("st.l")) + sha(p("st.jsonl"))
		r2 := run(false, args...)
		cmds = append(cmds, r1.Cmd)
		if r1.Code != 0 || r2.Code != 0 || h1 != sha(p("st.l"))+sha(p("st.jsonl")) {
			problems = append(problems, fmt.Sprintf("seed %d: failed or not deterministic", seed))
			continue
		}
		incidents := map[string]map[string]bool{} // incident -> sources
		persons := map[string]map[string]bool{}   // incident -> persons
		for _, l := range readLabels(p("st.l")) {
			st, _ := l["story"].(string)
			if st == "" {
				continue
			}
			inc, _ := l["incident"].(string)
			if incidents[inc] == nil {
				incidents[inc], persons[inc] = map[string]bool{}, map[string]bool{}
			}
			src, _ := l["source"].(string)
			incidents[inc][src] = true
			if pe, _ := l["person"].(string); pe != "" {
				persons[inc][pe] = true
			} else {
				problems = append(problems, fmt.Sprintf("seed %d: story event in %s has no person link", seed, inc))
			}
		}
		perStory := map[string]int{}
		for inc, srcs := range incidents {
			for _, s := range stories {
				if strings.HasPrefix(inc, s) {
					perStory[s]++
				}
			}
			if len(srcs) < 2 {
				problems = append(problems, fmt.Sprintf("seed %d: incident %s touches only %d source", seed, inc, len(srcs)))
			}
			if len(persons[inc]) != 1 {
				problems = append(problems, fmt.Sprintf("seed %d: incident %s links %d different persons (want 1)", seed, inc, len(persons[inc])))
			}
		}
		for _, s := range stories {
			if perStory[s] == 0 {
				problems = append(problems, fmt.Sprintf("seed %d: no incidents of %s", seed, s))
			}
		}
		summary[fmt.Sprintf("seed_%d_incidents", seed)] = perStory
	}
	record(Check{Name: "stories", Pass: len(problems) == 0, Commands: cmds, Data: map[string]any{"problems": problems, "summary": summary},
		Detail: "the two cross-source Okta+AWS story scenarios: deterministic over 3 seeds, every incident spans both sources and carries one person link on every event"})
}

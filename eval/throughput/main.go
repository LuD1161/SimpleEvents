//go:build eval

// Command throughput measures the generator's throughput and writes eval/results/throughput.{json,md,csv}
// . It is a developer tool behind the `eval` build tag, so it stays out of `go build ./...`, the
// coverage gate and CI. Run it through run.sh, or:
//
//	go run -tags eval ./eval/throughput
//
// Environment (all optional):
//
//	SE_GO_BIN      prebuilt simple-events binary (default: built from SE_GO_SRC)
//	SE_GO_SRC      source tree to build and to run the engine tests in (default: the repo root)
//	MATRIX         standard (default), full or smoke; see plan
//	RUNS, WARMUP   measured runs per cell (3) and warm-up runs (1)
//	OVERHEAD_RUNS  runs each, telemetry off and on, in the telemetry overhead phase (20)
//	PROBE_SECONDS  stream-mode probe length (10)
//	SKIP           comma list of phases to skip: matrix, overhead, stream, gotest
//
// Peak RSS is ru_maxrss from the child's rusage: the counter `/usr/bin/time -v` prints as "Maximum resident
// set size". Everything runs on synthetic data; the only network use is a listener on 127.0.0.1.
package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	endTime = "2026-11-01T00:00:00Z" // fixed so the same seed gives the same bytes in every run
	seed    = "1"
)

var (
	runs     = envInt("RUNS", 3)
	warmup   = envInt("WARMUP", 1)
	probe    = time.Duration(envFloat("PROBE_SECONDS", 10) * float64(time.Second))
	matrix   = envStr("MATRIX", "standard")
	skip     = map[string]bool{}
	goBin    string
	repoRoot string
)

func envStr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return d
}

func envFloat(k string, d float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(k), 64); err == nil {
		return v
	}
	return d
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func load() float64 {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	v, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
	return v
}

func median(x []float64) float64 {
	s := slices.Clone(x)
	slices.Sort(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

func stdev(x []float64) float64 {
	var m, v float64
	for _, a := range x {
		m += a
	}
	m /= float64(len(x))
	for _, a := range x {
		v += (a - m) * (a - m)
	}
	return math.Sqrt(v / float64(len(x)-1))
}

// fmtCmd shows a command as a user would type it: the temporary build path becomes `simple-events` and a file in
// the harness's temporary directory becomes its bare name, so the results never record a local path.
func fmtCmd(c []string) string {
	out := slices.Clone(c)
	if len(out) > 0 && out[0] == goBin {
		out[0] = "simple-events"
	}
	tmp := filepath.Clean(os.TempDir()) + string(filepath.Separator)
	for i, a := range out {
		if strings.HasPrefix(a, tmp) {
			out[i] = filepath.Base(a)
		}
	}
	return strings.Join(out, " ")
}

type result struct {
	Wall, User, Sys float64
	RSSKiB          int64
	RC              int
}

// runOnce runs cmd with stdout and stderr discarded and reports wall time, CPU time and peak RSS.
func runOnce(cmd []string) result {
	c := exec.Command(cmd[0], cmd[1:]...)
	t0 := time.Now()
	err := c.Run()
	r := result{Wall: time.Since(t0).Seconds()}
	if c.ProcessState != nil {
		r.RC = c.ProcessState.ExitCode()
		if ru, ok := c.ProcessState.SysUsage().(*syscall.Rusage); ok {
			r.RSSKiB = ru.Maxrss
			r.User = float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6
			r.Sys = float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6
		}
	}
	if err != nil && r.RC == 0 {
		r.RC = -1
	}
	return r
}

func sh(dir string, env []string, name string, args ...string) (string, int) {
	c := exec.Command(name, args...)
	c.Dir = dir
	c.Env = append(os.Environ(), env...)
	b, err := c.CombinedOutput()
	rc := 0
	if err != nil {
		rc = 1
		if ee, ok := err.(*exec.ExitError); ok { //nolint:errorlint // ExitError is returned directly by Cmd
			rc = ee.ExitCode()
		}
	}
	return strings.TrimSpace(string(b)), rc
}

// listener reads and discards every POST body, counting bytes, on 127.0.0.1.
type listener struct {
	srv   *http.Server
	URL   string
	bytes atomic.Int64
}

func newListener() *listener {
	l := &listener{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		l.bytes.Add(n)
		w.WriteHeader(http.StatusOK)
	})
	l.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = l.srv.Serve(ln) }()
	l.URL = "http://" + ln.Addr().String() + "/ingest"
	return l
}

type row struct {
	Impl, Mix, Sink, Profile  string
	Count, Run, Warmup, RC    int
	WallS, UserS, SysS, RSSMB float64
	LoadBefore, LoadAfter     float64
	OutBytes, HTTPBytes       int64
	Command                   string
}

type cell struct {
	Count             int     `json:"count"`
	Mix               string  `json:"mix"`
	Sink              string  `json:"sink"`
	Profile           string  `json:"profile"`
	Runs              int     `json:"runs"`
	WallMedianS       float64 `json:"wall_median_s"`
	EPSMedian         float64 `json:"eps_median"`
	EPSMin            float64 `json:"eps_min"`
	EPSMax            float64 `json:"eps_max"`
	MBSMedian         float64 `json:"mbs_median"`
	MBSMin            float64 `json:"mbs_min"`
	MBSMax            float64 `json:"mbs_max"`
	UncompressedBytes int64   `json:"uncompressed_bytes"`
	RSSMiBMedian      float64 `json:"rss_mib_median"`
	RSSMiBMax         float64 `json:"rss_mib_max"`
	LoadBeforeMax     float64 `json:"load_before_max"`
	LoadAfterMax      float64 `json:"load_after_max"`
	Command           string  `json:"command"`
}

type spec struct {
	count              int
	mix, sink, profile string
}

func plan(mixes []string) []spec {
	sinks := []string{"file", "gz", "devnull", "http"}
	var out []spec
	switch matrix {
	case "smoke":
		for _, m := range mixes[:min(2, len(mixes))] {
			out = append(out, spec{10_000, m, "devnull", "steady"})
		}
	case "full":
		for _, n := range []int{100_000, 1_000_000} {
			for _, m := range mixes {
				for _, s := range sinks {
					for _, p := range []string{"steady", "spiky"} {
						out = append(out, spec{n, m, s, p})
					}
				}
			}
		}
	default: // standard: see the PR description for why 1M is reduced
		for _, m := range mixes {
			for _, s := range sinks {
				out = append(out, spec{100_000, m, s, "steady"})
			}
			out = append(out, spec{100_000, m, "devnull", "spiky"})
		}
		for _, s := range sinks {
			out = append(out, spec{1_000_000, mixes[0], s, "steady"})
		}
		out = append(out, spec{1_000_000, mixes[0], "devnull", "spiky"})
	}
	return out
}

type harness struct {
	tmp      string
	ln       *listener
	rows     []row
	rawBytes map[string]int64
}

func (h *harness) build(s spec) (cmd []string, out string) {
	out = map[string]string{"file": filepath.Join(h.tmp, "out.jsonl"), "gz": filepath.Join(h.tmp, "out.jsonl.gz"),
		"devnull": "/dev/null", "http": h.ln.URL}[s.sink]
	cmd = []string{goBin, "generate", "--scenarios", "all", "-n", strconv.Itoa(s.count), "--seed", seed, "--end", endTime, "--profile", s.profile, "-q"}
	if s.mix != "default" {
		cmd = append(cmd, "--sources", s.mix+"=1")
	}
	return append(cmd, "-o", out), out
}

func (h *harness) measure(s spec) cell {
	cmd, out := h.build(s)
	key := fmt.Sprintf("%d/%s/%s", s.count, s.mix, s.profile)
	var ok []result
	var loads [][2]float64
	for i := 0; i < warmup+runs; i++ {
		h.ln.bytes.Store(0)
		l0 := load()
		r := runOnce(cmd)
		l1 := load()
		rw := row{Impl: "go", Mix: s.mix, Sink: s.sink, Profile: s.profile, Count: s.count, Run: i - warmup + 1, RC: r.RC,
			WallS: r.Wall, UserS: r.User, SysS: r.Sys, RSSMB: float64(r.RSSKiB) / 1024, LoadBefore: l0, LoadAfter: l1,
			OutBytes: -1, HTTPBytes: -1, Command: fmtCmd(cmd)}
		if i < warmup {
			rw.Warmup = 1
		}
		if st, err := os.Stat(out); err == nil && (s.sink == "file" || s.sink == "gz") {
			rw.OutBytes = st.Size()
			if s.sink == "file" {
				h.rawBytes[key] = st.Size()
			}
			check(os.Remove(out))
		}
		if s.sink == "http" {
			rw.HTTPBytes = h.ln.bytes.Load()
			if _, seen := h.rawBytes[key]; !seen {
				h.rawBytes[key] = rw.HTTPBytes
			}
		}
		h.rows = append(h.rows, rw)
		if r.RC != 0 {
			log.Printf("FAILED rc=%d %s", r.RC, rw.Command)
			break
		}
		if i >= warmup {
			ok = append(ok, r)
			loads = append(loads, [2]float64{l0, l1})
		}
	}
	nb, have := h.rawBytes[key]
	if !have { // no file cell for this key: one extra seeded .jsonl run gives the byte count
		fcmd, fout := h.build(spec{s.count, s.mix, "file", s.profile})
		runOnce(fcmd)
		if st, err := os.Stat(fout); err == nil {
			nb = st.Size()
			_ = os.Remove(fout)
		}
		h.rawBytes[key] = nb
	}
	c := cell{Count: s.count, Mix: s.mix, Sink: s.sink, Profile: s.profile, Runs: len(ok), UncompressedBytes: nb, Command: fmtCmd(cmd)}
	if len(ok) == 0 {
		return c
	}
	var eps, mbs, rss []float64
	for _, r := range ok {
		eps = append(eps, float64(s.count)/r.Wall)
		mbs = append(mbs, float64(nb)/r.Wall/1e6)
		rss = append(rss, float64(r.RSSKiB)/1024)
		c.WallMedianS += r.Wall / float64(len(ok))
	}
	for _, l := range loads {
		c.LoadBeforeMax = max(c.LoadBeforeMax, l[0])
		c.LoadAfterMax = max(c.LoadAfterMax, l[1])
	}
	c.EPSMedian, c.EPSMin, c.EPSMax = median(eps), slices.Min(eps), slices.Max(eps)
	c.MBSMedian, c.MBSMin, c.MBSMax = median(mbs), slices.Min(mbs), slices.Max(mbs)
	c.RSSMiBMedian, c.RSSMiBMax = median(rss), slices.Max(rss)
	c.WallMedianS = median(func() []float64 {
		var w []float64
		for _, r := range ok {
			w = append(w, r.Wall)
		}
		return w
	}())
	return c
}

var helpAvail = regexp.MustCompile(`Available: ([a-z0-9_., \-]+?)\.`)
var helpDefault = regexp.MustCompile(`--sources MIX.*?\(default ([^)]*)\)`)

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

func sources() (names []string, def string) {
	out, _ := sh("", nil, goBin, "generate", "--help")
	out = sourcesFlagText(out)
	if m := helpAvail.FindStringSubmatch(out); m != nil {
		for _, n := range strings.Split(m[1], ",") {
			names = append(names, strings.TrimSpace(n))
		}
	}
	if m := helpDefault.FindStringSubmatch(out); m != nil {
		def = m[1]
	}
	return names, def
}

func machine(src string) map[string]any {
	cpu := ""
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "model name") {
				cpu = strings.TrimSpace(strings.SplitN(l, ":", 2)[1])
				break
			}
		}
	}
	mem := map[string]float64{}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) >= 2 {
				v, _ := strconv.ParseFloat(f[1], 64)
				mem[strings.TrimSuffix(f[0], ":")] = v / 1048576
			}
		}
	}
	uname, _ := sh("", nil, "uname", "-srm")
	gv, _ := sh(src, nil, "go", "version")
	return map[string]any{"uname": uname, "cpu_model": cpu, "cores": runtime.NumCPU(), "ram_gib": round1(mem["MemTotal"]),
		"ram_available_gib_at_start": round1(mem["MemAvailable"]), "load_avg_1m_at_start": load(), "go_version": gv}
}

func round1(x float64) float64 { return float64(int(x*10+0.5)) / 10 }

type overhead struct {
	RunsEach   int       `json:"runs_each"`
	Events     int       `json:"events"`
	Order      string    `json:"order"`
	Off        []float64 `json:"off_s"`
	On         []float64 `json:"on_s"`
	MedianOff  float64   `json:"median_off_s"`
	MedianOn   float64   `json:"median_on_s"`
	Delta      float64   `json:"delta_s"`
	DeltaPct   float64   `json:"delta_pct"`
	StdevOff   float64   `json:"stdev_off_s"`
	StdevOn    float64   `json:"stdev_on_s"`
	NoisePct   float64   `json:"noise_pct"`
	AboveNoise bool      `json:"above_noise"`
	// CPU time (user + sys) of the same runs. It moves less with other jobs on the machine than wall time does,
	// so it is a second view of the same comparison.
	CPUOff        []float64 `json:"cpu_off_s"`
	CPUOn         []float64 `json:"cpu_on_s"`
	MedianCPUOff  float64   `json:"median_cpu_off_s"`
	MedianCPUOn   float64   `json:"median_cpu_on_s"`
	CPUDeltaPct   float64   `json:"cpu_delta_pct"`
	StdevCPUOff   float64   `json:"stdev_cpu_off_s"`
	CPUNoisePct   float64   `json:"cpu_noise_pct"`
	CPUAboveNoise bool      `json:"cpu_above_noise"`
	LoadBefore    float64   `json:"load_before"`
	LoadAfter     float64   `json:"load_after"`
	CommandOff    string    `json:"command_off"`
	CommandOn     string    `json:"command_on"`
	Verdict       string    `json:"verdict"`
	// When the phase ran and on what tree: it may be re-run alone (SKIP), after the matrix above was measured.
	GeneratedUTC string         `json:"generated_utc,omitempty"`
	Git          map[string]any `json:"git,omitempty"`
}

// telemetryOverhead compares `generate --telemetry PATH` with and without, OVERHEAD_RUNS (default 20) runs each.
// Pairs alternate their order (off then on, then on then off) so a drift or a warm cache that favours the first
// or the second run of a pair hits both modes alike. The run-to-run spread on a shared machine is several percent,
// so a few runs cannot separate a small overhead from noise: with 5 runs the difference of the two medians alone
// varies by about as much as one run does.
func telemetryOverhead() *overhead {
	tdir, err := os.MkdirTemp("", "se-eval-tel-")
	check(err)
	defer func() { _ = os.RemoveAll(tdir) }()
	base := []string{goBin, "generate", "--scenarios", "all", "-n", "100000", "--seed", seed, "--end", endTime, "-q", "-o", "/dev/null"}
	on := append(slices.Clone(base), "--telemetry", filepath.Join(tdir, "t.json"))
	o := &overhead{RunsEach: max(envInt("OVERHEAD_RUNS", 20), 2), Events: 100_000, Order: "alternating pairs: off,on then on,off",
		CommandOff: fmtCmd(base), CommandOn: "simple-events " + strings.Join(on[1:len(on)-1], " ") + " PATH"}
	runOnce(base)
	runOnce(on)
	o.LoadBefore = load()
	for i := range o.RunsEach {
		var rOff, rOn result
		if i%2 == 0 {
			rOff, rOn = runOnce(base), runOnce(on)
		} else {
			rOn, rOff = runOnce(on), runOnce(base)
		}
		o.Off, o.On = append(o.Off, rOff.Wall), append(o.On, rOn.Wall)
		o.CPUOff, o.CPUOn = append(o.CPUOff, rOff.User+rOff.Sys), append(o.CPUOn, rOn.User+rOn.Sys)
	}
	o.LoadAfter = load()
	o.MedianOff, o.MedianOn = median(o.Off), median(o.On)
	o.StdevOff, o.StdevOn = stdev(o.Off), stdev(o.On)
	o.Delta = o.MedianOn - o.MedianOff
	o.DeltaPct = o.Delta / o.MedianOff * 100
	o.NoisePct = o.StdevOff / o.MedianOff * 100
	o.AboveNoise = o.Delta > o.StdevOff
	o.MedianCPUOff, o.MedianCPUOn = median(o.CPUOff), median(o.CPUOn)
	o.StdevCPUOff = stdev(o.CPUOff)
	o.CPUDeltaPct = (o.MedianCPUOn/o.MedianCPUOff - 1) * 100
	o.CPUNoisePct = o.StdevCPUOff / o.MedianCPUOff * 100
	o.CPUAboveNoise = o.MedianCPUOn-o.MedianCPUOff > o.StdevCPUOff
	o.Verdict = "within noise (delta <= run-to-run stdev)"
	if o.AboveNoise {
		o.Verdict = "OVERHEAD ABOVE NOISE"
	}
	return o
}

type goTest struct {
	Command    string  `json:"command"`
	RC         int     `json:"rc"`
	LoadBefore float64 `json:"load_before"`
	LoadAfter  float64 `json:"load_after"`
	Output     string  `json:"output"`
}

// runGoTests re-runs the engine's own overhead gate and benchmark rather than duplicating them.
func runGoTests(src string) map[string]goTest {
	cmds := map[string][]string{
		"TestTelemetryOverhead": {"go", "test", "./internal/engine", "-run", "TestTelemetryOverhead", "-v", "-count=1"},
		"BenchmarkGenerate":     {"go", "test", "./internal/engine", "-run", "^$", "-bench", "BenchmarkGenerate", "-benchtime=5x", "-count=3"},
	}
	out := map[string]goTest{}
	for k, c := range cmds {
		l0 := load()
		o, rc := sh(src, []string{"SIMPLE_EVENTS_BENCH=1"}, c[0], c[1:]...)
		if len(o) > 4000 {
			o = o[len(o)-4000:]
		}
		out[k] = goTest{Command: "SIMPLE_EVENTS_BENCH=1 " + strings.Join(c, " "), RC: rc, LoadBefore: l0, LoadAfter: load(), Output: o}
	}
	return out
}

type probeRes struct {
	Rate      int     `json:"rate"`
	Events    int     `json:"events"`
	WallS     float64 `json:"wall_s"`
	Delivered float64 `json:"delivered_eps"`
	OK        bool    `json:"ok"`
	Load      float64 `json:"load"`
	Command   string  `json:"command"`
}

type streamRes struct {
	MaxSustained int        `json:"max_sustained_rate"`
	FirstFailing int        `json:"first_failing_rate"`
	Bracket      int        `json:"bracket_resolution_eps"`
	Capped       bool       `json:"capped"`
	Tolerance    float64    `json:"tolerance"`
	ProbeSeconds float64    `json:"probe_seconds"`
	Probes       []probeRes `json:"probes"`
}

// streamMode finds the highest --rate whose delivered rate is within 2% of the target: doubling to bracket the
// limit, then 4 bisection steps. Probes turn off late delivery, duplicates and scenarios: those are scheduled partly
// past the end of the window (see internal/engine), which would read as a pacing shortfall.
func streamMode(startup float64, mix []string) *streamRes {
	waitQuiet(3*time.Minute, 6)
	res := &streamRes{Tolerance: 0.02, ProbeSeconds: probe.Seconds()}
	try := func(rate int) bool {
		count := int(float64(rate) * probe.Seconds())
		cmd := append([]string{goBin, "generate", "-n", strconv.Itoa(count), "--rate", strconv.Itoa(rate), "--seed", seed, "--late", "0", "--duplicates", "0", "--scenarios", "none", "-q"}, mix...)
		cmd = append(cmd, "-o", "/dev/null")
		c := exec.Command(cmd[0], cmd[1:]...)
		t0 := time.Now()
		_ = c.Start()
		done := make(chan error, 1)
		go func() { done <- c.Wait() }()
		p := probeRes{Rate: rate, Events: count, Command: fmtCmd(cmd)}
		select {
		case err := <-done:
			p.WallS = time.Since(t0).Seconds()
			p.Delivered = float64(count) / max(p.WallS-startup, 1e-6)
			p.OK = err == nil && p.Delivered >= 0.98*float64(rate)
		case <-time.After(probe * 3 / 2):
			_ = c.Process.Kill()
			killErr := <-done
			_ = killErr
			p.WallS = (probe * 3 / 2).Seconds()
		}
		p.Load = load()
		res.Probes = append(res.Probes, p)
		log.Printf("stream rate=%d ok=%v delivered=%.0f", rate, p.OK, p.Delivered)
		return p.OK
	}
	lo, hi := 0, 0
	for r := 2_000; r <= 8_000_000; r *= 2 {
		if try(r) {
			lo = r
		} else {
			hi = r
			break
		}
	}
	if hi != 0 {
		for range 4 {
			mid := (lo + hi) / 2
			if try(mid) {
				lo = mid
			} else {
				hi = mid
			}
		}
		res.Bracket = hi - lo
	}
	res.MaxSustained, res.FirstFailing, res.Capped = lo, hi, hi == 0
	return res
}

func gitInfo(src string) map[string]any {
	g := func(a ...string) string { o, _ := sh(src, nil, "git", a...); return o }
	return map[string]any{"commit": g("rev-parse", "HEAD"), "describe": g("log", "-1", "--format=%h %s"),
		"dirty": g("status", "--porcelain", "--", "cmd", "internal", "go.mod") != ""}
}

func findRoot() string {
	d, err := os.Getwd()
	check(err)
	for {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d
		}
		p := filepath.Dir(d)
		if p == d {
			log.Fatal("run from inside the repository")
		}
		d = p
	}
}

func main() {
	log.SetFlags(0)
	for _, s := range strings.Split(os.Getenv("SKIP"), ",") {
		skip[s] = true
	}
	repoRoot = findRoot()
	src := envStr("SE_GO_SRC", repoRoot)
	goBin = os.Getenv("SE_GO_BIN")
	if goBin == "" {
		d, err := os.MkdirTemp("", "se-eval-bin-")
		check(err)
		goBin = filepath.Join(d, "simple-events")
		if o, rc := sh(src, nil, "go", "build", "-o", goBin, "./cmd/simple-events"); rc != 0 {
			log.Fatal("go build failed: " + o)
		}
	}
	names, def := sources()
	if len(names) == 0 {
		log.Fatal("could not read the registered sources from `generate --help`")
	}
	mixes := append([]string{"default"}, names...)
	if def == "" {
		mixes = names
	}
	info := map[string]any{"generated_utc": time.Now().UTC().Format(time.RFC3339), "git": gitInfo(src), "machine": machine(src),
		"matrix": matrix, "runs": runs, "warmup": warmup, "seed": seed, "end": endTime,
		"sources":  map[string]any{"go": names, "go_default": def},
		"note_rss": "peak RSS = rusage ru_maxrss, the counter /usr/bin/time -v reports"}

	h := &harness{ln: newListener(), rawBytes: map[string]int64{}}
	var err error
	h.tmp, err = os.MkdirTemp("", "se-eval-")
	check(err)
	defer func() { _ = os.RemoveAll(h.tmp) }()
	// A skipped phase keeps its section from the previous throughput.json, so one phase can be re-run alone.
	var prev struct {
		Cells    []cell            `json:"cells"`
		Overhead *overhead         `json:"telemetry_overhead"`
		GoTests  map[string]goTest `json:"go_tests"`
		Stream   *streamRes        `json:"stream"`
		Info     map[string]any    `json:"info"`
	}
	resPath := filepath.Join(repoRoot, "eval", "results", "throughput.json")
	if pb, err := os.ReadFile(resPath); err == nil {
		_ = json.Unmarshal(pb, &prev)
	}
	var cells []cell
	if skip["matrix"] {
		cells = prev.Cells
	} else {
		specs := plan(mixes)
		for i, s := range specs {
			log.Printf("[%d/%d] %d %s %s %s", i+1, len(specs), s.count, s.mix, s.sink, s.profile)
			if c := h.measure(s); c.Runs > 0 {
				cells = append(cells, c)
			}
		}
	}
	var ws []float64
	for range 5 {
		ws = append(ws, runOnce([]string{goBin, "--version"}).Wall)
	}
	startup := median(ws)
	info["startup_s_median"] = startup
	// Without a new matrix, the environment section keeps describing the run that measured the matrix. The
	// phases re-run now carry their own commit, time and load.
	cur := info
	if skip["matrix"] && prev.Info != nil {
		info = prev.Info
	}
	res := map[string]any{"info": info, "cells": cells}
	mixArg := []string{}
	if def == "" {
		mixArg = []string{"--sources", names[0] + "=1"}
	}
	oh := prev.Overhead
	if !skip["overhead"] {
		oh = telemetryOverhead()
		oh.GeneratedUTC, oh.Git = cur["generated_utc"].(string), cur["git"].(map[string]any)
	}
	if oh != nil {
		res["telemetry_overhead"] = oh
	}
	gt := prev.GoTests
	if !skip["gotest"] {
		gt = runGoTests(src)
	}
	if gt != nil {
		res["go_tests"] = gt
	}
	st := prev.Stream
	if st != nil {
		res["stream"] = st
	}
	if !skip["stream"] {
		st = streamMode(startup, mixArg)
		res["stream"] = st
	}
	cur["load_avg_1m_at_end"] = load()

	dir := filepath.Join(repoRoot, "eval", "results")
	check(os.MkdirAll(dir, 0o755))
	b, err := json.MarshalIndent(res, "", "  ")
	check(err)
	check(os.WriteFile(filepath.Join(dir, "throughput.json"), append(b, '\n'), 0o644))
	if !skip["matrix"] {
		check(writeCSV(filepath.Join(dir, "throughput.csv"), h.rows))
	}
	check(os.WriteFile(filepath.Join(dir, "throughput.md"), []byte(markdown(info, cells, oh, gt, st)), 0o644))
	log.Print("wrote ", dir)
}

func writeCSV(path string, rows []row) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	_ = w.Write([]string{"impl", "count", "mix", "sink", "profile", "run", "warmup", "wall_s", "user_s", "sys_s", "rss_mib", "rc",
		"load_before", "load_after", "out_bytes", "http_bytes", "command"})
	g := func(x float64, d int) string { return strconv.FormatFloat(x, 'f', d, 64) }
	for _, r := range rows {
		_ = w.Write([]string{r.Impl, strconv.Itoa(r.Count), r.Mix, r.Sink, r.Profile, strconv.Itoa(r.Run), strconv.Itoa(r.Warmup),
			g(r.WallS, 4), g(r.UserS, 3), g(r.SysS, 3), g(r.RSSMB, 1), strconv.Itoa(r.RC), g(r.LoadBefore, 2), g(r.LoadAfter, 2),
			strconv.FormatInt(r.OutBytes, 10), strconv.FormatInt(r.HTTPBytes, 10), r.Command})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func num(x float64, d int) string {
	s := strconv.FormatFloat(x, 'f', d, 64)
	i := strings.IndexByte(s, '.')
	if i < 0 {
		i = len(s)
	}
	var out []byte
	for k := 0; k < i; k++ {
		if k > 0 && (i-k)%3 == 0 && s[k-1] != '-' {
			out = append(out, ',')
		}
		out = append(out, s[k])
	}
	return string(out) + s[i:]
}

func markdown(info map[string]any, cells []cell, o *overhead, gt map[string]goTest, st *streamRes) string {
	m := info["machine"].(map[string]any)
	g := info["git"].(map[string]any)
	src := info["sources"].(map[string]any)
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	p("# Throughput: SimpleEvents generator (Go)\n")
	p("Generated by `eval/throughput/run.sh`; raw runs in `throughput.csv`, everything (including every command) in `throughput.json`. Synthetic data only.\n")
	p("## Environment\n")
	p("* Commit: `%v` (`%v`), dirty tree: %v", g["describe"], g["commit"], g["dirty"])
	p("* %v", m["go_version"])
	p("* `%v`", m["uname"])
	p("* CPU: %v, %v cores; RAM %v GiB (%v GiB available at start)", m["cpu_model"], m["cores"], m["ram_gib"], m["ram_available_gib_at_start"])
	p("* Load average (1 min) at start %.2f, at end %.2f. The machine is shared with other jobs: per-run load averages are in the CSV, the worst per cell in the table. Treat absolute numbers as indicative.",
		m["load_avg_1m_at_start"], info["load_avg_1m_at_end"])
	p("* Matrix mode `%v`, %v measured runs after %v warm-up, seed %v, `--end %v`", info["matrix"], info["runs"], info["warmup"], info["seed"], info["end"])
	p("* Sources registered: %v; default mix (no --sources): `%v`", joinAny(src["go"]), src["go_default"])
	p("* Process start-up (`--version`, median): %.0f ms. Cell timings are end to end wall clock and include it.", info["startup_s_median"].(float64)*1000)
	p("* events/s = requested `-n` / wall seconds (a run emits slightly more because of duplicates and scenarios). MB/s = uncompressed JSONL bytes of a seeded file run / wall seconds, for every sink. Peak RSS is rusage ru_maxrss, as `/usr/bin/time -v` reports it.\n")
	p("## Results\n")
	p("median [min-max] events/s, median MB/s (uncompressed JSONL), median peak RSS (MiB), worst load average during the cell's runs.\n")
	p("| count | mix | sink | profile | events/s | MB/s | RSS MiB | load (max) |")
	p("|---|---|---|---|---|---|---|---|")
	order := []string{"file", "gz", "devnull", "http"}
	sorted := slices.Clone(cells)
	slices.SortStableFunc(sorted, func(a, c cell) int {
		for _, d := range []int{a.Count - c.Count, b2i(a.Mix != "default") - b2i(c.Mix != "default"), strings.Compare(a.Mix, c.Mix),
			slices.Index(order, a.Sink) - slices.Index(order, c.Sink), strings.Compare(a.Profile, c.Profile)} {
			if d != 0 {
				return d
			}
		}
		return 0
	})
	has1M := false
	for _, c := range sorted {
		has1M = has1M || c.Count >= 1_000_000
		p("| %s | %s | %s | %s | %s [%s-%s] | %s | %s | %.1f to %.1f |", num(float64(c.Count), 0), c.Mix, c.Sink, c.Profile,
			num(c.EPSMedian, 0), num(c.EPSMin, 0), num(c.EPSMax, 0), num(c.MBSMedian, 1), num(c.RSSMiBMedian, 0), c.LoadBeforeMax, c.LoadAfterMax)
	}
	if !has1M {
		p("\nNo 1M cell was run in this mode.")
	}
	if o != nil {
		p("\n## Telemetry overhead (CLI, `--telemetry` on vs off)\n")
		order := o.Order
		if order == "" {
			order = "off,on in every pair"
		}
		p("%s events, %d runs each after one warm-up pair, interleaved (%s).\n", num(float64(o.Events), 0), o.RunsEach, order)
		if o.Git != nil {
			p("Measured %s on `%v`, dirty tree: %v.\n", o.GeneratedUTC, o.Git["describe"], o.Git["dirty"])
		}
		p("| | median (s) | stdev (s) | runs (s) |\n|---|---|---|---|")
		p("| off | %.4f | %.4f | %s |", o.MedianOff, o.StdevOff, list(o.Off))
		p("| on | %.4f | %.4f | %s |\n", o.MedianOn, o.StdevOn, list(o.On))
		p("Delta %+.1f ms (%+.2f%%), run-to-run stdev %.1f ms (%.2f%%). **Verdict: %s.** Load %.2f to %.2f.\n", o.Delta*1000, o.DeltaPct, o.StdevOff*1000, o.NoisePct, o.Verdict, o.LoadBefore, o.LoadAfter)
		if len(o.CPUOff) > 0 {
			p("CPU time (user + sys) of the same runs: median off %.4f s, on %.4f s, delta %+.2f%%, run-to-run stdev %.2f%%, above noise: %v.\n", o.MedianCPUOff, o.MedianCPUOn, o.CPUDeltaPct, o.CPUNoisePct, o.CPUAboveNoise)
		}
		p("`%s`\n`%s`", o.CommandOff, o.CommandOn)
	}
	for _, k := range []string{"TestTelemetryOverhead", "BenchmarkGenerate"} {
		if v, ok := gt[k]; ok {
			p("\n### `%s` (existing engine test, reused)\n", k)
			p("`%s` (rc %d, load %.2f to %.2f)\n\n```\n%s\n```", v.Command, v.RC, v.LoadBefore, v.LoadAfter, v.Output)
		}
	}
	if st != nil {
		p("\n## Stream mode (`--rate`): highest rate delivered within 2%% of target\n")
		p("%.0f-second probes to `/dev/null` with `--late 0 --duplicates 0 --scenarios none`; delivered = events / (wall - process start-up). Doubling to bracket, then 4 bisection steps. Late deliveries, duplicate re-deliveries and scenario events are scheduled partly past the window end, so with them on a run finishes up to about 5%% late. That is delivery-order design, not pacing, and would read as a shortfall here (see the PR).\n", st.ProbeSeconds)
		capNote := ""
		if st.Capped {
			capNote = " (hit the 8M/s probe cap, not a limit)"
		}
		p("| max sustained rate (events/s) | first failing rate | bracket | probes |\n|---|---|---|---|")
		p("| %s%s | %s | %s | %d |\n", num(float64(st.MaxSustained), 0), capNote, num(float64(st.FirstFailing), 0), num(float64(st.Bracket), 0), len(st.Probes))
		p("Probe detail (rate, delivered, ok, load):\n")
		for _, pr := range st.Probes {
			p("* %s -> %s/s, ok=%v, load %.2f", num(float64(pr.Rate), 0), num(pr.Delivered, 0), pr.OK, pr.Load)
		}
	}
	return b.String() + "\n"
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func list(x []float64) string {
	var s []string
	for _, v := range x {
		s = append(s, strconv.FormatFloat(v, 'f', 3, 64))
	}
	return strings.Join(s, ", ")
}

// waitQuiet waits (up to max) for the 1-minute load average to fall below threshold. Stream probes measure
// scheduling as much as throughput, so on a shared machine they are only meaningful when it is quiet. It logs
// what it saw; the per-probe load is recorded either way.
func waitQuiet(maxWait time.Duration, threshold float64) {
	deadline := time.Now().Add(maxWait)
	for load() >= threshold && time.Now().Before(deadline) {
		log.Printf("waiting for load average < %.0f (now %.1f)", threshold, load())
		time.Sleep(15 * time.Second)
	}
}

// joinAny joins a string list that is either fresh ([]string) or read back from throughput.json ([]any).
func joinAny(v any) string {
	switch l := v.(type) {
	case []string:
		return strings.Join(l, ", ")
	case []any:
		s := make([]string, len(l))
		for i, x := range l {
			s[i] = fmt.Sprint(x)
		}
		return strings.Join(s, ", ")
	}
	return fmt.Sprint(v)
}

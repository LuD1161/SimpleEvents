package scenario

import (
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// corpusSources returns every fixture's bytes: the seeds of the fuzzers.
func corpusSources(t testing.TB) [][]byte {
	t.Helper()
	var out [][]byte
	for _, dir := range []string{"valid", "valid_unverified", "mutations", "r3bad"} {
		files, _ := filepath.Glob(filepath.Join("testdata", dir, "*.yaml"))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, b)
		}
	}
	return out
}

func fuzzOptions(t testing.TB) Options {
	frag, err := os.ReadFile(filepath.Join("testdata", "valid", "assume_role.fragment.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return Options{ReadFragment: func(name string) (string, []byte, error) {
		return name + ".fragment.yaml", frag, nil
	}}
}

// FuzzCheck: no input makes the checker panic.
func FuzzCheck(f *testing.F) {
	for _, b := range corpusSources(f) {
		f.Add(b)
	}
	reg := testRegistry(f)
	opts := fuzzOptions(f)
	f.Fuzz(func(t *testing.T, src []byte) {
		r := Check(reg, "fuzz.scenario.yaml", src, opts)
		if r.OK() {
			r.Plan(nil, PlanOptions{})
		}
	})
}

// tokens are values a mutation may write in place of another: names, types, references, times and literals.
var fuzzTokens = []string{"start", "each", "t0", "t0 + 1m", "after_all(a, b)", "1h", "0s..5m", "-1", "0", "300", "yes", "null",
	"true", "aws.s3.bucket.b", "person.eng", "aws.iam.access_key.old", "aws.iam.user.svc", "aws.sts.session.sess.expires",
	"opened.aws.s3.bucket.b[2]", "caller.thief", "{prev: aws.iam.policy_version.v, back: 9}", "{one_of: []}", "[]", "{}",
	"derived", "auth_rejected", "expired", "public_read", "aws.s3.DeleteBucket", "core.person.leave", "{index: {min: 2}}",
	"{not: {not: {not: {not: x}}}}", "&a", "*a", "<<: {}", "\"{hex:4}\"", "{hex:3}", "1e9d", "0.5s"}

// mutate makes one random edit to a fixture: drop, duplicate or swap lines, or replace a value with a token.
func mutate(r *rand.Rand, src []byte) []byte {
	lines := strings.Split(string(src), "\n")
	for n := 1 + r.IntN(3); n > 0 && len(lines) > 1; n-- {
		i := r.IntN(len(lines))
		switch r.IntN(5) {
		case 0:
			lines = append(lines[:i], lines[i+1:]...)
		case 1:
			lines = append(lines[:i+1], lines[i:]...)
		case 2:
			j := r.IntN(len(lines))
			lines[i], lines[j] = lines[j], lines[i]
		default:
			l := lines[i]
			if k := strings.LastIndex(l, ": "); k >= 0 {
				rest := l[k+2:]
				end := strings.IndexAny(rest, ",}")
				if end < 0 {
					end = len(rest)
				}
				lines[i] = l[:k+2] + fuzzTokens[r.IntN(len(fuzzTokens))] + rest[end:]
			}
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

// TestFuzzMutations runs N mutated fixtures (SIMPLE_EVENTS_FUZZ_N, default 300) through the checker: no panic,
// and no file within the limits takes over 1 s (the S0 gate). It reports the slowest file.
func TestFuzzMutations(t *testing.T) {
	n := 300
	if s := os.Getenv("SIMPLE_EVENTS_FUZZ_N"); s != "" {
		n, _ = strconv.Atoi(s)
	}
	seeds := corpusSources(t)
	reg := testRegistry(t)
	opts := fuzzOptions(t)
	r := rand.New(rand.NewPCG(1, 2))
	var slowest time.Duration
	var errs, oks int
	for i := 0; i < n; i++ {
		src := mutate(r, seeds[r.IntN(len(seeds))])
		start := time.Now()
		res := Check(reg, "fuzz.scenario.yaml", src, opts)
		if res.OK() {
			res.Plan(nil, PlanOptions{})
			oks++
		} else {
			errs++
		}
		d := time.Since(start)
		if d > slowest {
			slowest = d
		}
		if d > time.Second {
			t.Fatalf("mutated file %d took %v (> 1 s):\n%s", i, d, src)
		}
	}
	t.Logf("fuzz: %d files (%d refused, %d accepted), no panic, slowest %v", n, errs, oks, slowest)
}

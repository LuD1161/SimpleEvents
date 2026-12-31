package all

// TestNoMagicRates keeps realism out of the generator's code (docs/decisions.md, "the generator encodes mechanics;
// the configuration encodes realism"). It parses every non-test Go file of sources/ and internal/cadence
// and flags a numeric literal that looks like a rate, a probability or a count:
//
//   - any floating-point literal (0.3, 1e-3): probabilities and rates are fractions;
//   - a literal compared with a uniform draw (c.Float() < 3, r.Float64() >= x);
//   - a literal passed to a random draw or a scheduling helper: Uniform, Range, Intn, IntN, Poisson, Times,
//     PersonFor, PickFree.
//
// Literals that are mechanics, not realism, are allowed below, each with the reason. A new rate, weight, count or
// gap belongs in internal/config (a key with a doc tag and a default in default.yaml), not here. Plain integers
// used as indexes, sizes of ids or loop bounds are not flagged at all: the scan aims at new magic rates, not
// every 0 or 1.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// allowed is the allowlist: "dir/file.go:function" for every literal in that function, or
// "dir/file.go:function:literal" for one literal. The reason is the value.
var allowed = map[string]string{
	// Scenario scripts: a planted attack's own steps and timing are the scenario's definition (what the attack
	// is), not the baseline's realism. They change only with the scenario and its labels.
	"aws/scenarios.go:*":                     "planted attack scripts",
	"aws/story.go:*":                         "planted attack scripts (cross-source story halves)",
	"okta/scenarios.go:*":                    "planted attack scripts",
	"okta/story.go:*":                        "planted attack scripts (cross-source story halves)",
	"stories/stories.go:*":                   "planted attack scripts (cross-source stories)",
	"gcp/gcp.go:scCIApply":                   "planted attack script",
	"gcp/scenarios.go:*":                     "planted attribution scripts (one per kind of GCP caller)",
	"stories/gcp_story.go:*":                 "planted attack scripts (cross-source story halves)",
	"aws/attrplant.go:gitlabSession":         "planted attribution case: the digit ranges of synthetic GitLab project and pipeline ids (a format)",
	"workspace/workspace.go:suspiciousLogin": "planted attack script",
	// Change stories: the story's own shape is its definition (what pitfall it plants); its timing is in
	// change_stories in the configuration.
	"aws/change.go:scSameSecond":       "the two writes are placed in the two halves of one second: the tie is the story",
	"aws/change.go:package:0.01":       "the smallest scale at which change.same_second_policy still holds its whole second (sameSecondMinScale)",
	"aws/change.go:scBucketRecreated":  "lifecycle transition days inside one record (record content)",
	"workspace/change.go:UserChange:0": "no busy horizon: a single event",
	"workspace/file.go:FileRecord:0":   "no busy horizon: a single event of a scenario file",
	// The example source is a template for authors of new sources, not part of the generated company.
	"example/example.go:*": "template source",
	// Record content: identifiers, versions, sizes and policy documents inside one record. They make a record
	// look real; they do not decide what or how much is generated.
	"aws/changes.go:inlineDoc":                 "which actions and resources one inline policy document lists",
	"aws/changes.go:statefulOp":                "content of one write: package size, byte values",
	"aws/changes.go:serviceUser":               "ticket number on a tag",
	"aws/shape.go:b64":                         "byte values of a random identifier",
	"aws/shape.go:s3EventData":                 "content of one S3 call: its duration in milliseconds and the bytes it moved",
	"aws/apirun.go:apiValue:1":                 "an API run's request span (S3's startTime before endTime): the baseline's S3 call duration in milliseconds (s3EventData)",
	"aws/apirun.go:apiValue:250":               "an API run's request span (S3's startTime before endTime): the baseline's S3 call duration in milliseconds (s3EventData)",
	"aws/apirun.go:apiID:256":                  "byte values of a random identifier (the b64 kind: the base64 of random bytes)",
	"aws/apirun.go:apiDrawName:256":            "an instance's private address is one of the default VPC's /16 block: the third octet's 256 values",
	"aws/apirun.go:apiDrawName:254":            "the fourth octet's 254 host values (the block's network and broadcast addresses are left out), offset past 0",
	"aws/apirun.go:apiDrawName:16":             "a subnet of the default VPC is one of the sixteen /20 blocks of its /16 block: the third octet is a multiple of 16 (a format)",
	"aws/baseline.go:opFor":                    "content of a scenario write: tag values, parameter version",
	"aws/baseline.go:startExecution:0.25":      "a quarter of executions name a version or alias of the machine: the shape of how the callers address it (record content)",
	"aws/record.go:record":                     "creationDate of a session first seen mid-way: minutes to hours before the call",
	"github/org.go:workflowRun":                "run ids and run numbers; the duration of a run before its completion record",
	"github/org.go:personAction":               "pull request numbers start somewhere in the repository's history",
	"okta/okta.go:lowerB32:32":                 "the base32 alphabet's size",
	"aws/services.go:s3ObjectKey:1000":         "the range of the part number in an object key, written as five digits (record content: a format)",
	"aws/actors.go:workload:1":                 "at least one task: a guard, the count is aws.baseline.workloads.ecs_tasks",
	"github/org.go:orgAdmin:0":                 "no busy horizon: a single event",
	"github/org.go:tokenRequest:0":             "no busy horizon: the request is a single event by the requester",
	"workspace/workspace.go:adminChange:0":     "no busy horizon: a single event",
	"okta/lookalikes.go:temporaryAdminGrant:0": "no busy horizon: the grant and the revocation are single events hours apart",
	"gcp/lookalikes.go:debugSink:60":           "unit conversion: keep_minutes to seconds",
	"gcp/network.go:nextFlow:1":                "a draw among the other settings: n-1 of them, offset past the current one",
	"gcp/serverless.go:nextMemory:1":           "a draw among the other limits: n-1 of them, offset past the current one",
	"gcp/gke.go:gkeBatchNodePool:60":           "unit conversion: keep_minutes to seconds",
	"gcp/gke.go:gkeTestCluster:60":             "unit conversion: keep_minutes to seconds",
	"gcp/gke.go:otherIndex:1":                  "a draw over the n-1 indices other than the current one",
	// Scheduling mechanics.
	"cadence/cadence.go:package:52.0": "unit conversion: 52 weeks in 12 months",
	"cadence/cadence.go:package:12.0": "unit conversion: 52 weeks in 12 months",
	"cadence/cadence.go:IntIn:1":      "an inclusive range has max-min+1 values",
	"cadence/cadence.go:Times":        "rejection-sampling bound before the uniform fallback (the count is never cut)",
	"cadence/cadence.go:dayShares":    "the activity table's resolution (15 minutes) and the even split of an all-quiet week",
	"cadence/cadence.go:count":        "phase from 53 random bits",
	"cadence/cadence.go:Warnings":     "the -n suggestion: an assumed two events for a sequence nobody started, and a margin of 2",
	"cadence/cadence.go:unfinished":   "the -n suggestion, as Warnings makes it: an assumed two events for a sequence nobody started, and a margin of 2",
	"cadence/cadence.go:roundUp":      "rounding of the suggested -n to two significant digits",
}

func TestNoMagicRates(t *testing.T) {
	var bad []string
	for _, root := range []string{"..", filepath.Join("..", "..", "internal", "cadence")} {
		if _, err := os.Stat(root); os.IsNotExist(err) {
			continue
		}
		err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err == nil && info.IsDir() && info.Name() == "conformance" {
				return filepath.SkipDir // vendor-typed checks: test-only, no rates
			}
			if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			if name := info.Name(); name == "sanity.go" || name == "catalog.go" {
				return nil // a source's record checks and event documentation: tolerances and text, not generation
			}
			rel := filepath.ToSlash(filepath.Join(filepath.Base(filepath.Dir(path)), filepath.Base(path)))
			fs := token.NewFileSet()
			f, perr := parser.ParseFile(fs, path, nil, 0)
			if perr != nil {
				return perr
			}
			for _, d := range f.Decls {
				fn := "package"
				if fd, ok := d.(*ast.FuncDecl); ok {
					fn = fd.Name.Name
				}
				for _, lit := range suspects(d) {
					if allowedLit(rel, fn, lit.Value) {
						continue
					}
					bad = append(bad, fs.Position(lit.Pos()).String()+" in "+fn+": "+lit.Value)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(bad)
	for _, b := range bad {
		t.Errorf("numeric literal that looks like a rate, probability or count; make it a configuration key (or add it to the allowlist with the reason it is mechanics): %s", b)
	}
}

func allowedLit(rel, fn, lit string) bool {
	for _, k := range []string{rel + ":" + fn + ":" + lit, rel + ":" + fn, rel + ":*"} {
		if _, ok := allowed[k]; ok {
			return true
		}
	}
	return false
}

var drawCalls = map[string]bool{"Uniform": true, "Range": true, "Intn": true, "IntN": true, "Poisson": true, "Times": true,
	"PersonFor": true, "PickFree": true}

// suspects lists the literals of n that the rules above flag.
func suspects(n ast.Node) []*ast.BasicLit {
	var out []*ast.BasicLit
	seen := map[*ast.BasicLit]bool{}
	add := func(e ast.Expr) {
		ast.Inspect(e, func(m ast.Node) bool {
			if l, ok := m.(*ast.BasicLit); ok && (l.Kind == token.INT || l.Kind == token.FLOAT) && !seen[l] {
				seen[l] = true
				out = append(out, l)
			}
			return true
		})
	}
	ast.Inspect(n, func(m ast.Node) bool {
		switch x := m.(type) {
		case *ast.BasicLit:
			if x.Kind == token.FLOAT && !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		case *ast.BinaryExpr:
			if isDraw(x.X) {
				add(x.Y)
			} else if isDraw(x.Y) {
				add(x.X)
			}
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && drawCalls[sel.Sel.Name] {
				for _, a := range x.Args {
					add(a)
				}
			}
		}
		return true
	})
	return out
}

// isDraw reports whether e is a uniform draw: a call of Float or Float64.
func isDraw(e ast.Expr) bool {
	c, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := c.Fun.(*ast.SelectorExpr)
	return ok && (sel.Sel.Name == "Float" || sel.Sel.Name == "Float64")
}

// The scan itself catches the shapes it promises to and leaves plain indexes alone.
func TestMagicRateScanCatches(t *testing.T) {
	src := `package x
func f(c *C, xs []int) {
	if c.Float() < 0.08 { }
	_ = c.Uniform(5, 60)
	_ = c.Intn(3) == 0
	if r.Float64() >= 2 { }
	_ = xs[0] + len(xs) - 1
}`
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range suspects(f) {
		got = append(got, l.Value)
	}
	if strings.Join(got, " ") != "0.08 5 60 3 2" {
		t.Fatalf("flagged %v, want 0.08 5 60 3 2", got)
	}
}

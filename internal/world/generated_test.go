package world

import (
	"regexp"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

func bulkConfig() *config.Config {
	c := config.Default()
	c.AWS.GenerateResources = []config.AWSGenerated{
		{Account: "prod", Type: "iam_role", Count: 300, ManagedShare: 0.5},
		{Account: "prod", Type: "instance", Count: 1000, ManagedShare: 0.25},
		{Account: "staging", Type: "security_group", Count: 200, ManagedShare: 1},
		{Account: "staging", Type: "state_machine", Count: 200, ManagedShare: 1},
	}
	c.AWS.WorkloadRoles = 5
	return c
}

func TestGeneratedResources(t *testing.T) {
	t.Parallel()
	w, err := New(bulkConfig())
	if err != nil {
		t.Fatal(err)
	}
	def := Default()
	count := func(w *World, kind, acct string) (n, managed int) {
		for _, r := range w.Res(kind, Query{Account: acct}) {
			n++
			if r.Managed {
				managed++
			}
		}
		return n, managed
	}
	for _, tc := range []struct {
		kind, acct  string
		add         int
		minM, maxM  int
		nameFormat  *regexp.Regexp
		addsManaged bool
	}{
		{"aws_iam_role", w.AWSProd, 300 + 5, 5 + 120, 5 + 180, regexp.MustCompile(`^[a-z]+-[a-z]+(-\d+)?(-handler)?-role(-[0-9a-f]{8})?$`), true},
		{"aws_instance", w.AWSProd, 1000, 200, 300, regexp.MustCompile(`^i-0[0-9a-f]{16}$`), true},
		{"aws_security_group", w.AWSStaging, 200, 200, 200, regexp.MustCompile(`^sg-0[0-9a-f]{16}$`), true},
		{"aws_states_state_machine", w.AWSStaging, 200, 200, 200, regexp.MustCompile(`^[a-z]+-[a-z]+(-\d+)?-workflow$`), true},
		{"aws_lambda_function", w.AWSStaging, 5, 5, 5, regexp.MustCompile(`^[a-z]+-[a-z]+-handler$`), true},
	} {
		n0, m0 := count(def, tc.kind, tc.acct)
		n, m := count(w, tc.kind, tc.acct)
		if n-n0 != tc.add {
			t.Errorf("%s in %s: %d added, want %d", tc.kind, tc.acct, n-n0, tc.add)
		}
		if m-m0 < tc.minM || m-m0 > tc.maxM {
			t.Errorf("%s in %s: %d added managed, want [%d, %d]", tc.kind, tc.acct, m-m0, tc.minM, tc.maxM)
		}
		seen := map[string]bool{}
		for i, r := range w.Res(tc.kind, Query{Account: tc.acct}) {
			if seen[r.Name] {
				t.Errorf("%s: duplicate name %s", tc.kind, r.Name)
			}
			seen[r.Name] = true
			if i >= n0 && !tc.nameFormat.MatchString(r.Name) {
				t.Errorf("%s: name %q is not in the expected form", tc.kind, r.Name)
			}
			if !strings.Contains(r.ARN, r.Account) || !strings.HasSuffix(r.ARN, r.Name) {
				t.Errorf("%s: ARN %q does not name %s in %s", tc.kind, r.ARN, r.Name, r.Account)
			}
		}
	}
	for _, id := range w.AWSAccountIDs {
		roles := w.AWSWorkloadRoles[id]
		if len(roles) != 5 {
			t.Fatalf("%s: %d workload roles, want 5", id, len(roles))
		}
		for _, r := range roles {
			if len(w.Res("aws_iam_role", Query{Account: id})) == 0 || !hasName(w, "aws_iam_role", id, r) {
				t.Errorf("%s: workload role %s is not a resource of the account", id, r)
			}
			if fn := r[:strings.LastIndex(r, "-role-")]; !hasName(w, "aws_lambda_function", id, fn) {
				t.Errorf("%s: workload function %s is not a resource of the account", id, fn)
			}
		}
	}
	// The world is not seeded: the same configuration gives the same names.
	w2, _ := New(bulkConfig())
	if a, b := w.Res("aws_instance", Query{}), w2.Res("aws_instance", Query{}); a[len(a)-1].ARN != b[len(b)-1].ARN {
		t.Error("generated resources differ between two builds of one configuration")
	}
	if def.AWSWorkloadRoles != nil {
		t.Error("the default world has no workload roles")
	}
}

func hasName(w *World, kind, acct, name string) bool {
	for _, r := range w.Res(kind, Query{Account: acct}) {
		if r.Name == name {
			return true
		}
	}
	return false
}

func TestGenBaseIsUnique(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for i := range 1000 {
		b := config.GeneratedBase(i)
		if seen[b] {
			t.Fatalf("GeneratedBase(%d) = %q repeats", i, b)
		}
		seen[b] = true
	}
}

func TestResShared(t *testing.T) {
	t.Parallel()
	w := Default()
	for _, q := range []Query{{}, {Account: w.AWSProd}, {Managed: Managed(true)}, {Managed: Managed(false)}} {
		a, b := w.ResShared("aws_iam_role", q), w.Res("aws_iam_role", q)
		if len(a) != len(b) || cap(a) != len(a) {
			t.Errorf("%+v: shared %d (cap %d), Res %d", q, len(a), cap(a), len(b))
		}
		if len(w.ResShared("aws_iam_role", q)) != len(a) {
			t.Errorf("%+v: second call differs", q)
		}
	}
}

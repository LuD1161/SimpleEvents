package aws

import (
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// Without resource_skew a pick draws exactly what the uniform pick drew, so default output does not move.
func TestSkewIndexUniformMatchesPick(t *testing.T) {
	t.Parallel()
	a, b := sdktest.Ctx(3), sdktest.Ctx(3)
	for range 1000 {
		if x, y := skewIndex(a, 17), b.Intn(17); x != y {
			t.Fatalf("skewIndex drew %d where the uniform pick drew %d", x, y)
		}
	}
}

func TestSkewIndexFavoursLowRanks(t *testing.T) {
	t.Parallel()
	w, err := sdktest.NewWorld(func(c *cfg.Config) { c.AWS.ResourceSkew = 1 })
	if err != nil {
		t.Fatal(err)
	}
	c := sdktest.Ctx(4)
	c.World = w
	const n, draws = 1000, 50000
	hits := make([]int, n)
	for range draws {
		k := skewIndex(c, n)
		if k < 0 || k >= n {
			t.Fatalf("index %d out of [0, %d)", k, n)
		}
		hits[k]++
	}
	// Zipf with s=1 over 1000 ranks: rank 1 takes 1/H(1000), about 13%; rank 2 half of that.
	if share := float64(hits[0]) / draws; share < 0.11 || share > 0.16 {
		t.Errorf("rank 1 took %.3f of draws, want about 0.13", share)
	}
	if hits[1] >= hits[0] || hits[n-1] >= hits[1] {
		t.Errorf("hits do not fall with rank: %d, %d, ..., %d", hits[0], hits[1], hits[n-1])
	}
	if skewIndex(c, 1) != 0 {
		t.Error("a single resource is always index 0")
	}
}

// With workload_roles, Lambda and ECS calls spread over the account's workload roles; a Lambda session is the
// role's function.
func TestWorkloadRolesSpread(t *testing.T) {
	t.Parallel()
	w, err := sdktest.NewWorld(func(c *cfg.Config) { c.AWS.WorkloadRoles = 8; c.AWS.ResourceSkew = 1 })
	if err != nil {
		t.Fatal(err)
	}
	c := sdktest.Ctx(6)
	c.World = w
	acct := prod(c)
	roles := map[string]bool{}
	for i := range 400 {
		svc := "lambda"
		if i%2 == 1 {
			svc = "ecs_task"
		}
		a := workload(c, end, svc, acct)
		arn := a.Identity["arn"].(string)
		parts := strings.Split(arn, "/")
		role, session := parts[1], parts[2]
		roles[role] = true
		if svc == "lambda" && !strings.HasPrefix(role, session+"-role-") {
			t.Errorf("lambda session %q does not name role %q's function", session, role)
		}
		if svc == "ecs_task" && len(session) != 32 {
			t.Errorf("ecs session %q is not a task id", session)
		}
	}
	if len(roles) < 6 {
		t.Errorf("400 calls used %d of 8 workload roles", len(roles))
	}
	for r := range roles {
		if !slices.Contains(w.AWSWorkloadRoles[acct], r) {
			t.Errorf("role %s is not a workload role of %s", r, acct)
		}
	}
}

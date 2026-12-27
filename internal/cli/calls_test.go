package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

// calls lists every AWS call with where it can be used, filters by use, prints JSON, and refuses an unknown
// source or use.
func TestCallsCommand(t *testing.T) {
	r := run(t, "calls")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	lines := strings.Split(strings.TrimSpace(r.out), "\n")
	if len(lines) < 1000 || !strings.HasPrefix(lines[0], "CALL") {
		t.Fatalf("%d lines, first %q", len(lines), lines[0])
	}
	for _, want := range []string{
		"ec2:DescribeInstances", // a catalog read, also captured
		"ecr:BatchGetImage",     // a captured read
		"ecr:PutImage",          // a captured write: coverage only
	} {
		if !strings.Contains(r.out, "\n"+want+" ") {
			t.Errorf("%s not listed", want)
		}
	}
	if !strings.Contains(r.err, "in the mix") {
		t.Errorf("no summary on stderr: %q", r.err)
	}

	j := run(t, "calls", "--where", "mix", "--json")
	if j.code != 0 {
		t.Fatalf("exit %d: %s", j.code, j.err)
	}
	mix := map[string]string{}
	type use struct {
		Call, Scenario string
		Mix            []string
		Coverage       bool
	}
	for _, l := range strings.Split(strings.TrimSpace(j.out), "\n") {
		var u use
		if err := json.Unmarshal([]byte(l), &u); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
		mix[u.Call] = strings.Join(u.Mix, ",")
	}
	if mix["ec2:DescribeInstances"] != "reads,captured" || mix["ecr:BatchGetImage"] != "captured" || mix["ecr:PutImage"] != "" {
		t.Errorf("mix uses: DescribeInstances %q, BatchGetImage %q, PutImage %q", mix["ec2:DescribeInstances"], mix["ecr:BatchGetImage"], mix["ecr:PutImage"])
	}

	s := run(t, "calls", "--where", "scenario")
	if !strings.Contains(s.out, "aws.ecr.BatchGetImage") || !strings.Contains(s.out, "aws.s3.ListBuckets") || strings.Contains(s.out, "\necr:PutImage ") {
		t.Error("scenario listing lacks a captured or hand action, or lists a write")
	}
	if c := run(t, "calls", "--where", "coverage"); !strings.Contains(c.out, "\necr:PutImage ") {
		t.Error("coverage listing lacks a captured write")
	}
	for _, args := range [][]string{{"calls", "--source", "gcp"}, {"calls", "--where", "nowhere"}} {
		if e := run(t, args...); e.code != 2 {
			t.Errorf("%v: exit %d", args, e.code)
		}
	}
}

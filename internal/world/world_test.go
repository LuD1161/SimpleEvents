package world

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestOktaIDStableAndShaped(t *testing.T) {
	a := (Person{Handle: "alice", Name: "Alice Example", Domain: "example.com"}).OktaID()
	if a != (Person{Handle: "alice"}).OktaID() || len(a) != 20 || !strings.HasPrefix(a, "00u") {
		t.Fatalf("bad okta id %q", a)
	}
	if a == (Person{Handle: "bob"}).OktaID() {
		t.Fatal("ids must differ per person")
	}
	if got := (Person{Handle: "alice", Name: "Alice Example"}).DisplayName(); got != "Alice Example" {
		t.Fatal(got)
	}
}

func TestWorldContents(t *testing.T) {
	w := Default()
	if len(w.People) != 17 || len(w.Offboarded) != 1 || w.Offboarded[0].Handle != "mallory" || len(w.ActivePeople) != 16 {
		t.Fatalf("people: %d active %d offboarded %d", len(w.People), len(w.ActivePeople), len(w.Offboarded))
	}
	if n := len(w.Res("aws_s3_bucket", Query{})); n != 8 {
		t.Fatalf("buckets: %d", n)
	}
	if n := len(w.Res("aws_s3_bucket", Query{Account: "111111111111", Managed: Managed(false)})); n != 1 {
		t.Fatalf("unmanaged prod buckets: %d", n)
	}
	if n := len(w.Res("aws_security_group", Query{Region: "eu-west-1"})); n != 2 {
		t.Fatalf("eu sg: %d", n)
	}
	for _, r := range w.Resources {
		if strings.Contains(r.ARN, "arn:aws") && !strings.Contains(r.ARN, "111111111111") && !strings.Contains(r.ARN, "222222222222") && !strings.HasPrefix(r.ARN, "arn:aws:s3:::") {
			t.Errorf("non-synthetic ARN %s", r.ARN)
		}
	}
}

func TestDescribeAndTerraform(t *testing.T) {
	w := Default()
	b, err := json.Marshal(w.Describe())
	if err != nil || !strings.Contains(string(b), `"owner_tag":null`) || !strings.Contains(string(b), "mallory@example.com") {
		t.Fatalf("describe: %v %s", err, b[:200])
	}
	states := w.TerraformStates()
	if len(states) != 4 {
		t.Fatalf("want 2 AWS accounts + 2 GCP projects, got %d", len(states))
	}
	managed := 0
	for _, r := range w.Resources {
		if r.Managed {
			managed++
		}
	}
	got := 0
	for _, s := range states {
		got += len(s.State.Resources)
		if s.State.Version != 4 || len(s.State.Lineage) != 36 {
			t.Errorf("state header: %+v", s.State)
		}
	}
	if got != managed {
		t.Fatalf("state resources %d != managed %d", got, managed)
	}
	if states[0].Key != "111111111111" || states[2].Key != "example-prod-111111" {
		t.Fatalf("state order: %s %s", states[0].Key, states[2].Key)
	}
	if !strings.HasSuffix(states[2].State.Lineage, "-example-prod") {
		t.Fatalf("lineage %s", states[2].State.Lineage)
	}
}

package schemas

import "testing"

func TestEverySchemaLoads(t *testing.T) {
	r, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"aws:1", "gcp:1", "github:1", "okta:1", "workspace:1"}
	got := r.Providers()
	if len(got) != len(want) {
		t.Fatalf("providers = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("providers = %v, want %v", got, want)
		}
	}
}

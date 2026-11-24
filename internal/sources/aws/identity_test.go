package aws

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Routine traffic must not look like a new key or a new address every call: a long-lived IAM user keeps one access
// key for the run, a person calls from a few addresses, and an IAM Identity Center session keeps its key for the
// session. Scenario events use fresh keys, so "new key for this user" detections fire on them only.
func TestBaselineIdentitiesAreStable(t *testing.T) {
	evs := run(t, 20000, 1, 1)
	owned := ownedUser(t)
	baseKeys, scenKeys := map[string]bool{}, map[string]bool{}
	ipsByPerson := map[string]map[string]bool{}
	ssoKeys, ssoEvents := map[string]bool{}, 0
	for _, e := range evs {
		id := ident(e)
		base := e.Label.Scenario == "baseline"
		if str0(id, "type") == "IAMUser" && str0(id, "userName") == owned {
			if base {
				baseKeys[str0(id, "accessKeyId")] = true
			} else {
				scenKeys[str0(id, "accessKeyId")] = true
			}
		}
		if base && e.Label.Attribution.Kind == "person" && e.Label.Attribution.Confidence == "high" {
			p := e.Label.Attribution.Value
			if ipsByPerson[p] == nil {
				ipsByPerson[p] = map[string]bool{}
			}
			ipsByPerson[p][str0(rec(e), "sourceIPAddress")] = true
			ssoKeys[str0(id, "accessKeyId")] = true
			ssoEvents++
		}
	}
	if len(baseKeys) != 1 {
		t.Fatalf("baseline IAM user %s must keep one access key for the run, got %d", owned, len(baseKeys))
	}
	if len(scenKeys) == 0 {
		t.Fatal("no scenario event by the owned IAM user; the test needs one")
	}
	for k := range scenKeys {
		if baseKeys[k] {
			t.Fatalf("scenario key %s is the baseline key: a new-key detection would have nothing to find", k)
		}
	}
	perPerson := world.Default().Identities.PersonIPs
	for p, ips := range ipsByPerson {
		if len(ips) > perPerson {
			t.Errorf("%s calls from %d addresses in baseline traffic, want at most %d", p, len(ips), perPerson)
		}
	}
	if len(ssoKeys)*2 > ssoEvents {
		t.Errorf("%d session keys for %d session calls: sessions are not reusing their keys", len(ssoKeys), ssoEvents)
	}
}

func ownedUser(t *testing.T) string {
	t.Helper()
	return world.Default().OwnedIamUser().Name
}

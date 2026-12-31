package aws

import (
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// reusedKeyWorld is the default world with the reused-access-key case planned. A copy, so the shared default is
// left as it is.
func reusedKeyWorld(t *testing.T) *sdk.World {
	t.Helper()
	perDay := 24.0
	w, err := sdktest.NewWorld(func(c *cfg.Config) {
		c.AWS.Events.ReusedAccessKey = &cfg.AWSReusedAccessKey{Rate: cfg.Rate{PerDay: &perDay}}
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// reusedKeyCase drives one reused-key case (unit 0 prod, 1 staging) to its end over slots twelve seconds apart
// after the gap each step asks for, and returns its events.
func reusedKeyCase(t *testing.T, w *sdk.World, unit int, seed int64) []sdk.Ev {
	t.Helper()
	sp := reusedKeySpec(t, w)
	c := sdk.NewCtx(seed, w)
	seq := sp.Make(c.RNG, float64(apiSweepStart), unit)
	ts := float64(apiSweepStart)
	var out []sdk.Ev
	for range 100 {
		e, gap, done := seq.Next(c, ts)
		if e.Record != nil {
			out = append(out, e)
		}
		if done {
			return out
		}
		ts += gap + 12
	}
	t.Fatal("reused_access_key case never ended")
	return nil
}

// reusedKeySpec is the planned events.reused_access_key spec, failing the test when it is not planned.
func reusedKeySpec(t *testing.T, w *sdk.World) cadence.Spec {
	t.Helper()
	for _, sp := range plan(w) {
		if sp.Kind == "events.reused_access_key" {
			return sp
		}
	}
	t.Fatal("events.reused_access_key is not planned")
	return cadence.Spec{}
}

// accessKeyID reads userIdentity.accessKeyId from a record.
func accessKeyID(e sdk.Ev) string { return str(sub(rec(e), "userIdentity"), "accessKeyId") }

// sessionRoleARN reads userIdentity.sessionContext.sessionIssuer.arn (the role the session assumed).
func sessionRoleARN(e sdk.Ev) string {
	return str(sub(sub(sub(rec(e), "userIdentity"), "sessionContext"), "sessionIssuer"), "arn")
}

// The default configuration plans no reused-key case, so its output is the same as before the key existed.
func TestReusedAccessKeyOffByDefault(t *testing.T) {
	t.Parallel()
	if sdktest.World().AWS.Events.ReusedAccessKey != nil {
		t.Fatal("the default configuration plans a reused access key")
	}
	for _, sp := range plan(sdktest.World()) {
		if sp.Kind == "events.reused_access_key" {
			t.Fatal("events.reused_access_key planned by default")
		}
	}
}

// A reused-key case logs the first role session and its write. After expiry it logs another session of the second
// role with a different key, but the actual second session's AssumeRole record is absent and its write reuses the
// first session's key. The answer key attributes each write to its own actor, so a key-only join gets the second
// write wrong while an ARN-aware join can use the logged session with the matching ARN.
func TestReusedAccessKeyWrongLink(t *testing.T) {
	t.Parallel()
	w := reusedKeyWorld(t)
	for seed := int64(1); seed <= 20; seed++ {
		unit := int(seed % 2)
		evs := reusedKeyCase(t, w, unit, seed)
		if len(evs) != 4 {
			t.Fatalf("seed %d: %d events, want AssumeRole, write, logged second-role session, write", seed, len(evs))
		}
		assume1, read1, assume2, read2 := evs[0], evs[1], evs[2], evs[3]
		for i, e := range []sdk.Ev{read1, read2} {
			if n := str(rec(e), "eventName"); n != "PutParameter" {
				t.Fatalf("seed %d: session %d write is %s, want PutParameter", seed, i+1, n)
			}
		}
		for i, e := range []sdk.Ev{assume1, assume2} {
			if n := str(rec(e), "eventName"); n != "AssumeRole" {
				t.Fatalf("seed %d: session %d opener is %s, want AssumeRole", seed, i+1, n)
			}
		}

		// (a) the same key id is on both sessions' reads, under two different roles, non-overlapping in time.
		key := accessKeyID(read1)
		if key == "" || key != accessKeyID(read2) {
			t.Fatalf("seed %d: reads carry different key ids: %q vs %q", seed, key, accessKeyID(read2))
		}
		loggedARN := str(sub(sub(rec(assume2), "responseElements"), "assumedRoleUser"), "arn")
		loggedKey := str(sub(sub(rec(assume2), "responseElements"), "credentials"), "accessKeyId")
		if loggedKey == key || loggedARN != str(ident(read2), "arn") {
			t.Fatalf("seed %d: second session record should log the same ARN with a different key", seed)
		}
		role1, role2 := sessionRoleARN(read1), sessionRoleARN(read2)
		if role1 == role2 || !strings.Contains(role1, ":role/") || !strings.Contains(role2, ":role/") {
			t.Fatalf("seed %d: roles %s and %s, want two distinct roles", seed, role1, role2)
		}
		firstExpiry := str(sub(sub(rec(assume1), "responseElements"), "credentials"), "expiration")
		secondCreation := str(sub(sub(sub(rec(read2), "userIdentity"), "sessionContext"), "attributes"), "creationDate")
		if firstExpiry == "" || secondCreation == "" || firstExpiry >= secondCreation {
			t.Fatalf("seed %d: first session expiry %s is not before second session creation %s", seed, firstExpiry, secondCreation)
		}

		// (b) truth attributes each write to its own session's actor; the second session is the real owner of the
		// key at that time, so its attribution differs from the first's.
		truth1, truth2 := read1.Label.Attribution, read2.Label.Attribution
		if truth1 == nil || truth2 == nil {
			t.Fatalf("seed %d: a read has no attribution", seed)
		}
		wantRole := strings.SplitN(strings.SplitN(role2, ":role/", 2)[1], "/", 2)[0]
		if viaRole(truth2) != wantRole {
			t.Fatalf("seed %d: second write attributed via %v, want role/%s", seed, truth2.Via, wantRole)
		}
		// (b2) the truth rows the scorer reads carry each session's own actor; a key-id-only join names the
		// first session's actor on the second write, which the scorer counts as a wrong link.
		if len(read1.Changes) != 1 || len(read2.Changes) != 1 {
			t.Fatalf("seed %d: changes %d and %d, want one truth row per write", seed, len(read1.Changes), len(read2.Changes))
		}
		who1 := read1.Changes[0].ActorEntity
		who2 := read2.Changes[0].ActorEntity
		if who1 == "" || who2 == "" || who1 == who2 {
			t.Fatalf("seed %d: truth actors %q and %q, want two different people", seed, who1, who2)
		}
		if want := sdk.PersonKey(truth2.Value); who2 != want {
			t.Fatalf("seed %d: second truth actor %q, want %q", seed, who2, want)
		}
		if want := sdk.PersonKey(truth1.Value); read2.Changes[0].ActorNot != want {
			t.Fatalf("seed %d: second truth row must forbid the first session's actor: got %q, want %q", seed, read2.Changes[0].ActorNot, want)
		}
		if truth1.Value == truth2.Value && viaRole(truth1) == viaRole(truth2) {
			t.Fatalf("seed %d: the two sessions have the same attribution %s via %s", seed, truth1.Value, viaRole(truth1))
		}

		// (c) a key-id-only join attributes every event with key to one actor: the first session's (first seen).
		// It matches the truth of the first read and misses the second, which is the wrong link the case shows.
		byKey := map[string]*sdk.Attribution{}
		var linked []struct {
			truth, joined *sdk.Attribution
		}
		for _, e := range []sdk.Ev{read1, read2} {
			k := accessKeyID(e)
			if byKey[k] == nil {
				byKey[k] = e.Label.Attribution // first actor seen for this key id
			}
			linked = append(linked, struct{ truth, joined *sdk.Attribution }{e.Label.Attribution, byKey[k]})
		}
		if !sameActor(linked[0].truth, linked[0].joined) {
			t.Fatalf("seed %d: the join mislabels the first read, which it should get right", seed)
		}
		if sameActor(linked[1].truth, linked[1].joined) {
			t.Fatalf("seed %d: the join named the second read correctly; the reused-key gap did not show", seed)
		}
	}
}

// viaRole is the single role an attribution was reached through, "" when there is not exactly one.
func viaRole(a *sdk.Attribution) string {
	if a == nil || len(a.Via) != 1 {
		return ""
	}
	return strings.TrimPrefix(a.Via[0], "role/")
}

// sameActor says whether two attributions name the same actor (value and the role walked to reach it).
func sameActor(a, b *sdk.Attribution) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Value == b.Value && viaRole(a) == viaRole(b)
}

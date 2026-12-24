package okta

import (
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// The sequence layer (see docs/realism-sequence-layer.md). realism_test.go compares one record's shape to the
// capture; this file checks that RELATED records form a plausible workflow: one correlation id, emitted and
// time-ordered, with a terminal event. It is test-only and reads generated records, so it does not touch the
// generator or its determinism.

// episode is the records of one correlated workflow (here, one Okta sign-in attempt), in emitted order; link is the
// shared id that grouped them.
type episode struct {
	link string
	recs []map[string]any
}

// episodesBy groups recs into episodes by keyFn (the correlation id), keeping emitted order within each and first-
// seen order between them. Records keyFn skips (ok=false) are dropped. This is the source-agnostic seed of the
// sequence layer: a gcp or workspace episode test supplies its own keyFn and generation and reuses the invariant
// helpers below.
func episodesBy(recs []map[string]any, keyFn func(map[string]any) (string, bool)) []episode {
	var order []string
	byID := map[string][]map[string]any{}
	for _, r := range recs {
		id, ok := keyFn(r)
		if !ok {
			continue
		}
		if _, seen := byID[id]; !seen {
			order = append(order, id)
		}
		byID[id] = append(byID[id], r)
	}
	out := make([]episode, 0, len(order))
	for _, id := range order {
		out = append(out, episode{link: id, recs: byID[id]})
	}
	return out
}

// byAuthnRequest keys an Okta record by the sign-in attempt it belongs to.
func byAuthnRequest(r map[string]any) (string, bool) {
	id, ok := at(r, "debugContext.debugData.authnRequestId").(string)
	return id, ok
}

// published parses a record's published time (ISO 8601 with milliseconds, as Okta sends it).
func published(t *testing.T, r map[string]any) time.Time {
	t.Helper()
	s, ok := r["published"].(string)
	if !ok {
		t.Fatalf("%v carries no published time", r["eventType"])
	}
	ts, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("published %q: %v", s, err)
	}
	return ts
}

// mixedSignIns is an MFA config that exercises every sign-in outcome (approved, denied and unanswered pushes, the
// occasional passkey and the occasional mistyped password), so episodes vary instead of all looking alike.
func mixedSignIns() cfg.OktaMFA {
	return cfg.OktaMFA{
		SecondFactors:  cfg.OktaFactors{OktaVerifyPush: 3, FIDOWebAuthn: 1},
		StepSeconds:    cfg.Range{Min: 1, Max: 5},
		AnswerSeconds:  cfg.Range{Min: 3, Max: 10},
		ExpirySeconds:  cfg.Range{Min: 60, Max: 90},
		WrongPassword:  0.2,
		PushDenied:     0.15,
		PushUnanswered: 0.1,
	}
}

// TestSignInEpisodeInvariants checks the cross-record invariants of a sign-in episode over a realistic mixed
// baseline, complementing TestSignInFactorSequences (which pins the factor-label order under single-factor configs).
// For every attempt that started in the run:
//   - published times are non-decreasing (emitted order is time order);
//   - every record shares the attempt's externalSessionId, rootSessionId (== externalSessionId) and actor.id;
//   - if a user.session.start is present it is the terminal record and carries the maximum published time.
//
// It also asserts outcome variety across episodes, a light prevalence smoke that the distribution knobs take effect.
func TestSignInEpisodeInvariants(t *testing.T) {
	t.Parallel()
	recs := make([]map[string]any, 0, 1024)
	for _, e := range runBaseline(sdk.NewCtx(5, signInsOnly(mixedSignIns())), 800, 30) {
		recs = append(recs, rec(e))
	}
	eps := episodesBy(recs, byAuthnRequest)
	if len(eps) < 20 {
		t.Fatalf("only %d sign-in episodes; expected a healthy baseline", len(eps))
	}

	started, sawStart, sawNoStart := 0, false, false
	for _, ep := range eps {
		first := ep.recs[0]
		// Only reason about attempts whose first record is the first password check; others began before the run's
		// first slot and we see a tail, not a whole episode.
		if first["eventType"] != "user.authentication.auth_via_mfa" || at(first, "outcome.result") != "SUCCESS" {
			if at(first, "debugContext.debugData.factor") != factorPassword {
				continue
			}
		}
		started++

		sess := at(first, "authenticationContext.externalSessionId")
		actor := at(first, "actor.id")
		var startIdx = -1
		prev := published(t, first)
		for i, r := range ep.recs {
			now := published(t, r)
			if now.Before(prev) {
				t.Fatalf("episode %s: record %d published %s before previous %s", ep.link,
					i, r["published"], ep.recs[i-1]["published"])
			}
			prev = now
			if at(r, "authenticationContext.externalSessionId") != sess || at(r, "actor.id") != actor {
				t.Fatalf("episode %s spans sessions or people", ep.link)
			}
			if at(r, "authenticationContext.rootSessionId") != sess {
				t.Fatalf("episode %s: rootSessionId != externalSessionId", ep.link)
			}
			if r["eventType"] == "user.session.start" {
				startIdx = i
			}
		}
		if startIdx >= 0 {
			sawStart = true
			if startIdx != len(ep.recs)-1 {
				t.Fatalf("episode %s: user.session.start is not the terminal record (index %d of %d)",
					ep.link, startIdx, len(ep.recs))
			}
			maxT := published(t, ep.recs[len(ep.recs)-1])
			for _, r := range ep.recs {
				if published(t, r).After(maxT) {
					t.Fatalf("episode %s: user.session.start does not carry the maximum published time", ep.link)
				}
			}
		} else {
			sawNoStart = true
		}
	}
	if started < 20 {
		t.Fatalf("only %d episodes started within the run", started)
	}
	// Prevalence smoke: the mixed config must yield both episodes that reach a session.start (approved/denied) and
	// episodes that never do (unanswered push). If one kind is absent, a distribution knob is not taking effect.
	if !sawStart || !sawNoStart {
		t.Fatalf("outcome variety missing: sawStart=%v sawNoStart=%v", sawStart, sawNoStart)
	}
}

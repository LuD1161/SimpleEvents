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

// classifyOutcome reads an episode's records to name its terminal outcome, so the prevalence smoke verifies what
// actually happened instead of inferring it from the absence of a session.start (which a run-boundary truncation
// would also cause). It returns ("", false) for an episode that has not reached a terminal state (still in
// progress when the run ended): no session.start and no unanswered push.
func classifyOutcome(ep episode) (kind string, terminal bool) {
	var sessionResult, pushResult string
	hasStart, hasPasskey := false, false
	for _, r := range ep.recs {
		switch r["eventType"] {
		case "user.session.start":
			hasStart = true
			sessionResult, _ = at(r, "outcome.result").(string)
		case "user.authentication.auth_via_mfa":
			switch at(r, "debugContext.debugData.factor") {
			case factorPush:
				pushResult, _ = at(r, "outcome.result").(string)
			case factorPasskey:
				hasPasskey = true
			}
		}
	}
	switch {
	case hasStart && hasPasskey && sessionResult == "SUCCESS":
		return "passkey", true
	case hasStart && sessionResult == "SUCCESS":
		return "approved", true
	case hasStart && sessionResult == "FAILURE":
		return "denied", true
	case pushResult == "UNANSWERED":
		return "unanswered", true
	}
	return "", false
}

// TestSignInEpisodeInvariants checks the cross-record invariants of a sign-in episode over a realistic mixed
// baseline, complementing TestSignInFactorSequences (which pins the factor-label order under single-factor configs).
// Nothing is silently dropped: every generated record must be keyed by an authnRequestId, and every episode must
// begin with its first password check (no run-boundary tails, as the fresh run starts every attempt within it).
// For each episode it asserts:
//   - published times are non-decreasing (emitted order is time order);
//   - every record shares the attempt's externalSessionId, rootSessionId (== externalSessionId) and actor.id;
//   - there is at most one user.session.start, and when present it is the terminal record with the maximum
//     published time.
//
// Then a prevalence smoke confirms the mixed config actually exercised the approved, denied, unanswered and passkey
// paths, classified by inspecting each terminal episode's own records (truncated in-progress episodes are excluded).
func TestSignInEpisodeInvariants(t *testing.T) {
	t.Parallel()
	recs := make([]map[string]any, 0, 1024)
	unkeyed := 0
	for _, e := range runBaseline(sdk.NewCtx(5, signInsOnly(mixedSignIns())), 800, 30) {
		r := rec(e)
		if _, ok := byAuthnRequest(r); !ok {
			unkeyed++
		}
		recs = append(recs, r)
	}
	// Every sign-in record carries its attempt's authnRequestId; an unkeyed record would be silently dropped by the
	// grouping below and hide missing coverage, so fail loudly instead.
	if unkeyed != 0 {
		t.Fatalf("%d generated record(s) carry no authnRequestId; grouping would silently drop them", unkeyed)
	}
	eps := episodesBy(recs, byAuthnRequest)
	if len(eps) < 20 {
		t.Fatalf("only %d sign-in episodes; expected a healthy baseline", len(eps))
	}

	tails := 0
	outcomes := map[string]int{}
	inProgress := 0
	for _, ep := range eps {
		first := ep.recs[0]
		if first["eventType"] != "user.authentication.auth_via_mfa" || at(first, "debugContext.debugData.factor") != factorPassword {
			// An episode whose head is not the first password check began before the run's first slot. The fresh run
			// starts every attempt within it, so this should never happen; count it rather than skip it silently.
			tails++
			continue
		}

		sess := at(first, "authenticationContext.externalSessionId")
		actor := at(first, "actor.id")
		startCount, startIdx := 0, -1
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
				startCount++
				startIdx = i
			}
		}
		if startCount > 1 {
			t.Fatalf("episode %s has %d user.session.start records; a sign-in has at most one", ep.link, startCount)
		}
		if startCount == 1 {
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
		}

		if kind, terminal := classifyOutcome(ep); terminal {
			outcomes[kind]++
		} else {
			inProgress++
		}
	}
	if tails != 0 {
		t.Fatalf("%d episode(s) did not begin with a password check; the run should start every attempt within it", tails)
	}
	// Prevalence smoke: the mixed config must actually exercise each outcome. Verified by inspecting terminal
	// episodes' records (classifyOutcome), so this claims no more than it checks; truncated in-progress episodes are
	// excluded from the count rather than miscounted as a no-start outcome.
	for _, kind := range []string{"approved", "denied", "unanswered", "passkey"} {
		if outcomes[kind] == 0 {
			t.Fatalf("mixed config never produced a %q sign-in: outcomes=%v (in-progress=%d)", kind, outcomes, inProgress)
		}
	}
}

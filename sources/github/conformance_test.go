package github

// Generated audit-log entries must look like real ones.
//
// Checked against corpus/github_real_shapes.json: the shapes (key order, JSON types, nested object keys; no values
// that identify anyone) of 228 real GitHub Enterprise Cloud organization audit-log entries captured from a
// throwaway organization on 2026-12-13 (see corpus/SOURCES.md). Each generated record is compared with the
// captured entries of the same action and the closest kind of caller (auth class).
//
// Known differences are listed below, each with its reason, so the test passes today and fails on any new
// difference. Fixing a difference also fails the test until its line is removed: these lists can only shrink.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// Field groups the known differences below share. Each is a set of keys real entries carry and generated ones do
// not (yet).
var (
	// Every captured entry made by a person or a token carries operation_type (create, modify, ...), request_id
	// and request_access_security_header (null in every capture). The generator emits none of them.
	requestFields = []string{"operation_type", "request_access_security_header", "request_id"}
	// Entries about a repository carry public_repo (false in the capture: all its repositories were private).
	repoFields = []string{"public_repo"}
	// A call made with a classic personal access token adds these; the generator models people in a browser,
	// so where the capture has the action only from a classic token, the token fields show as missing.
	classicTokenFields = []string{"hashed_token", "programmatic_access_type", "token_id", "token_scopes"}
	// The fine-grained token equivalent: no token_scopes, and the token's name in user_programmatic_access_name.
	fineGrainedTokenFields = []string{"hashed_token", "programmatic_access_type", "token_id", "user_programmatic_access_name"}
	// protected_branch.destroy carries the whole protection rule as it was before deletion.
	branchRuleFields = []string{"admin_enforced", "allow_deletions_enforcement_level", "allow_force_pushes_enforcement_level",
		"authorized_actor_names", "create_protected", "dismiss_stale_reviews_on_push", "enforcement_level",
		"ignore_approvals_from_contributors", "linear_history_requirement_enforcement_level", "lock_allows_fetch_and_merge",
		"lock_branch_enforcement_level", "merge_queue_enforcement_level", "pull_request_reviews_enforcement_level",
		"require_code_owner_review", "require_last_push_approval", "required_approving_review_count",
		"required_deployments_enforcement_level", "required_review_thread_resolution_enforcement_level",
		"required_status_checks_enforcement_level", "signature_requirement_enforcement_level",
		"strict_required_status_checks_policy"}
)

// knownDrift is how generated records of an action differ from the captured entries today. class is the
// captured auth class the action is compared with (see authClass); missing are keys real entries have and
// generated ones lack, extra the reverse. The test requires the differences to match exactly, so a new one fails
// and so does a fix until its entry here is trimmed or deleted.
type knownDrift struct {
	class          string
	missing, extra [][]string
	reason         string
}

var githubDrift = appBranchDrift()

// appBranchDrift: the branch protection entries are the remediation tool under test acting as a GitHub App
// (labelled actor_is_platform). The capture has them only from a person's classic token, so they compare with that
// shape with the caller keys swapped for an app token's. The one difference left is the address: the generator
// gives bot and app actors no actor_ip (GitHub's "Displaying IP addresses in the audit log" omits them), while the
// captured person's token call has one. Kept until an app-made branch protection entry is captured.
func appBranchDrift() map[string]knownDrift {
	out := map[string]knownDrift{}
	for _, r := range githubEventRows {
		if strings.HasPrefix(r.ID, "protected_branch.update_") || r.ID == "protected_branch.dismiss_stale_reviews" ||
			r.ID == "required_status_check.create" {
			out[r.ID] = knownDrift{class: "app(from classic_pat)", missing: [][]string{{"actor_ip", "actor_location"}},
				reason: "a GitHub App actor carries no address; captured only from a person's classic token"}
		}
	}
	return out
}

// noCorpusEntry are catalog actions the capture has no entry for, with the reason. Empty: every action the
// generator emits has a captured entry.
var noCorpusEntry = map[string]string{}

// lines is the difference lines of d, in the form shapeDiff writes them, prefixed by the class.
func (d knownDrift) lines() map[string]bool {
	out := map[string]bool{}
	for _, g := range d.missing {
		for _, k := range g {
			out[d.class+": missing "+k] = true
		}
	}
	for _, g := range d.extra {
		for _, k := range g {
			out[d.class+": extra "+k] = true
		}
	}
	return out
}

// ghShape is the shape of the captured entries of one action and auth class.
type ghShape struct {
	Count   int                 `json:"count"`
	Keys    []string            `json:"keys"`    // every key seen, in the order GitHub sends them
	Types   map[string][]string `json:"types"`   // JSON types seen per key: string, int, bool, null, object, array
	Objects map[string][]string `json:"objects"` // key set of each nested object
}

type ghCorpus struct {
	Captured string                        `json:"captured"`
	Entries  int                           `json:"entries"`
	Events   map[string]map[string]ghShape `json:"events"` // action -> auth class -> shape
}

func loadGHCorpus(t *testing.T) ghCorpus {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "corpus", "github_real_shapes.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c ghCorpus
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatalf("github_real_shapes.json: %v", err)
	}
	return c
}

// wireKeys is the top-level keys of a marshalled record in wire order, with the JSON type of each value
// (string, int, float, bool, null, object, array) and the key set of each nested object.
func wireKeys(t *testing.T, b []byte) (keys []string, types map[string]string, objects map[string][]string) {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("record is not an object: %s", b)
	}
	types, objects = map[string]string{}, map[string][]string{}
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			t.Fatal(err)
		}
		k := tok.(string)
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
		types[k] = jsonType(raw)
		if types[k] == "object" {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			objects[k] = sortedKeys(m)
		}
	}
	return keys, types, objects
}

func jsonType(raw json.RawMessage) string {
	switch raw[0] {
	case '"':
		return "string"
	case '{':
		return "object"
	case '[':
		return "array"
	case 't', 'f':
		return "bool"
	case 'n':
		return "null"
	}
	if bytes.ContainsAny(raw, ".eE") {
		return "float"
	}
	return "int"
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// shapeDiff lists how a record (keys in wire order, their types and nested key sets) differs from a captured
// shape: "missing k" (real entries have k, the record does not), "extra k", "type k: got vs [real]",
// "object k: missing/extra sub", and "order" when the shared keys come in a different order. Sorted.
func shapeDiff(keys []string, types map[string]string, objects map[string][]string, real ghShape) []string {
	var out []string
	have := map[string]bool{}
	for _, k := range keys {
		have[k] = true
	}
	realHas := map[string]bool{}
	for _, k := range real.Keys {
		realHas[k] = true
		if !have[k] {
			out = append(out, "missing "+k)
		}
	}
	var shared, realShared []string
	for _, k := range keys {
		if !realHas[k] {
			out = append(out, "extra "+k)
			continue
		}
		shared = append(shared, k)
		if !slices.Contains(real.Types[k], types[k]) {
			out = append(out, fmt.Sprintf("type %s: %s vs %v", k, types[k], real.Types[k]))
		}
		if sub, ok := objects[k]; ok {
			want := real.Objects[k]
			for _, s := range want {
				if !slices.Contains(sub, s) {
					out = append(out, fmt.Sprintf("object %s: missing %s", k, s))
				}
			}
			for _, s := range sub {
				if !slices.Contains(want, s) {
					out = append(out, fmt.Sprintf("object %s: extra %s", k, s))
				}
			}
		}
	}
	for _, k := range real.Keys {
		if have[k] {
			realShared = append(realShared, k)
		}
	}
	if !slices.Equal(shared, realShared) {
		out = append(out, "order")
	}
	sort.Strings(out)
	return out
}

// credKeys are the keys each kind of caller adds to an entry, as captured: request metadata for anyone who makes
// a request, the token fields for each token kind. The app kind (a GitHub App installation token) is captured on
// workflows.created_workflow_run: the classic token's fields without token_scopes.
var credKeys = map[string][]string{
	"web_ui":           {"request_access_security_header", "request_id"},
	"classic_pat":      {"request_access_security_header", "request_id", "hashed_token", "programmatic_access_type", "token_id", "token_scopes", "request_method"},
	"fine_grained_pat": {"request_access_security_header", "request_id", "hashed_token", "programmatic_access_type", "token_id", "user_programmatic_access_name", "request_method"},
	"app":              {"request_access_security_header", "request_id", "hashed_token", "programmatic_access_type", "token_id", "request_method"},
	"system":           {},
}

// recordClass is the kind of caller a generated record says it came from.
func recordClass(rec map[string]any) string {
	switch rec["programmatic_access_type"] {
	case "Personal access token (classic)":
		return "classic_pat"
	case "Fine-grained personal access token":
		return "fine_grained_pat"
	case "GitHub App server-to-server token":
		return "app"
	}
	if _, ok := rec["request_id"]; ok {
		return "web_ui"
	}
	return "system"
}

// authClass picks the captured shape a record is compared with: the capture of the record's own kind of caller
// when there is one. Otherwise the closest captured class (fewest differences, ties by name) with its caller keys
// swapped for the record's: the capture shows the caller keys are the same on every action, so the swap is the
// shape GitHub logs for that action from that caller. The returned name says which capture was swapped.
func authClass(rec map[string]any, keys []string, types map[string]string, objects map[string][]string, classes map[string]ghShape) (string, ghShape) {
	want := recordClass(rec)
	if s, ok := classes[want]; ok {
		return want, s
	}
	best, bestN := "", -1
	for _, c := range sortedKeys(classes) {
		if _, known := credKeys[c]; !known {
			continue
		}
		if n := len(shapeDiff(keys, types, objects, swapCred(classes[c], c, want))); bestN < 0 || n < bestN {
			best, bestN = c, n
		}
	}
	return want + "(from " + best + ")", swapCred(classes[best], best, want)
}

// swapCred is shape s captured from caller kind from, with its caller keys replaced by those of kind to.
func swapCred(s ghShape, from, to string) ghShape {
	drop := map[string]bool{}
	for _, k := range credKeys[from] {
		drop[k] = true
	}
	out := ghShape{Types: map[string][]string{}, Objects: s.Objects}
	for _, k := range s.Keys {
		if !drop[k] {
			out.Keys = append(out.Keys, k)
			out.Types[k] = s.Types[k]
		}
	}
	for _, k := range credKeys[to] {
		if k == "request_method" && !slices.Contains(s.Keys, "request_method") {
			continue // only some actions log the method (repo.create, repo.destroy)
		}
		if !slices.Contains(out.Keys, k) {
			out.Keys = append(out.Keys, k)
		}
		out.Types[k] = []string{"string", "int", "null"}
	}
	sort.Strings(out.Keys)
	return out
}

func TestAgainstRealGitHubShapes(t *testing.T) {
	corpus := loadGHCorpus(t)
	if corpus.Entries < 200 || corpus.Captured == "" {
		t.Fatalf("capture shrank or lost its date: %d entries, captured %q", corpus.Entries, corpus.Captured)
	}

	t.Run("captured keys are sorted", func(t *testing.T) {
		// GitHub sends every entry's keys sorted A to Z; json.Marshal of a map does the same, so the
		// generator's key order matches by construction. This pins the corpus side of that claim.
		for _, a := range sortedKeys(corpus.Events) {
			for _, c := range sortedKeys(corpus.Events[a]) {
				if k := corpus.Events[a][c].Keys; !sort.StringsAreSorted(k) {
					t.Errorf("%s/%s: keys not sorted: %v", a, c, k)
				}
			}
		}
	})

	got := map[string]map[string]bool{} // action -> difference lines ("class: diff")
	for _, e := range allEmitted(t) {
		rec := e.Record.(map[string]any)
		action := rec["action"].(string)
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if got[action] == nil {
			got[action] = map[string]bool{}
		}
		classes, ok := corpus.Events[action]
		if !ok {
			continue
		}
		keys, types, objects := wireKeys(t, b)
		class, shape := authClass(rec, keys, types, objects, classes)
		for _, d := range shapeDiff(keys, types, objects, shape) {
			got[action][class+": "+d] = true
		}
	}

	t.Run("every catalog action is compared or listed", func(t *testing.T) {
		for _, r := range githubEventRows {
			_, inCorpus := corpus.Events[r.ID]
			_, listed := noCorpusEntry[r.ID]
			switch {
			case got[r.ID] == nil:
				t.Errorf("%s: catalog action never generated, so never compared", r.ID)
			case inCorpus && listed:
				t.Errorf("%s: the capture now has it; delete its noCorpusEntry line", r.ID)
			case !inCorpus && !listed:
				t.Errorf("%s: no captured entry; capture one, or add it to noCorpusEntry with the reason", r.ID)
			}
		}
		for _, a := range sortedKeys(noCorpusEntry) {
			if got[a] == nil {
				t.Errorf("%s: listed in noCorpusEntry but no longer generated; delete the line", a)
			}
		}
	})

	t.Run("differences match the known drift exactly", func(t *testing.T) {
		compared := 0
		for _, a := range sortedKeys(got) {
			if _, ok := corpus.Events[a]; !ok {
				continue
			}
			compared++
			want := githubDrift[a].lines()
			for _, d := range sortedKeys(got[a]) {
				if !want[d] {
					t.Errorf("%s: new difference from real entries: %s", a, d)
				}
			}
			for _, d := range sortedKeys(want) {
				if !got[a][d] {
					t.Errorf("%s: %s no longer differs; remove it from githubDrift", a, d)
				}
			}
		}
		for _, a := range sortedKeys(githubDrift) {
			if _, ok := corpus.Events[a]; !ok || got[a] == nil {
				t.Errorf("%s: githubDrift entry for an action not both generated and captured; delete it", a)
			}
		}
		if compared < 15 {
			t.Fatalf("only %d actions compared with real entries", compared)
		}
		t.Logf("%d generated actions compared with %d captured entries (%s)", compared, corpus.Entries, corpus.Captured)
	})
}

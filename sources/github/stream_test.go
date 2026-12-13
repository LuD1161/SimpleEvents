package github

import (
	"reflect"
	"sort"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	cfg "github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// streamCtx is a context with github.stream set, on a copy of the GitHub configuration.
func streamCtx(seed int64, s cfg.GitHubStream) *sdk.Ctx {
	c := sdktest.Ctx(seed)
	c.World = worldWith(func(c *cfg.Config) { c.GitHub.Stream = &s }) // a new world: the default one is shared
	return c
}

// exampleStream is config.ExampleGitHubStream, the setting docs/events.md is generated with.
func exampleStream() *cfg.GitHubStream {
	return &cfg.GitHubStream{APIRequests: 0.3, GitClone: 0.1, GitPush: 0.1, FineGrained: 0.3, DeadCredentials: 0.02}
}

func keys(r map[string]any) []string {
	var out []string
	for k := range r {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func has(r map[string]any, ks ...string) bool {
	for _, k := range ks {
		if _, ok := r[k]; !ok {
			return false
		}
	}
	return true
}

func TestStreamOffByDefault(t *testing.T) {
	for _, e := range gen(sdktest.Ctx(5), 2000) {
		switch e.Record.(map[string]any)["action"] {
		case "api.request", "git.clone", "git.push":
			t.Fatalf("stream-only entry without github.stream: %v", e.Record)
		}
	}
}

func TestStreamShapes(t *testing.T) {
	c := streamCtx(7, cfg.GitHubStream{APIRequests: 0.5, GitClone: 0.1, GitPush: 0.2, FineGrained: 0.3})
	seen := map[string]int{}
	for _, e := range gen(c, 3000) {
		r := e.Record.(map[string]any)
		a := r["action"].(string)
		switch a {
		case "api.request":
			seen[a]++
			if !has(r, "@timestamp", "_document_id", "actor", "actor_id", "actor_is_bot", "application_name", "business",
				"business_id", "created_at", "hashed_token", "integration", "operation_type", "org", "org_id",
				"programmatic_access_type", "query_string", "rate_limit_remaining", "repo", "request_access_security_header",
				"request_body", "request_id", "request_method", "route", "status_code", "token_id", "url_path", "user",
				"user_agent", "user_id") {
				t.Fatalf("api.request missing fields: %v", keys(r))
			}
			if _, ok := r["status_code"].(int); !ok || r["operation_type"] != "access" {
				t.Fatal(r)
			}
			classic := r["programmatic_access_type"] == tokenClassic
			if _, ok := r["token_scopes"]; ok != classic {
				t.Fatalf("token_scopes only for classic tokens: %v", r)
			}
			if _, ok := r["user_programmatic_access_name"]; ok == classic {
				t.Fatalf("token name only for fine-grained tokens: %v", r)
			}
			if r["repo"] == nil {
				seen["org-scoped"]++
				if has(r, "actor_ip") || has(r, "repo_id") || has(r, "public_repo") || has(r, "actor_location") {
					t.Fatalf("org-scoped call with repository or address fields: %v", keys(r))
				}
			} else if !has(r, "actor_ip", "repo_id", "public_repo") {
				t.Fatalf("repository call without its fields: %v", keys(r))
			}
			if len(r["hashed_token"].(string)) != 44 || len(r["request_id"].(string)) != 36 {
				t.Fatal(r)
			}
			_, hasPR := r["pull_request_id"].(int64)
			isMerge := r["route"] == "/repositories/:repository_id/pulls/:pull_number/merge"
			if hasPR != isMerge || isMerge != has(r, "pull_request_url") {
				t.Fatalf("only the merge route names the pull request: %v", r)
			}
			if isMerge {
				seen["merge"]++
			}
		case "git.clone", "git.push":
			seen[a]++
			if has(r, "created_at") || has(r, "actor_is_bot") || has(r, "repo_id") || has(r, "public_repo") || has(r, "operation_type") {
				t.Fatalf("git entry with REST-only fields: %v", keys(r))
			}
			if !has(r, "actor_id", "repository_id", "request_id", "token_scopes", "request_access_security_header",
				"repository", "repository_public", "transport_protocol", "transport_protocol_name") {
				t.Fatalf("git entry missing stream fields: %v", keys(r))
			}
			if len(r["_document_id"].(string)) != 24 || r["user"] != "" {
				t.Fatal(r)
			}
			if r["programmatic_access_type"] == tokenFineGrained {
				seen["git fine-grained"]++
				if r["token_scopes"] != "" {
					t.Fatalf("a fine-grained token has empty token_scopes: %v", r)
				}
			}
		}
	}
	for _, k := range []string{"api.request", "git.clone", "git.push", "org-scoped", "merge", "git fine-grained"} {
		if seen[k] == 0 {
			t.Fatalf("no %s in %v", k, seen)
		}
	}
}

func TestDeadCredentialRequest(t *testing.T) {
	c := sdktest.Ctx(3)
	if len(c.World.Offboarded) == 0 {
		t.Skip("no offboarded people in the test world")
	}
	p := c.World.Offboarded[0]
	// The code follows the route (the captured cases only), whatever the token kind.
	seen := map[string]bool{}
	for i := 0; i < 60; i++ {
		fine := i%2 == 1
		r := DeadCredentialRequest(c, t0, p, fine).Record.(map[string]any)
		if r["action"] != "api.request" || r["actor"] != login(p) {
			t.Fatal(r)
		}
		key := r["request_method"].(string) + " " + r["route"].(string)
		seen[key] = true
		switch key {
		case "POST /organizations/:organization_id/repos":
			if r["status_code"] != 403 || r["repo"] != nil || has(r, "actor_ip") {
				t.Fatal(r)
			}
		case "GET /repositories/:repository_id", "DELETE /repositories/:repository_id":
			if r["status_code"] != 404 || r["repo"] == nil || !has(r, "actor_ip", "repo_id") {
				t.Fatal(r)
			}
		default:
			t.Fatalf("uncaptured dead-credential route %s", key)
		}
	}
	if len(seen) != 3 {
		t.Fatalf("routes drawn: %v", seen)
	}
	// Through the baseline: every dead credential is refused, never 401.
	c = streamCtx(9, cfg.GitHubStream{APIRequests: 1, DeadCredentials: 1, FineGrained: 0.5})
	codes := map[int]bool{}
	for _, e := range gen(c, 200) {
		r := e.Record.(map[string]any)
		if r["action"] != "api.request" {
			continue
		}
		codes[r["status_code"].(int)] = true
	}
	if !reflect.DeepEqual(codes, map[int]bool{403: true, 404: true}) {
		t.Fatalf("dead credential codes: %v", codes)
	}
}

func TestStreamDeterministic(t *testing.T) {
	s := cfg.GitHubStream{APIRequests: 0.4, GitClone: 0.1, GitPush: 0.1, FineGrained: 0.3, DeadCredentials: 0.1}
	a, b := gen(streamCtx(11, s), 500), gen(streamCtx(11, s), 500)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("same seed, different output")
	}
}

func TestStreamRowsRegistered(t *testing.T) {
	ids := map[string]bool{}
	for _, r := range githubEventRows {
		ids[r.ID] = true
	}
	for _, id := range []string{"api.request", "git.clone", "git.push"} {
		if !ids[id] {
			t.Fatal(id)
		}
	}
}

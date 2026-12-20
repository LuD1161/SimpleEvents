package all

// Scoring contract of the planted scenarios: every scenario declares its class, anchors name real steps of the
// incident, lookalike sequences are marked in the labels, attribution kinds stay inside the closed vocabulary,
// and for every lookalike pair a naive rule (one that cannot tell the attack from its lookalike) never outscores
// the rule docs/scoring.md documents as correct, in either match mode.

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/engine"
	"github.com/LuD1161/SimpleEvents/internal/score"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// detecting are the classes whose scenarios expect detections.
var detecting = []string{core.ClassAttack, core.ClassMisconfiguration, core.ClassNotableChange}

func TestScenarioClassesAndAnchorsAreDeclared(t *testing.T) {
	for _, sc := range core.Default.Scenarios() {
		if !slices.Contains(core.Classes, sc.Class) {
			t.Errorf("%s: class %q, want one of %v", sc.Name, sc.Class, core.Classes)
			continue
		}
		if expects := len(sc.Detections) > 0; expects != slices.Contains(detecting, sc.Class) {
			t.Errorf("%s: class %s but detections %v: only %v expect detections", sc.Name, sc.Class, sc.Detections, detecting)
		}
		if len(sc.Anchors) == 0 {
			continue
		}
		// Every declared anchor must match a step of a generated incident, and that step must say so.
		plan := engine.Plan{Count: 2000, Start: realismEnd - week, End: realismEnd, PerScenario: 1, Mix: allMix, Scenarios: []string{sc.Name}}
		it, err := engine.Generate(core.Default, core.NewCtx(1), plan)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, e := range it {
			if e.Label.Incident == nil {
				if len(e.Label.AnchorFor) > 0 || e.Label.Class != "" {
					t.Fatalf("%s: baseline event carries scenario fields: %+v", sc.Name, e.Label)
				}
				continue
			}
			if e.Label.Class != sc.Class {
				t.Errorf("%s: label class %q, want %q", sc.Name, e.Label.Class, sc.Class)
			}
			name, _ := core.EventName(e)
			for _, d := range e.Label.AnchorFor {
				seen[d+" "+name] = true
				if slices.Contains(e.Label.Detections, d) {
					t.Errorf("%s: %s is both labelled and an anchor for %s", sc.Name, name, d)
				}
			}
		}
		for d, names := range sc.Anchors {
			if !slices.Contains(sc.Detections, d) {
				t.Errorf("%s: anchors for %s, which is not one of its detections %v", sc.Name, d, sc.Detections)
			}
			for _, n := range names {
				if !seen[d+" "+n] {
					t.Errorf("%s: anchor %s for %s matched no event of the incident", sc.Name, n, d)
				}
			}
		}
	}
}

func TestAttributionKindsAreClosed(t *testing.T) {
	var names []string
	for _, sc := range core.Default.Scenarios() {
		names = append(names, sc.Name)
	}
	plan := engine.Plan{Count: 60000, Start: realismEnd - 2*week, End: realismEnd, PerScenario: 1, Mix: allMix, Scenarios: names,
		NoEventRate: 0.01}
	it, err := engine.Generate(core.Default, core.NewCtx(3), plan)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, e := range it {
		a := e.Label.Attribution
		if a == nil {
			continue
		}
		kinds[a.Kind] = true
		if !slices.Contains(core.AttributionKinds, a.Kind) || !slices.Contains(core.Confidences, a.Confidence) {
			t.Fatalf("attribution %+v is outside the closed vocabulary (core.AttributionKinds, core.Confidences)", *a)
		}
	}
	for _, k := range core.AttributionKinds {
		// service (in-cluster controllers) and okta_system (Okta acting with no user actor) are written by rare
		// paths only, and ci_role only by deploys in flight at the window start (off by default); the rest must
		// show up in two weeks of every source.
		if !kinds[k] && k != "service" && k != "okta_system" && k != "ci_role" {
			t.Errorf("attribution kind %q is in the vocabulary but no source wrote it", k)
		}
	}
}

func TestLookalikesAreMarked(t *testing.T) {
	evs := run(t, 5, 80000, 2, allMix, nil)
	want := map[string]string{"helpdesk_mfa_reset": "okta.system_log", "mistyped_password": "", "service_iam_user": "aws.cloudtrail",
		"branch_protection_update": "github.audit", "test_trail": "aws.cloudtrail", "bucket_policy_update": "aws.cloudtrail",
		"log_delivery_acl": "aws.cloudtrail", "internal_firewall": "gcp.audit", "debug_sink": "gcp.audit", "sa_key_rotation": "gcp.audit",
		"bucket_group_grant": "gcp.audit", "internal_oauth_app": "github.audit", "release_branch_unprotect": "github.audit",
		"archived_repo_delete": "github.audit", "temporary_admin_grant": "okta.system_log", "test_account_cleanup": "okta.system_log",
		"root_account_check": "aws.cloudtrail", "secret_startup_reads": "gcp.audit", "public_preview_service": "gcp.audit", "sql_office_network": "gcp.audit",
		"gke_authorized_networks": "gcp.audit", "gke_legacy_abac_off": "gcp.audit",
		"vpc_sc_ci_denial": "gcp.audit",
		"bq_partner_share": "gcp.audit", "bq_scheduled_export": "gcp.audit", "kms_version_retired": "gcp.audit",
		"api_run": "aws.cloudtrail"} // the AWS API coverage run: a job that makes every call a service has
	got := map[string]int{}
	for _, e := range evs {
		l := e.Label
		if l.Lookalike == "" {
			continue
		}
		src, known := want[l.Lookalike]
		if !known || (src != "" && src != l.Source) {
			t.Fatalf("unexpected lookalike %q on %s", l.Lookalike, l.Source)
		}
		if l.Scenario != "baseline" || l.Incident != nil || len(l.Detections) != 0 || l.Class != "" {
			t.Fatalf("lookalike event must be unlabelled baseline: %+v", l)
		}
		got[l.Lookalike+" "+l.Source]++
	}
	keys := []string{"mistyped_password okta.system_log", "mistyped_password google.workspace"}
	for name, src := range want {
		if src != "" {
			keys = append(keys, name+" "+src)
		}
	}
	for _, k := range keys {
		if got[k] == 0 {
			t.Errorf("no %s lookalike events in two weeks: %v", k, got)
		}
	}
}

// pair is a lookalike pair: an attack scenario, the detection it should raise, and two rules over the run's
// events. naive cannot tell the attack from its lookalike; correct uses the field docs/scoring.md names.
type pair struct {
	name, scenario, detection string
	mix                       []core.Weighted
	naive, correct            func(evs []core.Ev) []string // event ids the rule alerts on
}

func ids(evs []core.Ev, keep func(i int) bool) []string {
	var out []string
	for i, e := range evs {
		if keep(i) {
			out = append(out, *e.Label.EventID)
		}
	}
	return out
}

// awsUserSequence alerts on the CreateAccessKey that completes CreateUser, AttachUserPolicy, CreateAccessKey on
// one IAM user, when policy accepts the attached policy.
func awsUserSequence(policy func(string) bool) func([]core.Ev) []string {
	return func(evs []core.Ev) []string {
		attached := map[string]string{}
		created := map[string]bool{}
		return ids(evs, func(i int) bool {
			r := rec(evs[i])
			p, _ := r["requestParameters"].(map[string]any)
			user, _ := p["userName"].(string)
			switch r["eventName"] {
			case "CreateUser":
				created[user] = true
			case "AttachUserPolicy":
				attached[user], _ = p["policyArn"].(string)
			case "CreateAccessKey":
				return created[user] && attached[user] != "" && policy(attached[user])
			}
			return false
		})
	}
}

// workspaceAfterFailure alerts on a login_success that follows a login_failure of the same person within ten
// minutes, when sameIP accepts whether the two came from the same address.
func workspaceAfterFailure(sameIP func(bool) bool) func([]core.Ev) []string {
	return func(evs []core.Ev) []string {
		type fail struct {
			ts float64
			ip string
		}
		last := map[string]fail{}
		return ids(evs, func(i int) bool {
			r := rec(evs[i])
			if evs[i].Source != "google.workspace" {
				return false
			}
			name := r["events"].([]any)[0].(map[string]any)["name"]
			who := r["actor"].(map[string]any)["email"].(string)
			ip, _ := r["ipAddress"].(string)
			switch name {
			case "login_failure":
				last[who] = fail{evs[i].TS, ip}
			case "login_success":
				f, ok := last[who]
				delete(last, who)
				return ok && evs[i].TS-f.ts < 600 && sameIP(f.ip == ip)
			}
			return false
		})
	}
}

// awsRoot alerts on every AWS record of the root user when fromVPN accepts whether it came from the corporate
// VPN egress.
func awsRoot(fromVPN func(bool) bool) func([]core.Ev) []string {
	vpn := world.Default().Net.VPN
	return func(evs []core.Ev) []string {
		return ids(evs, func(i int) bool {
			r := rec(evs[i])
			id, _ := r["userIdentity"].(map[string]any)
			ip, _ := netip.ParseAddr(fmt.Sprint(r["sourceIPAddress"]))
			return evs[i].Source == "aws.cloudtrail" && id["type"] == "Root" && fromVPN(vpn.Contains(ip))
		})
	}
}

var pairs = []pair{
	{name: "helpdesk_mfa_reset", scenario: "okta_mfa_factor_reset", detection: "okta_mfa_factor_reset",
		mix: []core.Weighted{{Name: "okta", Weight: 1}},
		naive: func(evs []core.Ev) []string { // every factor reset
			return ids(evs, func(i int) bool { return rec(evs[i])["eventType"] == "user.mfa.factor.reset_all" })
		},
		correct: func(evs []core.Ev) []string { // the re-enrolment on an unmanaged device
			return ids(evs, func(i int) bool {
				r := rec(evs[i])
				d, _ := r["device"].(map[string]any)
				return r["eventType"] == "user.mfa.factor.activate" && d != nil && d["managed"] == false
			})
		}},
	{name: "mistyped_password", scenario: "workspace_suspicious_login", detection: "workspace_suspicious_login",
		mix:     []core.Weighted{{Name: "workspace", Weight: 1}},
		naive:   workspaceAfterFailure(func(bool) bool { return true }),
		correct: workspaceAfterFailure(func(same bool) bool { return !same })},
	{name: "service_iam_user", scenario: "iam_privilege_escalation", detection: "iam_privilege_escalation",
		mix:     []core.Weighted{{Name: "aws", Weight: 1}},
		naive:   awsUserSequence(func(string) bool { return true }),
		correct: awsUserSequence(func(p string) bool { return strings.HasSuffix(p, "/AdministratorAccess") })},
	{name: "branch_protection_update", scenario: "github_protected_branch_destroyed", detection: "github_protected_branch_destroyed",
		mix: []core.Weighted{{Name: "github", Weight: 1}},
		naive: func(evs []core.Ev) []string { // any change to branch protection
			return ids(evs, func(i int) bool { return strings.HasPrefix(rec(evs[i])["action"].(string), "protected_branch.") })
		},
		correct: func(evs []core.Ev) []string { // removing the protection of main (retired release branches lose theirs routinely)
			return ids(evs, func(i int) bool {
				return rec(evs[i])["action"] == "protected_branch.destroy" && rec(evs[i])["name"] == "main"
			})
		}},
	{name: "root_account_check", scenario: "root_account_used", detection: "root_activity",
		mix:   []core.Weighted{{Name: "aws", Weight: 1}},
		naive: awsRoot(func(bool) bool { return true }), // any root activity
		// root activity from outside the corporate VPN egress (the documented break-glass check runs from it)
		correct: awsRoot(func(vpn bool) bool { return !vpn })},
}

// TestNaiveRuleCannotOutscoreCorrectRule scores both rules of every lookalike pair at the default
// --per-scenario (3) over two weeks, in the default match mode and in event mode. The correct rule must find
// every incident and alert on nothing but the IAM API run (which attaches AdministratorAccess to a user it
// created, as the coverage capture did; score counts those apart), never on the pair's own planted lookalike;
// the naive one must pay for the lookalikes it cannot tell apart and rank below the correct one.
func TestNaiveRuleCannotOutscoreCorrectRule(t *testing.T) {
	for _, p := range pairs {
		t.Run(p.name, func(t *testing.T) {
			evs := run(t, 11, 30000, 2, p.mix, []string{p.scenario})
			sort.SliceStable(evs, func(i, j int) bool { return evs[i].TS < evs[j].TS })
			truth := make([]core.Label, len(evs))
			for i, e := range evs {
				truth[i] = e.Label
			}
			preds := func(alerts []string) []score.Prediction {
				out := make([]score.Prediction, len(alerts))
				for i := range alerts {
					out[i] = score.Prediction{EventID: &alerts[i], Detections: []string{p.detection}}
				}
				return out
			}
			naive, correct := preds(p.naive(evs)), preds(p.correct(evs))
			// The IAM API run is the one lookalike a correct rule may alert on: it attaches AdministratorAccess
			// to a user it created, as the coverage capture did. Each pair's own planted lookalike is not: the
			// correct rule must tell it apart from the incident.
			apiRun := map[string]bool{}
			for i, e := range evs {
				if truth[i].Lookalike == "api_run" {
					apiRun[*e.Label.EventID] = true
				}
			}
			onAPIRun := 0
			for _, id := range p.correct(evs) {
				if apiRun[id] {
					onAPIRun++
				}
			}
			for _, mode := range []string{score.DefaultMatch, score.MatchEvent} {
				scored := func(pr []score.Prediction) (perID, lookalikes map[string]any) {
					r := score.ScoreOpts(truth, pr, score.Options{Match: mode, Detections: []string{p.detection}})["detections"].(map[string]any)
					return r["per_id"].(map[string]any)[p.detection].(map[string]any), r["lookalike_false_positives"].(map[string]any)
				}
				n, nl := scored(naive)
				c, _ := scored(correct)
				if c["fn"] != 0 || c["fp"] != onAPIRun {
					t.Errorf("%s mode: correct rule scores %v with %d of its alerts on the API run, want every incident found and no false positive off it", mode, c, onAPIRun)
				}
				nf, cf := n["f1"].(float64), c["f1"].(float64)
				if nf >= 1 || n["fp"].(int) == 0 || cf <= nf {
					t.Errorf("%s mode: naive rule scores %v and correct rule %v; the lookalikes should cost the naive rule false positives and rank it below the correct one", mode, n, c)
				}
				if nl["total"].(int) == 0 {
					t.Errorf("%s mode: naive rule's false positives not counted as lookalike false positives: %v", mode, nl)
				}
			}
		})
	}
}

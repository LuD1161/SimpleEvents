package aws

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

func postureScenario(t *testing.T) sdk.Scenario {
	t.Helper()
	for _, s := range (source{}).Scenarios() {
		if s.Name == postureDriftName {
			return s
		}
	}
	t.Fatal("posture_drift is not registered")
	return sdk.Scenario{}
}

// Every change the configuration can name has a builder, in the configuration's order, and none is left over.
func TestPostureChangesHaveBuilders(t *testing.T) {
	var names []string
	for _, ch := range postureChangeList {
		names = append(names, ch.name)
		if ch.events < 1 || ch.build == nil || len(ch.checks) == 0 && !postureHarmless(ch.name) {
			t.Errorf("%s: incomplete catalog entry", ch.name)
		}
	}
	if !slices.Equal(names, cfg.PostureDriftChanges()) {
		t.Fatalf("builders %v\nconfig    %v", names, cfg.PostureDriftChanges())
	}
}

// posture_drift is opt-in: --scenarios all leaves it out, and the default noise never carries it.
func TestPostureDriftIsOptIn(t *testing.T) {
	sc := postureScenario(t)
	if !sc.OptIn || sc.Class != sdk.ClassMisconfiguration || slices.Contains(sdktest.Selectable(map[string]bool{"aws": true}), postureDriftName) {
		t.Fatalf("posture_drift must be an opt-in misconfiguration scenario: %+v", sc)
	}
	for _, e := range run(t, 3000, 1, 0) {
		if e.Label.Scenario == postureDriftName {
			t.Fatal("posture_drift planted without being asked for")
		}
	}
}

// Each change, made on its own, writes successful records whose detections are its checks, every record that
// carries a detection is a write with a timeline truth row, and the incident fits its MaxSpan.
func TestPostureDriftEachChange(t *testing.T) {
	sc := postureScenario(t)
	for _, ch := range postureChangeList {
		p := sdktest.World().AWS.PostureDriftSettings()
		p.Changes = []string{ch.name}
		w := postureDriftWorld(p)
		c := sdktest.Ctx(3)
		c.World = w
		evs := sdk.GenerateIncident(c, sc, end, postureDriftName+"-1")
		if len(evs) < 2 || len(evs)-1 > ch.events+postureSetupEvents {
			t.Errorf("%s: %d records", ch.name, len(evs))
			continue
		}
		if rec(evs[0])["eventName"] != "ConsoleLogin" {
			t.Errorf("%s: first record %v", ch.name, rec(evs[0])["eventName"])
		}
		got := map[string]bool{}
		for _, e := range evs[1:] {
			r := rec(e)
			if r["errorCode"] != nil || r["readOnly"] != false {
				t.Errorf("%s: %v is not a successful write", ch.name, r["eventName"])
			}
			if e.Label.Scenario != postureDriftName || e.Label.Incident == nil || *e.Label.Incident != postureDriftName+"-1" {
				t.Errorf("%s: label %+v", ch.name, e.Label)
			}
			if len(e.Changes) == 0 {
				t.Errorf("%s: %v is a write with no timeline truth row", ch.name, r["eventName"])
			}
			for _, d := range e.Label.Detections {
				got[d] = true
				if !slices.Contains(ch.checks, d) {
					t.Errorf("%s: %v labelled %s, not one of its checks %v", ch.name, r["eventName"], d, ch.checks)
				}
			}
		}
		if postureHarmless(ch.name) && len(got) > 0 {
			t.Errorf("%s: a harmless change labelled %v", ch.name, got)
		}
		for _, d := range ch.checks {
			if ch.name == "guardduty_detector_features_off" && !slices.Contains(postureFeatureChecks(p.GuardDutyFeaturesOff), d) {
				continue // a feature the configuration leaves on
			}
			if !got[d] && !slices.Contains([]string{"s3_bucket_level_public_access_block", "s3_bucket_acl_prohibited", "ec2_securitygroup_from_launch_wizard",
				"awslambda_function_using_supported_runtimes"}, d) {
				t.Errorf("%s: no record labelled %s", ch.name, d)
			}
		}
		last, err := sdk.ParseISO(rec(evs[len(evs)-1])["eventTime"].(string))
		if err != nil || last-end > postureMaxSpan(w) {
			t.Errorf("%s: incident spans %.0fs, MaxSpan %.0fs (%v)", ch.name, last-end, postureMaxSpan(w), err)
		}
	}
}

// The full incident: resources are made once and reused, every configured change lands, the scenario's
// Detections cover every label, and the same seed writes the same records.
func TestPostureDriftFullIncident(t *testing.T) {
	sc := postureScenario(t)
	gen := func(seed int64) []sdk.Ev {
		return sdk.GenerateIncident(sdktest.Ctx(seed), sc, end, postureDriftName+"-1")
	}
	evs := gen(7)
	counts := map[string]int{}
	labels := map[string]bool{}
	for _, e := range evs {
		counts[rec(e)["eventName"].(string)]++
		for _, d := range e.Label.Detections {
			labels[d] = true
			if !slices.Contains(sc.Detections, d) {
				t.Errorf("label %s is not in the scenario's Detections", d)
			}
		}
	}
	for _, d := range sc.Detections {
		if !labels[d] {
			t.Errorf("the full incident never labels %s", d)
		}
	}
	for name, want := range map[string]int{"CreateBucket": 3, "CreateDetector": 2, "UpdateTrail": 3, "DeactivateMFADevice": 2, "EnableMFADevice": 1, "CreateAgent": 1, "CreateClientVpnEndpoint": 1, "CreateTransitGateway": 1,
		"CreateSecurityGroup": 1, "CreateFunction20150331": 1, "PutBucketPublicAccessBlock": 1, "PutBucketOwnershipControls": 1, "UpdateDetector": 5,
		"PutBucketAcl": 3, "RegisterTaskDefinition": 4} {
		if counts[name] != want {
			t.Errorf("%s written %d times, want %d", name, counts[name], want)
		}
	}
	for _, n := range postureEventNames() {
		if counts[n] == 0 {
			t.Errorf("postureEventNames lists %s, which the full incident does not write", n)
		}
	}
	a, _ := json.Marshal(recs(evs))
	b, _ := json.Marshal(recs(gen(7)))
	if string(a) != string(b) {
		t.Fatal("the same seed wrote different records")
	}
}

// The values the changes write come from the configuration.
func TestPostureDriftUsesConfig(t *testing.T) {
	sc := postureScenario(t)
	p := sdktest.World().AWS.PostureDriftSettings()
	p.NamePrefix, p.HostCIDR, p.WideCIDR, p.HTTPEndpoint, p.DeprecatedRuntime = "lab", "192.0.2.9/32", "192.0.2.0/24", "http://alerts.example.net/hook", "nodejs16.x"
	p.Changes = []string{"sg_ingress_public_host", "sg_ingress_public_wide", "sns_http_subscription", "lambda_deprecated_runtime", "iam_cross_account_readonly"}
	c := sdktest.Ctx(2)
	c.World = postureDriftWorld(p)
	out, _ := json.Marshal(recs(sdk.GenerateIncident(c, sc, end, postureDriftName+"-1")))
	for _, want := range []string{`"192.0.2.9/32"`, `"192.0.2.0/24"`, `"http://alerts.example.net/hook"`, `"nodejs16.x"`, `"lab-fn-`, p.ExternalAccount + `:root`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("configured value %s not written", want)
		}
	}
}

func recs(evs []sdk.Ev) []any {
	out := make([]any, len(evs))
	for i, e := range evs {
		out[i] = e.Record
	}
	return out
}

// postureDriftWorld is a copy of the default world with p as aws.scenarios.posture_drift: the default world is shared,
// so a test must not change it.
func postureDriftWorld(p cfg.PostureDrift) *sdk.World {
	w := *sdktest.World()
	a := *w.AWS
	sc := cfg.AWSScenarios{}
	if a.Scenarios != nil {
		sc = *a.Scenarios
	}
	sc.PostureDrift = &p
	a.Scenarios = &sc
	w.AWS = &a
	return &w
}

// postureHarmless says whether a change is the harmless form of a call: it labels no detection.
func postureHarmless(name string) bool {
	return slices.Contains([]string{"cloudtrail_log_validation_on", "sg_egress_internal", "launch_template_version_hardened",
		"snapshot_block_public_access_on", "vpc_endpoint_route_table_added", "route_private_to_nat", "ecs_service_deploy",
		"guardduty_detector_created", "iam_mfa_device_replaced", "iam_group_inline_scoped", "cloudwatch_composite_alarm",
		"rds_delete_final_snapshot", "s3_bucket_created", "s3_lifecycle_noncurrent_kept", "s3_replication_same_account"}, name)
}

func postureFeatureChecks(features []string) []string {
	var out []string
	for _, f := range features {
		out = append(out, guardDutyFeatureChecks[f])
	}
	return out
}

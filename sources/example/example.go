// Package example is a tiny synthetic source. It exists so the engine, sinks, telemetry and score can be tested
// end to end before the real sources (AWS, GCP, Okta, GitHub, Workspace) exist, and it doubles as the
// smallest correct implementation of sdk.Source for authors of new sources.
package example

import (
	"github.com/LuD1161/SimpleEvents/sdk"
)

// Kind is the event source id carried in records and labels.
const Kind = "example.log"

type source struct{}

func init() { sdk.Register(source{}) }

func (source) Name() string { return "example" }
func (source) Kind() string { return Kind }

// Available: the example writes to S3 buckets, so it needs the aws section of the configuration.
func (source) Available(w *sdk.World) bool { return w.HasAWS }

// record is the shape this source emits.
func record(c *sdk.Ctx, ts float64, actor, action, resource, ip string, readOnly bool) map[string]any {
	return map[string]any{
		"eventId": c.UUID(), "eventTime": sdk.ISO(ts, false), "actor": actor, "action": action,
		"resource": resource, "sourceIp": ip, "readOnly": readOnly,
	}
}

func ev(ts float64, rec map[string]any, o sdk.LabelOpts) sdk.Ev {
	return sdk.Ev{TS: ts, Source: Kind, Record: rec, Label: sdk.NewLabel(rec["eventId"].(string), Kind, o)}
}

func (source) Baseline(c *sdk.Ctx, ts float64) sdk.Ev {
	p := sdk.PickPresent(c, c.World.ActivePeople, ts)
	res := sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{}))
	rec := record(c, ts, p.Email(), sdk.Pick(c, []string{"ListObjects", "GetObject", "HeadBucket"}), res.Name, c.IPIn(c.World.Net.People), true)
	return ev(ts, rec, sdk.LabelOpts{Attribution: sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}})
}

func (source) Retime(e *sdk.Ev, ts, _ float64) {
	e.Record.(map[string]any)["eventTime"] = sdk.ISO(ts, false)
}

func (source) Scenarios() []sdk.Scenario {
	return []sdk.Scenario{
		{Name: "example_ci_change", Source: Kind, Summary: "CI applies a change to a managed resource (planned in code, attribution high).",
			GenAt: ciChange, Class: sdk.ClassAttributionCase},
		{Name: "example_clickops_change", Source: Kind, Summary: "A person edits a managed resource by hand.",
			Detections: []string{"unplanned_change_managed_resource"}, Attack: "T1078", GenAt: clickops, Class: sdk.ClassMisconfiguration},
		{Name: "example_offboarded_active", Source: Kind, Summary: "An offboarded person changes a resource.",
			Detections: []string{"offboarded_still_active"}, GenAt: offboarded, Class: sdk.ClassAttack},
		{Name: "example_platform_remediation", Source: Kind, Summary: "The remediation tool's own role changes a resource (never alert).",
			GenAt: remediation, Class: sdk.ClassBenignControl},
		{Name: "example_unattributed_change", Source: Kind, Summary: "A change nobody can be blamed for (attribution none: show it, don't hide it).",
			GenAt: unattributed, Class: sdk.ClassAttributionCase},
	}
}

func managedBucket(c *sdk.Ctx) sdk.Resource {
	return sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{Managed: sdk.Managed(true)}))
}

func ciChange(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	repo := sdk.Pick(c, c.World.CIRepos)
	b := managedBucket(c)
	rec := record(c, ts, "ci:"+repo.Repo, "PutBucketVersioning", b.Name, c.IPIn(c.World.Net.CI), false)
	return []sdk.Ev{ev(ts, rec, sdk.LabelOpts{Scenario: "example_ci_change", Incident: inc, Write: true, Managed: true, CI: true,
		Attribution: sdk.Attribution{Kind: "repo", Value: repo.Repo + "@" + repo.Ref, Confidence: "high"}})}
}

func clickops(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	p := sdk.PickPresent(c, c.World.ActivePeople, ts)
	b := managedBucket(c)
	ip := c.IPIn(c.World.Net.People)
	read := record(c, ts, p.Email(), "GetBucketPolicy", b.Name, ip, true)
	t2 := ts + c.Uniform(5, 90)
	write := record(c, t2, p.Email(), "PutBucketPolicy", b.Name, ip, false)
	attr := sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}
	return []sdk.Ev{
		ev(ts, read, sdk.LabelOpts{Scenario: "example_clickops_change", Incident: inc, Attribution: attr}),
		ev(t2, write, sdk.LabelOpts{Scenario: "example_clickops_change", Incident: inc, Write: true, Managed: true, Console: true,
			Attribution: attr, Detections: []string{"unplanned_change_managed_resource"}}),
	}
}

func offboarded(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	m := c.World.Offboarded[0]
	b := managedBucket(c)
	rec := record(c, ts, m.Email(), "DeleteBucketTagging", b.Name, c.IPIn(c.World.Net.Servers), false)
	return []sdk.Ev{ev(ts, rec, sdk.LabelOpts{Scenario: "example_offboarded_active", Incident: inc, Write: true, Managed: true, Console: true,
		Attribution: sdk.Attribution{Kind: "person", Value: m.Email(), Confidence: "high"}, Detections: []string{"offboarded_still_active"}})}
}

func remediation(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	b := managedBucket(c)
	rec := record(c, ts, "role:"+c.World.RemediationRole, "PutBucketPublicAccessBlock", b.Name, c.IPIn(c.World.Net.Platform), false)
	return []sdk.Ev{ev(ts, rec, sdk.LabelOpts{Scenario: "example_platform_remediation", Incident: inc, Write: true, Managed: true, Platform: true,
		Attribution: sdk.Attribution{Kind: "platform", Value: c.World.RemediationRole, Confidence: "high"}})}
}

func unattributed(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	b := managedBucket(c)
	rec := record(c, ts, "unknown", "PutBucketAcl", b.Name, c.IPIn(c.World.Net.People), false)
	return []sdk.Ev{ev(ts, rec, sdk.LabelOpts{Scenario: "example_unattributed_change", Incident: inc, Write: true, Managed: true,
		Attribution: sdk.Attribution{Kind: "none", Confidence: "none"}})}
}

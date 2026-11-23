// Package example is a tiny synthetic source. It exists so the engine, sinks, telemetry and score can be tested
// end to end before the real sources (AWS, GCP, Okta, GitHub, Workspace) exist, and it doubles as the
// smallest correct implementation of core.Source for authors of new sources.
package example

import (
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Kind is the event source id carried in records and labels.
const Kind = "example.log"

type source struct{}

func init() { core.Default.Register(source{}) }

func (source) Name() string { return "example" }
func (source) Kind() string { return Kind }

// DefaultWeight is 0: the example is a test fixture and is not linked into the binary (see internal/sources/all).
func (source) DefaultWeight() float64 { return 0 }

// Available: the example writes to S3 buckets, so it needs the aws section of the configuration.
func (source) Available(w *world.World) bool { return w.HasAWS }

// record is the shape this source emits.
func record(c *core.Ctx, ts float64, actor, action, resource, ip string, readOnly bool) map[string]any {
	return map[string]any{
		"eventId": c.UUID(), "eventTime": core.ISO(ts, false), "actor": actor, "action": action,
		"resource": resource, "sourceIp": ip, "readOnly": readOnly,
	}
}

func ev(ts float64, rec map[string]any, o core.LabelOpts) core.Ev {
	return core.Ev{TS: ts, Source: Kind, Record: rec, Label: core.NewLabel(rec["eventId"].(string), Kind, o)}
}

func (source) Baseline(c *core.Ctx, ts float64) core.Ev {
	p := core.Pick(c, c.World.ActivePeople)
	res := core.Pick(c, c.World.Res("aws_s3_bucket", world.Query{}))
	rec := record(c, ts, p.Email(), core.Pick(c, []string{"ListObjects", "GetObject", "HeadBucket"}), res.Name, c.IPIn(c.World.Net.People), true)
	return ev(ts, rec, core.LabelOpts{Attribution: core.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}})
}

func (source) Retime(e *core.Ev, ts, _ float64) {
	e.Record.(map[string]any)["eventTime"] = core.ISO(ts, false)
}

func (source) Scenarios() []core.Scenario {
	return []core.Scenario{
		{Name: "example_ci_change", Source: Kind, Summary: "CI applies a change to a managed resource (planned in code, attribution high).",
			Gen: ciChange},
		{Name: "example_clickops_change", Source: Kind, Summary: "A person edits a managed resource by hand.",
			Detections: []string{"unplanned_change_managed_resource"}, Attack: "T1078", Gen: clickops},
		{Name: "example_offboarded_active", Source: Kind, Summary: "An offboarded person changes a resource.",
			Detections: []string{"offboarded_still_active"}, Gen: offboarded},
		{Name: "example_platform_remediation", Source: Kind, Summary: "The platform's own remediation role changes a resource (never alert).",
			Gen: remediation},
		{Name: "example_unattributed_change", Source: Kind, Summary: "A change nobody can be blamed for (attribution none: show it, don't hide it).",
			Gen: unattributed},
	}
}

func managedBucket(c *core.Ctx) world.Resource {
	return core.Pick(c, c.World.Res("aws_s3_bucket", world.Query{Managed: world.Managed(true)}))
}

func ciChange(c *core.Ctx, ts float64, inc string) []core.Ev {
	repo := core.Pick(c, c.World.CIRepos)
	b := managedBucket(c)
	rec := record(c, ts, "ci:"+repo.Repo, "PutBucketVersioning", b.Name, c.IPIn(c.World.Net.CI), false)
	return []core.Ev{ev(ts, rec, core.LabelOpts{Scenario: "example_ci_change", Incident: inc, Write: true, Managed: true, CI: true,
		Attribution: core.Attribution{Kind: "repo", Value: repo.Repo + "@" + repo.Ref, Confidence: "high"}})}
}

func clickops(c *core.Ctx, ts float64, inc string) []core.Ev {
	p := core.Pick(c, c.World.ActivePeople)
	b := managedBucket(c)
	ip := c.IPIn(c.World.Net.People)
	read := record(c, ts, p.Email(), "GetBucketPolicy", b.Name, ip, true)
	t2 := ts + c.Uniform(5, 90)
	write := record(c, t2, p.Email(), "PutBucketPolicy", b.Name, ip, false)
	attr := core.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}
	return []core.Ev{
		ev(ts, read, core.LabelOpts{Scenario: "example_clickops_change", Incident: inc, Attribution: attr}),
		ev(t2, write, core.LabelOpts{Scenario: "example_clickops_change", Incident: inc, Write: true, Managed: true, Console: true,
			Attribution: attr, Detections: []string{"unplanned_change_managed_resource"}}),
	}
}

func offboarded(c *core.Ctx, ts float64, inc string) []core.Ev {
	m := c.World.Offboarded[0]
	b := managedBucket(c)
	rec := record(c, ts, m.Email(), "DeleteBucketTagging", b.Name, c.IPIn(c.World.Net.Servers), false)
	return []core.Ev{ev(ts, rec, core.LabelOpts{Scenario: "example_offboarded_active", Incident: inc, Write: true, Managed: true, Console: true,
		Attribution: core.Attribution{Kind: "person", Value: m.Email(), Confidence: "high"}, Detections: []string{"offboarded_still_active"}})}
}

func remediation(c *core.Ctx, ts float64, inc string) []core.Ev {
	b := managedBucket(c)
	rec := record(c, ts, "role:"+c.World.RemediationRole, "PutBucketPublicAccessBlock", b.Name, c.IPIn(c.World.Net.Platform), false)
	return []core.Ev{ev(ts, rec, core.LabelOpts{Scenario: "example_platform_remediation", Incident: inc, Write: true, Managed: true, Platform: true,
		Attribution: core.Attribution{Kind: "platform", Value: c.World.RemediationRole, Confidence: "high"}})}
}

func unattributed(c *core.Ctx, ts float64, inc string) []core.Ev {
	b := managedBucket(c)
	rec := record(c, ts, "unknown", "PutBucketAcl", b.Name, c.IPIn(c.World.Net.People), false)
	return []core.Ev{ev(ts, rec, core.LabelOpts{Scenario: "example_unattributed_change", Incident: inc, Write: true, Managed: true,
		Attribution: core.Attribution{Kind: "none", Confidence: "none"}})}
}

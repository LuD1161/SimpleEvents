package gcp

import (
	"slices"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"

	auditpb "google.golang.org/genproto/googleapis/cloud/audit"
	iampb "google.golang.org/genproto/googleapis/iam/v1" //nolint:staticcheck // see iamAuditData
)

// Lookalikes that give an attack's method a benign twin in the baseline (gcp.lookalikes), so a rule on the method
// name alone pays for it. Each differs from the planted attack in one field docs/scoring.md "Lookalikes" names. Rates and
// gaps are configuration; the records are built here.

// internalRanges are the source ranges of the firewall rules Terraform creates: private ranges only.
var internalRanges = [][]string{{"10.128.0.0/9"}, {"10.0.0.0/8"}, {"10.0.0.0/8", "172.16.0.0/12"}, {"192.168.0.0/16"}}

// servicePorts are the ports those rules open.
var servicePorts = [][]string{{"443"}, {"443", "8080"}, {"5432"}, {"9090"}}

// internalFirewall is the lookalike of gcp_firewall_open_to_world: Terraform in CI creates a firewall rule that
// opens a service port to private ranges. The attack opens 22 and 3389 to 0.0.0.0/0.
func internalFirewall(project string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		name := "allow-" + sdk.Pick(c, []string{"api", "metrics", "db", "internal"}) + "-" + c.Hex(4)
		req := mustStruct(map[string]any{"name": name, "direction": "INGRESS", "sourceRanges": toAny(sdk.Pick(c, internalRanges)),
			"allowed": []any{map[string]any{"IPProtocol": "tcp", "ports": toAny(sdk.Pick(c, servicePorts))}}})
		return ev(c, ts, ciActor(c, project, nil), project, "compute.googleapis.com", "v1.compute.firewalls.insert",
			"projects/"+project+"/global/firewalls/"+name, "gce_firewall_rule", map[string]string{"firewall_rule_id": firewallID(c, project+name+c.Hex(8))},
			"compute.firewalls.create", true, true, req, nil, nil, false, "baseline", "", nil), 0, true
	}
}

// debugSink is the lookalike of gcp_logging_sink_deleted: an engineer creates a temporary sink to debug an
// export and deletes it again. The sink is debug-<hex>, never a configured sink: the attack deletes the export.
func debugSink(project string) cadence.Next {
	var p sdk.Person
	var name, rn string
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		k := c.World.GCP.Lookalikes.DebugSink.KeepMinutes
		step++
		if step == 1 {
			p = sdk.PersonFor(c, ts, 60*k.Max)
			name = "debug-" + c.Hex(6)
			rn = "projects/" + project + "/sinks/" + name
			b := sdk.Pick(c, c.World.Res("google_storage_bucket", sdk.Query{Account: project}))
			req := mustStruct(map[string]any{"parent": "projects/" + project, "sink": map[string]any{"name": name,
				"destination": "storage.googleapis.com/" + b.Name, "filter": sdk.Pick(c, sinkFilters)}})
			return ev(c, ts, baselineUser(c, ts, p), project, "logging.googleapis.com", "google.logging.v2.ConfigServiceV2.CreateSink",
				rn, "logging_sink", map[string]string{"name": name}, "logging.sinks.create", true, false,
				req, nil, nil, false, "baseline", "", nil), 60 * c.Uniform(k.Min, k.Max), false
		}
		return ev(c, ts, baselineUser(c, ts, p), project, "logging.googleapis.com", "google.logging.v2.ConfigServiceV2.DeleteSink",
			rn, "logging_sink", map[string]string{"name": name}, "logging.sinks.delete", true, false,
			mustStruct(map[string]any{"sinkName": rn}), nil, nil, false, "baseline", "", nil), 0, true
	}
}

// rotatorActor is the key-rotation job's own service account.
func rotatorActor(c *sdk.Ctx, project string) actor {
	email := c.World.GCP.Lookalikes.SAKeyRotation.Rotator + "@" + project + ".iam.gserviceaccount.com"
	return actor{"service", &auditpb.AuthenticationInfo{PrincipalEmail: email}, "private", "google-api-go-client/0.5",
		sdk.Attribution{Kind: "service", Value: email, Confidence: "high"}, false, false}
}

// saKeyRotation is the lookalike of gcp_service_account_key_created: a scheduled job, as its own service account,
// mints a new key for the configured service account and deletes the old one. The attack's caller is a person.
func saKeyRotation(project string) cadence.Next {
	var sa sdk.Resource
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		l := c.World.GCP.Lookalikes.SAKeyRotation
		a := rotatorActor(c, project)
		step++
		if step == 1 {
			for _, r := range c.World.Res("google_service_account", sdk.Query{Account: project}) {
				if strings.HasPrefix(r.Name, l.ServiceAccount+"@") {
					sa = r
				}
			}
			return saKeyCreate(c, ts, a, project, sa, "baseline", "", nil), cadence.Gap(c, l.GapSeconds), false
		}
		old := sa.ARN + "/keys/" + c.Hex(40)
		return ev(c, ts, a, project, "iam.googleapis.com", "google.iam.admin.v1.DeleteServiceAccountKey", old, "service_account",
			map[string]string{"email_id": sa.Name, "unique_id": saUniqueID(c, sa)}, "iam.serviceAccountKeys.delete", true, sa.Managed,
			mustStruct(map[string]any{"name": old}), nil, nil, false, "baseline", "", nil), 0, true
	}
}

// bucketGroupGrant is the lookalike of gcs_bucket_made_public: Terraform in CI grants a team's Google group read
// access to a managed bucket. The attack grants allUsers from the console.
func bucketGroupGrant(project string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		b := sdk.Pick(c, c.World.Res("google_storage_bucket", sdk.Query{Account: project, Managed: sdk.Managed(true)}))
		// A bucket never gets the same grant twice in a row: the second would change nothing.
		last, _ := c.Sessions["gcp.bucket.grant"].(map[string]string)
		if last == nil {
			last = map[string]string{}
			c.Sessions["gcp.bucket.grant"] = last
		}
		teams := slices.DeleteFunc([]string{"data", "backend", "platform", "analytics"}, func(t string) bool { return t == last[b.ARN] })
		team := sdk.Pick(c, teams)
		last[b.ARN] = team
		group := "group:" + team + "-team@" + c.World.ActivePeople[0].Domain
		return ev(c, ts, ciActor(c, project, nil), project, "storage.googleapis.com", "storage.setIamPermissions", b.ARN, "gcs_bucket",
			map[string]string{"bucket_name": b.Name, "location": "us"}, "storage.buckets.setIamPolicy", true, b.Managed,
			nil, nil, iamAuditData(iampb.BindingDelta_ADD, "roles/storage.objectViewer", group), false, //nolint:staticcheck // see iamAuditData
			"baseline", "", nil), 0, true
	}
}

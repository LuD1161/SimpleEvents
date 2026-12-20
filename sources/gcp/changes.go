package gcp

import (
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
)

// Baseline writes follow the clock (gcp.events), as for AWS: each CI repository deploys a few times a working day
// through workload identity, and people change resources with gcloud now and then. Rates, sizes and gaps are
// configuration. With gcp.writes.repeat_identical false every write moves a resource to a new state, so an
// identical request never repeats back to back.

func queue(c *sdk.Ctx) *cadence.Queue {
	return cadence.For(c, "gcp.cadence", func() *cadence.Queue {
		return cadence.NewQueue("gcp", c.World.GCP.Schedule, c.World, plan)
	})
}

func plan(w *sdk.World) []cadence.Spec {
	g := w.GCP
	ev := g.Events
	l := g.Lookalikes
	pickProject := func(r *rand.Rand) string {
		if r.Float64() < g.Baseline.ProdShare {
			return w.GCPProd
		}
		return w.GCPStaging
	}
	specs := []cadence.Spec{
		{Kind: "events.deploy", Rate: ev.Deploy.Rate, Units: len(w.CIRepos), Make: func(r *rand.Rand, _ float64, repo int) *cadence.Seq {
			project := pickProject(r)
			n := cadence.IntIn(r, ev.Deploy.Resources)
			if len(managedIn(w, project)) == 0 {
				return nil // nothing in the project for Terraform to change (no managed resource of the deploy kinds)
			}
			return &cadence.Seq{Next: deploy(repo, project, n)}
		}},
		{Kind: "events.hand_change", Rate: ev.HandChange.Rate, Scale: float64(len(w.ActivePeople)), Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			project := pickProject(r)
			managed := r.Float64() < ev.HandChange.TerraformManaged
			if len(handPool(w, project, managed)) == 0 {
				return nil
			}
			return &cadence.Seq{Next: handChange(project, managed)}
		}},
		{Kind: "lookalikes.internal_firewall", Rate: l.InternalFirewall.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("internal_firewall", internalFirewall(pickProject(r)))}
		}},
		{Kind: "lookalikes.debug_sink", Rate: l.DebugSink.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("debug_sink", debugSink(pickProject(r)))}
		}},
		{Kind: "lookalikes.sa_key_rotation", Rate: l.SAKeyRotation.Rate, Make: func(*rand.Rand, float64, int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("sa_key_rotation", saKeyRotation(w.GCPProd))}
		}},
		{Kind: "lookalikes.bucket_group_grant", Rate: l.BucketGroupGrant.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("bucket_group_grant", bucketGroupGrant(pickProject(r)))}
		}},
	}
	specs = append(specs, networkSpecs(w, pickProject)...)    // VPC networks (network.go)
	specs = append(specs, gkeSpecs(w)...)                     // GKE (gke.go)
	specs = append(specs, serverlessSpecs(w, pickProject)...) // Cloud Run and Cloud Functions (serverless.go)
	specs = append(specs, streamSpecs(w, pickProject)...)     // System Event and Policy Denied (streams.go)
	specs = append(specs, bqSpecs(w, pickProject)...)         // BigQuery (bigquery.go)
	specs = append(specs, sqlSpecs(w, pickProject)...)        // Cloud SQL (cloudsql.go)
	specs = append(specs, secretSpecs(w, pickProject)...)     // Secret Manager (secretmanager.go)
	return append(specs, kmsSpecs(w, pickProject)...)         // Cloud KMS (kms.go)
}

// inKinds reports whether kind is one of kinds, or kinds is empty (every kind).
func inKinds(kinds []string, kind string) bool {
	return len(kinds) == 0 || slices.Contains(kinds, kind)
}

func managedIn(w *sdk.World, project string) []sdk.Resource {
	var out []sdk.Resource
	for _, r := range w.Resources {
		if r.Account == project && r.Managed && inKinds(w.GCP.Events.Deploy.ResourceKinds, r.Kind) {
			out = append(out, r)
		}
	}
	return out
}

func handPool(w *sdk.World, project string, managed bool) []sdk.Resource {
	var out []sdk.Resource
	for _, r := range w.Resources {
		if r.Account == project && r.Managed == managed && inKinds(w.GCP.Events.HandChange.ResourceKinds, r.Kind) && strings.HasPrefix(r.Kind, "google_") {
			out = append(out, r)
		}
	}
	return out
}

// deploy is one terraform apply by CI repository repo in project, changing 1 to n resources the repository owns.
// The run first exchanges its GitHub OIDC token at STS and gets an access token for the deploy service account
// (actors.go), the two Data Access entries Workload Identity Federation writes before the first change.
func deploy(repo int, project string, n int) cadence.Next {
	var a *actor
	var rp sdk.CIRepo
	var todo []sdk.Resource
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		d := c.World.GCP.Events.Deploy
		step++
		switch step {
		case 1:
			rp = c.World.CIRepos[repo%len(c.World.CIRepos)]
			x := ciActor(c, project, &rp)
			a = &x
			return exchangeToken(c, ts, *a, project, rp, "baseline", ""), cadence.Gap(c, d.GapSeconds), false
		case 2:
			return accessToken(c, ts, federatedActor(*a, wifPrincipal(c, project, rp)), deploySA(project), "baseline", ""), cadence.Gap(c, d.GapSeconds), false
		}
		if todo == nil {
			all := managedIn(c.World, project)
			for _, r := range all {
				if int(c.Stable("tf-owner", r.Account, r.TFName)%uint64(len(c.World.CIRepos))) == repo%len(c.World.CIRepos) {
					todo = append(todo, r)
				}
			}
			if len(todo) == 0 {
				todo = all
			}
			c.RNG.Shuffle(len(todo), func(i, j int) { todo[i], todo[j] = todo[j], todo[i] })
			todo = todo[:min(n, len(todo))]
		}
		r := todo[0]
		todo = todo[1:]
		return stateful(c, ts, *a, r), cadence.Gap(c, d.GapSeconds), len(todo) == 0
	}
}

// handChange is a person changing a resource with gcloud: one write.
func handChange(project string, managed bool) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		return stateful(c, ts, baselineUser(c, ts, sdk.PersonAt(c, ts)), sdk.Pick(c, handPool(c.World, project, managed))), 0, true
	}
}

// resState is what the baseline knows about one resource, so a write is always a change.
type resState struct {
	firewall string // firewall: the current rule, "ranges|ports"
	sink     string // sink: the current filter
	revision int    // service account: description revision
}

func stateOf(c *sdk.Ctx, r sdk.Resource) *resState {
	m, ok := c.Sessions["gcp.state"].(map[string]*resState)
	if !ok {
		m = map[string]*resState{}
		c.Sessions["gcp.state"] = m
	}
	k := r.Account + "|" + r.ARN
	s, ok := m[k]
	if !ok {
		h := c.Stable("gcp-res-state", k)
		s = &resState{firewall: firewallRules[h%uint64(len(firewallRules))], sink: sinkFilters[(h>>8)%uint64(len(sinkFilters))],
			revision: 1 + int((h>>16)%20)}
		m[k] = s
	}
	return s
}

var (
	firewallRules = []string{"10.0.0.0/8|443", "10.0.0.0/8|443,8080", "10.128.0.0/9|443", "10.0.0.0/8,172.16.0.0/12|443",
		"10.128.0.0/9|443,9090", "192.168.0.0/16|5432"}
	sinkFilters = []string{`logName:"cloudaudit.googleapis.com"`, `logName:"cloudaudit.googleapis.com" AND severity>=NOTICE`,
		`logName:"cloudaudit.googleapis.com" OR resource.type="gce_instance"`, `logName:"cloudaudit.googleapis.com" AND NOT protoPayload.methodName:"list"`}
)

// otherString is the next value of a setting whose current value is cur: any other value of xs, or with
// gcp.writes.repeat_identical true any value at all, cur included.
func otherString(c *sdk.Ctx, xs []string, cur string) string {
	if c.World.GCP.Writes.RepeatIdentical {
		return sdk.Pick(c, xs)
	}
	var pool []string
	for _, x := range xs {
		if x != cur {
			pool = append(pool, x)
		}
	}
	return sdk.Pick(c, pool)
}

func toAny(xs []string) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}

// stateful is one baseline write to r by a: a real change from r's current state.
func stateful(c *sdk.Ctx, ts float64, a actor, r sdk.Resource) sdk.Ev {
	if e, ok := netWrite(c, ts, a, r, "baseline", ""); ok { // VPC networks (network.go)
		return e
	}
	s := stateOf(c, r)
	p := r.Account
	commit := c.Hex(7)
	switch r.Kind {
	case "google_storage_bucket":
		req := mustStruct(map[string]any{"labels": map[string]any{"managed-by": "terraform", "git-commit": commit}})
		return ev(c, ts, a, p, "storage.googleapis.com", "storage.buckets.update", r.ARN, "gcs_bucket",
			map[string]string{"bucket_name": r.Name, "location": "us"}, "storage.buckets.update", true, r.Managed,
			req, nil, nil, false, "baseline", "", nil)
	case "google_compute_firewall":
		s.firewall = otherString(c, firewallRules, s.firewall)
		ranges, ports, _ := strings.Cut(s.firewall, "|")
		req := mustStruct(map[string]any{"sourceRanges": toAny(strings.Split(ranges, ",")),
			"allowed": []any{map[string]any{"IPProtocol": "tcp", "ports": toAny(strings.Split(ports, ","))}}})
		return ev(c, ts, a, p, "compute.googleapis.com", "v1.compute.firewalls.patch", r.ARN, "gce_firewall_rule",
			map[string]string{"firewall_rule_id": firewallID(c, r.Account+"|"+r.ARN)}, "compute.firewalls.update", true, r.Managed,
			req, nil, nil, false, "baseline", "", nil)
	case "google_compute_instance":
		req := mustStruct(map[string]any{"labels": []any{map[string]any{"key": "owner", "value": "platform"},
			map[string]any{"key": "git-commit", "value": commit}}})
		return ev(c, ts, a, p, "compute.googleapis.com", "v1.compute.instances.setLabels", r.ARN, "gce_instance",
			map[string]string{"zone": r.Region, "instance_id": r.Extra["instance_id"]}, "compute.instances.setLabels",
			true, r.Managed, req, nil, nil, false, "baseline", "", nil)
	case "google_service_account":
		s.revision++
		req := mustStruct(map[string]any{"service_account": map[string]any{"description": "Managed by Terraform, revision " + strconv.Itoa(s.revision)}})
		return ev(c, ts, a, p, "iam.googleapis.com", "google.iam.admin.v1.PatchServiceAccount", r.ARN,
			"service_account", map[string]string{"email_id": r.Name, "unique_id": saUniqueID(c, r)},
			"iam.serviceAccounts.update", true, r.Managed, req, nil, nil, false, "baseline", "", nil)
	case gkeClusterKind, gkeNodePoolKind:
		return gkeStateful(c, ts, a, r, "baseline", "")
	case sqlKind: // Cloud SQL (cloudsql.go)
		return sqlWrite(c, ts, a, r, "baseline", "")
	}
	s.sink = otherString(c, sinkFilters, s.sink)
	req := mustStruct(map[string]any{"sinkName": r.ARN, "sink": map[string]any{"name": r.Name, "filter": s.sink}})
	return ev(c, ts, a, p, "logging.googleapis.com", "google.logging.v2.ConfigServiceV2.UpdateSink", r.ARN,
		"logging_sink", map[string]string{"name": r.Name}, "logging.sinks.update", true, r.Managed,
		req, nil, nil, false, "baseline", "", nil)
}

package all

// The name-only gap: a detection whose labelled event name never occurs in benign traffic scores precision 1.0
// for any rule that matches the name, so its precision measures nothing. Every labelled event name must occur in
// a default week's baseline, and each lookalike added to close the gap must cost a name-only rule false
// positives while the rule using the field docs/scoring.md "Lookalikes" documents stays perfect.

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// minBaselineSameName is the fewest baseline events a labelled event name must have in a default week, on average
// over baselineSeeds. Three is as many as a default run plants incidents of one scenario (--per-scenario 3).
const minBaselineSameName = 3

// baselineSeeds are the seeds whose default weeks TestEveryDetectionNameOccursInBaseline averages. Sources share
// one random stream in a mixed run, so any change to one source moves the rare counts of another; one seed of one
// week is too thin a sample for a rare event, and an average over several is not.
var baselineSeeds = []int64{1, 2, 3, 4, 5}

// readmeMix is the five-source mix of the README and the SIEM harness.
var readmeMix = []core.Weighted{{Name: "aws", Weight: 0.4}, {Name: "gcp", Weight: 0.2}, {Name: "okta", Weight: 0.2},
	{Name: "github", Weight: 0.1}, {Name: "workspace", Weight: 0.1}}

func TestEveryDetectionNameOccursInBaseline(t *testing.T) {
	var names []string
	declared := map[string]bool{}
	for _, sc := range core.Default.Scenarios() {
		if sc.OptIn { // the change stories are not part of the default week
			continue
		}
		names = append(names, sc.Name)
		for _, d := range sc.Detections {
			declared[d] = true
		}
	}
	labelled := map[string]map[string]bool{} // detection -> event names it is labelled on, in any seed's week
	baseline := map[string][]int{}           // source|event name -> baseline events, per seed
	for i, seed := range baselineSeeds {
		// generate -n 100000 --seed <seed> --end 2026-11-01T00:00:00Z --sources aws=0.4,gcp=0.2,okta=0.2,github=0.1,workspace=0.1
		evs := run(t, seed, 100000, 1, readmeMix, names)
		for j := range evs {
			e := &evs[j]
			name, ok := core.EventName(e)
			if !ok {
				t.Fatalf("%s record has no event name", e.Source)
			}
			key := e.Source + "|" + name
			if e.Label.Scenario == "baseline" {
				if baseline[key] == nil {
					baseline[key] = make([]int, len(baselineSeeds))
				}
				baseline[key][i]++
			}
			for _, d := range e.Label.Detections {
				if labelled[d] == nil {
					labelled[d] = map[string]bool{}
				}
				labelled[d][key] = true
			}
		}
	}
	for d := range declared {
		if len(labelled[d]) == 0 {
			t.Errorf("detection %s is declared but no event of the default weeks carries it", d)
		}
	}
	var dets []string
	for d := range labelled {
		dets = append(dets, d)
	}
	sort.Strings(dets)
	for _, d := range dets {
		for key := range labelled[d] {
			sum := 0
			for _, n := range baseline[key] {
				sum += n
			}
			if sum < minBaselineSameName*len(baselineSeeds) {
				t.Errorf("%s is labelled on %s, which occurs %v times in the baselines of default weeks at seeds %v (want at least %d a week on average): "+
					"a rule on the event name alone scores precision 1.0; add a lookalike (docs/scoring.md, Lookalikes)",
					d, key, baseline[key], baselineSeeds, minBaselineSameName)
			}
		}
	}
	if testing.Verbose() {
		t.Logf("aws.cloudtrail|AwsApiCall/AttachRolePolicy per seed %v: %v", baselineSeeds, baseline["aws.cloudtrail|AwsApiCall/AttachRolePolicy"])
	}
}

// gcpReq is a GCP record's protoPayload as a map.
func gcpReq(e core.Ev) map[string]any {
	var p map[string]any
	if err := json.Unmarshal(rec(e)["protoPayload"].(json.RawMessage), &p); err != nil {
		panic(err)
	}
	return p
}

// at reads a dotted path of nested maps.
func at(m map[string]any, path string) any {
	var v any = m
	for _, k := range strings.Split(path, ".") {
		mm, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = mm[k]
	}
	return v
}

// named alerts on every event of source whose event name is one of names, when keep (nil: always) accepts it.
func named(source string, keep func(e core.Ev) bool, names ...string) func([]core.Ev) []string {
	return func(evs []core.Ev) []string {
		return ids(evs, func(i int) bool {
			e := evs[i]
			if e.Source != source {
				return false
			}
			n, _ := core.EventName(&e)
			return slices.Contains(names, n) && (keep == nil || keep(e))
		})
	}
}

// configured is the set of resource ARNs of kind in the default world.
func configured(kind string) map[string]bool {
	out := map[string]bool{}
	for _, r := range world.Default().Res(kind, world.Query{}) {
		out[r.ARN] = true
	}
	return out
}

// offboardedLogins are the GitHub logins and IAM user names that belong to offboarded people.
func offboardedLogins() map[string]bool {
	w := world.Default()
	out := map[string]bool{}
	for _, p := range w.Offboarded {
		out[strings.ReplaceAll(p.Handle, ".", "-")] = true
		for _, u := range w.IamUsers {
			if u.Owner == p.Email() {
				out[u.Name] = true
			}
		}
	}
	return out
}

// vpcscCalls are the reads a VPC Service Controls perimeter denies in the default world (gcp.audit_streams.policy.calls).
var vpcscCalls = []string{"google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion", "storage.objects.list", "storage.objects.get"}

// githubOwners are the GitHub logins of the default world's owner teams (github.owner_teams).
func init() {
	aws := []core.Weighted{{Name: "aws", Weight: 1}}
	gcp := []core.Weighted{{Name: "gcp", Weight: 1}}
	github := []core.Weighted{{Name: "github", Weight: 1}}
	okta := []core.Weighted{{Name: "okta", Weight: 1}}
	trails, sinks := configured("aws_cloudtrail"), configured("google_logging_project_sink")
	gone := offboardedLogins()
	unfamiliar := world.Default().Net.Unfamiliar
	people := map[string]bool{}
	for _, p := range world.Default().People {
		people[p.Email()] = true
	}
	pairs = append(pairs,
		pair{name: "test_trail", scenario: "cloudtrail_logging_disabled", detection: "logging_disabled", mix: aws,
			naive: named("aws.cloudtrail", nil, "AwsApiCall/StopLogging", "AwsApiCall/DeleteTrail"),
			correct: named("aws.cloudtrail", func(e core.Ev) bool { // only the account's own, configured trail
				n, _ := at(rec(e), "requestParameters.name").(string)
				return trails[n]
			}, "AwsApiCall/StopLogging", "AwsApiCall/DeleteTrail")},
		pair{name: "bucket_policy_update", scenario: "s3_bucket_made_public", detection: "s3_bucket_public", mix: aws,
			naive: named("aws.cloudtrail", nil, "AwsApiCall/PutBucketPolicy"),
			correct: named("aws.cloudtrail", func(e core.Ev) bool { // an Allow to Principal "*"
				st, _ := at(rec(e), "requestParameters.bucketPolicy.Statement").([]any)
				return slices.ContainsFunc(st, func(s any) bool {
					m, _ := s.(map[string]any)
					return m["Effect"] == "Allow" && (m["Principal"] == "*" || at(m, "Principal.AWS") == "*")
				})
			}, "AwsApiCall/PutBucketPolicy")},
		pair{name: "log_delivery_acl", scenario: "offboarded_user_active", detection: "offboarded_still_active", mix: aws,
			naive: named("aws.cloudtrail", nil, "AwsApiCall/PutBucketAcl"),
			correct: named("aws.cloudtrail", func(e core.Ev) bool { // the key of an offboarded person's IAM user
				u, _ := at(rec(e), "userIdentity.userName").(string)
				return at(rec(e), "userIdentity.type") == "IAMUser" && gone[u]
			}, "AwsApiCall/PutBucketAcl")},
		pair{name: "internal_firewall", scenario: "gcp_firewall_open_to_world", detection: "gcp_firewall_open_world", mix: gcp,
			naive: named("gcp.audit", nil, "v1.compute.firewalls.insert"),
			correct: named("gcp.audit", func(e core.Ev) bool {
				r, _ := at(gcpReq(e), "request.sourceRanges").([]any)
				return slices.Contains(r, any("0.0.0.0/0"))
			}, "v1.compute.firewalls.insert")},
		pair{name: "debug_sink", scenario: "gcp_logging_sink_deleted", detection: "gcp_logging_sink_deleted", mix: gcp,
			naive: named("gcp.audit", nil, "google.logging.v2.ConfigServiceV2.DeleteSink"),
			correct: named("gcp.audit", func(e core.Ev) bool { // a configured sink
				return sinks[gcpReq(e)["resourceName"].(string)]
			}, "google.logging.v2.ConfigServiceV2.DeleteSink")},
		pair{name: "sa_key_rotation", scenario: "gcp_service_account_key_created", detection: "gcp_sa_key_created", mix: gcp,
			naive: named("gcp.audit", nil, "google.iam.admin.v1.CreateServiceAccountKey"),
			correct: named("gcp.audit", func(e core.Ev) bool { // minted by a person, not a service account
				who, _ := at(gcpReq(e), "authenticationInfo.principalEmail").(string)
				return !strings.HasSuffix(who, ".gserviceaccount.com")
			}, "google.iam.admin.v1.CreateServiceAccountKey")},
		pair{name: "bucket_group_grant", scenario: "gcs_bucket_made_public", detection: "gcs_bucket_public", mix: gcp,
			naive: named("gcp.audit", nil, "storage.setIamPermissions"),
			correct: named("gcp.audit", func(e core.Ev) bool { // a binding added for allUsers or allAuthenticatedUsers
				ds, _ := at(gcpReq(e), "serviceData.policyDelta.bindingDeltas").([]any)
				return slices.ContainsFunc(ds, func(d any) bool {
					m, _ := d.(map[string]any)
					return m["action"] == "ADD" && (m["member"] == "allUsers" || m["member"] == "allAuthenticatedUsers")
				})
			}, "storage.setIamPermissions")},
		pair{name: "secret_startup_reads", scenario: "gcp_secrets_bulk_access", detection: "gcp_secret_bulk_access", mix: gcp,
			naive: named("gcp.audit", nil, "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"),
			correct: named("gcp.audit", func(e core.Ev) bool { // a person, from a network in networks.unfamiliar
				who, _ := at(gcpReq(e), "authenticationInfo.principalEmail").(string)
				ip, err := netip.ParseAddr(fmt.Sprint(at(gcpReq(e), "requestMetadata.callerIp")))
				return !strings.HasSuffix(who, ".gserviceaccount.com") && err == nil && unfamiliar.Contains(ip)
			}, "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion")},
		pair{name: "gke_authorized_networks", scenario: "gcp_gke_control_plane_open_to_world", detection: "gcp_gke_control_plane_public", mix: gcp,
			naive: named("gcp.audit", nil, "google.container.v1.ClusterManager.UpdateCluster"),
			correct: named("gcp.audit", func(e core.Ev) bool { // 0.0.0.0/0 among the control plane's authorized networks
				bs, _ := at(gcpReq(e), "request.update.desiredControlPlaneEndpointsConfig.ipEndpointsConfig.authorizedNetworksConfig.cidrBlocks").([]any)
				return slices.ContainsFunc(bs, func(b any) bool { m, _ := b.(map[string]any); return m["cidrBlock"] == "0.0.0.0/0" })
			}, "google.container.v1.ClusterManager.UpdateCluster")},
		pair{name: "gke_legacy_abac_off", scenario: "gcp_gke_legacy_abac_enabled", detection: "gcp_gke_legacy_abac_enabled", mix: gcp,
			naive: named("gcp.audit", nil, "google.container.v1.ClusterManager.SetLegacyAbac"),
			correct: named("gcp.audit", func(e core.Ev) bool { return at(gcpReq(e), "request.enabled") == true },
				"google.container.v1.ClusterManager.SetLegacyAbac")},
		pair{name: "vpc_sc_ci_denial", scenario: "gcp_vpc_sc_perimeter_probe", detection: "gcp_vpc_sc_perimeter_probe", mix: gcp,
			naive: named("gcp.audit", func(e core.Ev) bool { return strings.HasSuffix(e.Log, "%2Fpolicy") }, vpcscCalls...),
			correct: named("gcp.audit", func(e core.Ev) bool { // a perimeter denial from a network in networks.unfamiliar
				ip, err := netip.ParseAddr(fmt.Sprint(at(gcpReq(e), "requestMetadata.callerIp")))
				return strings.HasSuffix(e.Log, "%2Fpolicy") && err == nil && unfamiliar.Contains(ip)
			}, vpcscCalls...)},
		pair{name: "public_preview_service", scenario: "gcp_cloud_run_public_invoker", detection: "gcp_cloud_run_public", mix: gcp,
			naive: named("gcp.audit", nil, "google.cloud.run.v2.Services.SetIamPolicy"),
			correct: named("gcp.audit", func(e core.Ev) bool { // allUsers added by a person, not a pipeline's service account
				who, _ := at(gcpReq(e), "authenticationInfo.principalEmail").(string)
				ds, _ := at(gcpReq(e), "serviceData.policyDelta.bindingDeltas").([]any)
				return !strings.HasSuffix(who, ".gserviceaccount.com") && slices.ContainsFunc(ds, func(d any) bool {
					m, _ := d.(map[string]any)
					return m["action"] == "ADD" && m["member"] == "allUsers"
				})
			}, "google.cloud.run.v2.Services.SetIamPolicy")},
		pair{name: "bq_partner_share", scenario: "gcp_bigquery_dataset_public", detection: "gcp_bigquery_dataset_public", mix: gcp,
			naive: named("gcp.audit", nil, "google.cloud.bigquery.v2.DatasetService.UpdateDataset"),
			correct: named("gcp.audit", func(e core.Ev) bool { // an access entry added for allAuthenticatedUsers or allUsers
				cs, _ := at(gcpReq(e), "metadata.datasetChange.accessChanges").([]any)
				return slices.ContainsFunc(cs, func(c any) bool {
					m, _ := c.(map[string]any)
					a, _ := m["access"].(map[string]any)
					return m["action"] == "ADD" && (a["specialGroup"] == "allAuthenticatedUsers" || a["iamMember"] == "allUsers")
				})
			}, "google.cloud.bigquery.v2.DatasetService.UpdateDataset")},
		pair{name: "bq_scheduled_export", scenario: "gcp_bigquery_extract_external", detection: "gcp_bigquery_extract_external", mix: gcp,
			naive: named("gcp.audit", func(e core.Ev) bool { // any extract job
				return at(gcpReq(e), "metadata.jobChange.job.jobConfig.type") == "EXPORT"
			}, "google.cloud.bigquery.v2.JobService.InsertJob"),
			correct: named("gcp.audit", func(e core.Ev) bool { // an extract to a bucket of another project
				uris, _ := at(gcpReq(e), "metadata.jobChange.job.jobConfig.extractConfig.destinationUris").([]any)
				return slices.ContainsFunc(uris, func(u any) bool { s, _ := u.(string); return !strings.HasPrefix(s, "gs://example-prod-exports/") })
			}, "google.cloud.bigquery.v2.JobService.InsertJob")},
		pair{name: "sql_office_network", scenario: "gcp_cloudsql_open_to_world", detection: "gcp_cloudsql_open_world", mix: gcp,
			naive: named("gcp.audit", nil, "cloudsql.instances.update"),
			correct: named("gcp.audit", func(e core.Ev) bool { // an authorized network of 0.0.0.0/0
				ns, _ := at(gcpReq(e), "request.body.settings.ipConfiguration.authorizedNetworks").([]any)
				return slices.ContainsFunc(ns, func(n any) bool { m, _ := n.(map[string]any); return m["value"] == "0.0.0.0/0" })
			}, "cloudsql.instances.update")},
		pair{name: "kms_version_retired", scenario: "gcp_kms_key_destruction_scheduled", detection: "gcp_kms_key_destroy_scheduled", mix: gcp,
			naive: named("gcp.audit", nil, "DestroyCryptoKeyVersion"),
			correct: named("gcp.audit", func(e core.Ev) bool { // a person, not a service account (CI or a job)
				who, _ := at(gcpReq(e), "authenticationInfo.principalEmail").(string)
				return !strings.HasSuffix(who, ".gserviceaccount.com")
			}, "DestroyCryptoKeyVersion")},
		pair{name: "internal_oauth_app", scenario: "github_oauth_app_created", detection: "github_oauth_app_created", mix: github,
			naive: named("github.audit", nil, "oauth_application.create"),
			correct: named("github.audit", func(e core.Ev) bool { // an owner session from an unfamiliar network
				ip, err := netip.ParseAddr(fmt.Sprint(rec(e)["actor_ip"]))
				return err == nil && unfamiliar.Contains(ip)
			}, "oauth_application.create")},
		pair{name: "release_branch_unprotect", scenario: "github_protected_branch_destroyed", detection: "github_protected_branch_destroyed", mix: github,
			naive: named("github.audit", nil, "protected_branch.destroy"),
			correct: named("github.audit", func(e core.Ev) bool { return rec(e)["name"] == "main" },
				"protected_branch.destroy")},
		pair{name: "archived_repo_delete", scenario: "github_offboarded_repo_destroyed", detection: "offboarded_still_active", mix: github,
			naive: named("github.audit", nil, "repo.destroy"),
			correct: named("github.audit", func(e core.Ev) bool { a, _ := rec(e)["actor"].(string); return gone[a] },
				"repo.destroy")},
		pair{name: "temporary_admin_grant", scenario: "okta_admin_role_granted", detection: "okta_admin_role_granted", mix: okta,
			naive: named("okta.system_log", nil, "user.account.privilege.grant"),
			correct: named("okta.system_log", func(e core.Ev) bool { // the Super Administrator role
				ts, _ := rec(e)["target"].([]any)
				return slices.ContainsFunc(ts, func(x any) bool { m, _ := x.(map[string]any); return m["id"] == "SUPER_ADMIN" })
			}, "user.account.privilege.grant")},
		pair{name: "test_account_cleanup", scenario: "okta_user_deactivated", detection: "okta_user_deactivated", mix: okta,
			naive: named("okta.system_log", nil, "user.lifecycle.deactivate"),
			correct: named("okta.system_log", func(e core.Ev) bool { // the target is a configured person
				ts, _ := rec(e)["target"].([]any)
				return slices.ContainsFunc(ts, func(x any) bool { m, _ := x.(map[string]any); return people[m["alternateId"].(string)] })
			}, "user.lifecycle.deactivate")},
	)
}

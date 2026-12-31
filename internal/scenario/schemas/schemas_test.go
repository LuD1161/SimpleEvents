package schemas

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	_ "github.com/LuD1161/SimpleEvents/sources/all"
	awssrc "github.com/LuD1161/SimpleEvents/sources/aws"
)

// awsAPIRunGap is the gap of every row the AWS API runs add: the captured calls of a service, replayed as
// baseline traffic; AWS schema 1 has no entity or action for them yet.
const awsReadGap = "only the Go aws source renders it (an aws.baseline.reads catalog read); AWS schema 1 has no action for it"

const awsAPIRunGap = "replayed only by the AWS API coverage run (aws.events.api_run); AWS schema 1 has no action for it"

func init() {
	for _, id := range awssrc.APIRunRowIDs() {
		catalogGaps["aws.cloudtrail/"+id] = awsAPIRunGap
	}
}

func TestEverySchemaLoads(t *testing.T) {
	r, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"aws:1", "gcp:1", "github:1", "okta:1", "workspace:1"}
	got := r.Providers()
	if len(got) != len(want) {
		t.Fatalf("providers = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("providers = %v, want %v", got, want)
		}
	}
}

// TestActionsNameCatalogRows: every action that names a catalog row names one the source registers (the part of
// the design's consistency test that S0 can check; renderers come with S1).
func TestActionsNameCatalogRows(t *testing.T) {
	r, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]map[string]bool{}
	for _, c := range sdk.EventCatalogs() {
		rows[c.Kind] = map[string]bool{}
		for _, row := range c.Rows {
			rows[c.Kind][row.ID] = true
		}
	}
	checked := 0
	for _, p := range []string{"aws", "okta", "gcp", "workspace"} {
		s := r.Schema(p, 1)
		if rows[s.EventKind] == nil {
			t.Fatalf("schema %s names event kind %q, which no source registers", p, s.EventKind)
		}
		for name, a := range s.Actions {
			if a.Catalog == "" {
				if a.Group != "B" && !a.Fact {
					t.Errorf("%s: a group A action needs its catalog row", name)
				}
				continue
			}
			checked++
			if !rows[s.EventKind][a.Catalog] {
				t.Errorf("%s names catalog row %q, which %s does not register", name, a.Catalog, s.EventKind)
			}
		}
	}
	if checked < 127 {
		t.Errorf("checked %d catalog rows, want at least 127", checked)
	}
}

// catalogGaps are catalog rows no scenario action names yet, each with the reason. A new row must get an action or
// a line here.
var catalogGaps = map[string]string{
	"aws.cloudtrail/AwsServiceEvent/AutomatedDefaultVpcCreation": "an AWS service event, not a call a scenario actor makes",
	"aws.cloudtrail/AwsServiceEvent/SharedSnapshotVolumeCreated": "an AWS service event, not a call a scenario actor makes",
	"aws.cloudtrail/AwsApiCall/CreateRole": "only the Go change story change.iam_role_path_recreated renders it; aws.iam.CreateRole is " +
		"a group B action of AWS schema 1, with no file renderer yet",
	"aws.cloudtrail/AwsApiCall/DeleteRole": "only the Go change story change.iam_role_path_recreated renders it; AWS schema 1 has no " +
		"aws.iam.DeleteRole action yet",
	"aws.cloudtrail/AwsApiCall/ReadFromRepository":        awsReadGap,
	"aws.cloudtrail/AwsApiCall/ListPackageVersions":       awsReadGap,
	"aws.cloudtrail/AwsApiCall/ListExecutions":            awsReadGap,
	"aws.cloudtrail/AwsApiCall/DescribeStateMachine":      awsReadGap,
	"aws.cloudtrail/AwsApiCall/ListShards":                awsReadGap,
	"aws.cloudtrail/AwsApiCall/DescribeTargetHealth":      awsReadGap,
	"aws.cloudtrail/AwsApiCall/ListTagsForResource":       awsReadGap,
	"aws.cloudtrail/AwsApiCall/ListTags":                  awsReadGap,
	"aws.cloudtrail/AwsApiCall/ListFindings":              awsReadGap,
	"aws.cloudtrail/AwsApiCall/GetAuthorizationToken":     awsReadGap,
	"aws.cloudtrail/AwsApiCall/ListInstanceAssociations":  awsReadGap,
	"aws.cloudtrail/AwsApiCall/GetResources":              awsReadGap,
	"aws.cloudtrail/AwsApiCall/SendTaskHeartbeat":         "only the Go aws source renders it (aws.events.machine_noise.states_task): a task token reported alive is machine noise, not a call a scenario actor makes",
	"aws.cloudtrail/AwsApiCall/SendTaskSuccess":           "only the Go aws source renders it (aws.events.machine_noise.states_task): a task token reported succeeded is machine noise, not a call a scenario actor makes",
	"aws.cloudtrail/AwsApiCall/SendTaskFailure":           "only the Go aws source renders it (aws.events.machine_noise.states_task): a task token reported failed is machine noise, not a call a scenario actor makes",
	"okta.system_log/user.authentication.auth_via_mfa":    oktaFactorGap,
	"okta.system_log/system.push.send_factor_verify_push": oktaFactorGap,
	// GCP schema 1 predates these calls, and scenario files cannot render GCP actions yet (generate refuses them).
	"gcp.audit/google.identity.sts.v1.SecurityTokenService.ExchangeToken": gcpGap,
	"gcp.audit/GenerateAccessToken":                                       gcpGap,
	"gcp.audit/google.iam.admin.v1.CreateServiceAccount":                  gcpGap,
	"gcp.audit/google.iam.admin.v1.SetIAMPolicy":                          gcpGap,
	"gcp.audit/google.iam.admin.v1.DisableServiceAccount":                 gcpGap,
	"gcp.audit/google.iam.admin.v1.DeleteServiceAccount":                  gcpGap,
	"gcp.audit/v1.compute.instances.insert":                               gcpGap,
	"gcp.audit/v1.compute.instances.delete":                               gcpGap,
	"gcp.audit/v1.compute.firewalls.delete":                               gcpGap,
	"gcp.audit/storage.buckets.create":                                    gcpGap,
	"gcp.audit/storage.buckets.delete":                                    gcpGap,
	"gcp.audit/compute.instances.migrateOnHostMaintenance":                gcpSystemEvent,
	"gcp.audit/compute.instances.hostError":                               gcpSystemEvent,
	"gcp.audit/compute.instances.automaticRestart":                        gcpSystemEvent,
	"gcp.audit/google.api.appengine.v1.appengine.apps.services.get":       "a Policy Denied organization policy dry-run entry the Go gcp source renders; a denial, not a call a scenario actor makes",
}

const oktaFactorGap = "only the Go okta source renders it (the factors of a baseline sign-in and okta_mfa_fatigue); Okta schema 1 has no factor verification action yet"

const gcpSystemEvent = "a GCP System Event: Google acting on a resource by itself, not a call a scenario actor makes"

const gcpGap = "only the Go gcp source renders it; GCP schema 1 has no action for it, and scenario files cannot render GCP actions yet"

// TestCatalogRowsHaveActions is the reverse of TestActionsNameCatalogRows: every row the AWS, Okta, GCP and
// Workspace sources register has an action, or is a known gap with its reason.
func TestCatalogRowsHaveActions(t *testing.T) {
	r, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{}
	kinds := map[string]bool{}
	for _, p := range []string{"aws", "okta", "gcp", "workspace"} {
		s := r.Schema(p, 1)
		kinds[s.EventKind] = true
		for _, a := range s.Actions {
			if a.Catalog != "" {
				named[s.EventKind+"/"+a.Catalog] = true
			}
		}
	}
	for _, c := range sdk.EventCatalogs() {
		if !kinds[c.Kind] {
			continue
		}
		for _, row := range c.Rows {
			k := c.Kind + "/" + row.ID
			gap := catalogGaps[k]
			if named[k] && gap == awsAPIRunGap {
				gap = "" // a row the runs share with a scenario action: both make the event, and it is no gap
			}
			if !named[k] && gap == "" {
				t.Errorf("catalog row %s has no scenario action and is not a known gap", k)
			}
			if named[k] && gap != "" {
				t.Errorf("catalog row %s has an action now; drop it from catalogGaps", k)
			}
		}
	}
}

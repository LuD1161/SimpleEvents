package cli

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// nouns says, for every call whose truth row is a create or a delete, the verb and the noun it creates or deletes
// (hub ADR-0002, "Noun and verb"): the subject a row of that call must name. A call is here when it writes create
// or delete, or when it changes a noun that has its own ID (UpdateAccessKey changes the key, not its user). Any
// create or delete row of a call missing from this table fails the test, so a new writer has to say which noun it
// begins or ends.
var nouns = map[string]struct {
	verb    string
	subject string // regexp the row's subject must match
}{
	// AWS: an access key is its own noun, named by its id; the user that owns it is in related.
	"CreateAccessKey": {"create", `^AKIA[A-Z0-9]{16}$`},
	"UpdateAccessKey": {"update", `^AKIA[A-Z0-9]{16}$`},
	"DeleteAccessKey": {"delete", `^AKIA[A-Z0-9]{16}$`},
	"CreateUser":      {"create", `^arn:aws:iam::\d{12}:user/[^/]+$`},
	"DeleteUser":      {"delete", `^arn:aws:iam::\d{12}:user/[^/]+$`},
	"CreateRole":      {"create", `^arn:aws:iam::\d{12}:role/.+$`},
	"DeleteRole":      {"delete", `^arn:aws:iam::\d{12}:role/.+$`},
	"CreateBucket":    {"create", `^arn:aws:s3:::[^/]+$`},
	"DeleteBucket":    {"delete", `^arn:aws:s3:::[^/]+$`},
	// AWS writes the source derives (sources/aws/truth.go): the instance, VPC or trail the call begins or ends
	"RunInstances":                {"create", `^arn:aws:ec2:[a-z0-9-]+:\d{12}:instance/i-[0-9a-f]+$`},
	"AutomatedDefaultVpcCreation": {"create", `^arn:aws:ec2:[a-z0-9-]+:\d{12}:vpc/vpc-[0-9a-f]+$`},
	"CreateTrail":                 {"create", `^arn:aws:cloudtrail:[a-z0-9-]+:\d{12}:trail/[^/]+$`},
	"DeleteTrail":                 {"delete", `^arn:aws:cloudtrail:[a-z0-9-]+:\d{12}:trail/[^/]+$`},
	// Okta and Google Workspace: the user
	"user.lifecycle.create":           {"create", `^00u`},
	"user.lifecycle.delete.initiated": {"delete", `^00u`},
	"CREATE_USER":                     {"create", `^[^@/]+@[^@/]+$`},
	"DELETE_USER":                     {"delete", `^[^@/]+@[^@/]+$`},
	// GCP: the resource the method names, by its full resource name
	"storage.buckets.create":                                                  {"create", `^projects/_/buckets/[^/]+$`},
	"storage.buckets.delete":                                                  {"delete", `^projects/_/buckets/[^/]+$`},
	"v1.compute.firewalls.insert":                                             {"create", `^projects/[^/]+/global/firewalls/[^/]+$`},
	"v1.compute.firewalls.delete":                                             {"delete", `^projects/[^/]+/global/firewalls/[^/]+$`},
	"v1.compute.instances.insert":                                             {"create", `^projects/[^/]+/zones/[^/]+/instances/[^/]+$`},
	"v1.compute.instances.delete":                                             {"delete", `^projects/[^/]+/zones/[^/]+/instances/[^/]+$`},
	"v1.compute.networks.insert":                                              {"create", `^projects/[^/]+/global/networks/[^/]+$`},
	"v1.compute.networks.delete":                                              {"delete", `^projects/[^/]+/global/networks/[^/]+$`},
	"v1.compute.subnetworks.insert":                                           {"create", `^projects/[^/]+/regions/[^/]+/subnetworks/[^/]+$`},
	"v1.compute.subnetworks.delete":                                           {"delete", `^projects/[^/]+/regions/[^/]+/subnetworks/[^/]+$`},
	"v1.compute.routes.insert":                                                {"create", `^projects/[^/]+/global/routes/[^/]+$`},
	"v1.compute.routes.delete":                                                {"delete", `^projects/[^/]+/global/routes/[^/]+$`},
	"google.iam.admin.v1.CreateServiceAccount":                                {"create", `^projects/[^/]+/serviceAccounts/[^/]+$`},
	"google.iam.admin.v1.DeleteServiceAccount":                                {"delete", `^projects/[^/]+/serviceAccounts/[^/]+$`},
	"google.iam.admin.v1.CreateServiceAccountKey":                             {"create", `^projects/[^/]+/serviceAccounts/[^/]+/keys/[^/]+$`},
	"google.iam.admin.v1.DeleteServiceAccountKey":                             {"delete", `^projects/[^/]+/serviceAccounts/[^/]+/keys/[^/]+$`},
	"google.logging.v2.ConfigServiceV2.CreateSink":                            {"create", `^projects/[^/]+/sinks/[^/]+$`},
	"google.logging.v2.ConfigServiceV2.DeleteSink":                            {"delete", `^projects/[^/]+/sinks/[^/]+$`},
	"google.cloud.secretmanager.v1.SecretManagerService.CreateSecret":         {"create", `^projects/[^/]+/secrets/[^/]+$`},
	"google.cloud.secretmanager.v1.SecretManagerService.DeleteSecret":         {"delete", `^projects/[^/]+/secrets/[^/]+$`},
	"google.cloud.secretmanager.v1.SecretManagerService.AddSecretVersion":     {"create", `^projects/[^/]+/secrets/[^/]+/versions/[^/]+$`},
	"google.cloud.secretmanager.v1.SecretManagerService.DestroySecretVersion": {"delete", `^projects/[^/]+/secrets/[^/]+/versions/[^/]+$`},
	"google.container.v1.ClusterManager.CreateCluster":                        {"create", `^projects/[^/]+/locations/[^/]+/clusters/[^/]+$`},
	"google.container.v1.ClusterManager.DeleteCluster":                        {"delete", `^projects/[^/]+/locations/[^/]+/clusters/[^/]+$`},
	"google.container.v1.ClusterManager.CreateNodePool":                       {"create", `^projects/[^/]+/locations/[^/]+/clusters/[^/]+/nodePools/[^/]+$`},
	"google.container.v1.ClusterManager.DeleteNodePool":                       {"delete", `^projects/[^/]+/locations/[^/]+/clusters/[^/]+/nodePools/[^/]+$`},
	"google.cloud.run.v2.Services.CreateService":                              {"create", `^projects/[^/]+/locations/[^/]+/services/[^/]+$`},
	"google.cloud.run.v2.Services.DeleteService":                              {"delete", `^projects/[^/]+/locations/[^/]+/services/[^/]+$`},
	"google.cloud.functions.v2.FunctionService.CreateFunction":                {"create", `^projects/[^/]+/locations/[^/]+/functions/[^/]+$`},
	"google.cloud.functions.v2.FunctionService.DeleteFunction":                {"delete", `^projects/[^/]+/locations/[^/]+/functions/[^/]+$`},
	"google.cloud.bigquery.v2.DatasetService.InsertDataset":                   {"create", `^projects/[^/]+/datasets/[^/]+$`},
	"google.cloud.bigquery.v2.DatasetService.DeleteDataset":                   {"delete", `^projects/[^/]+/datasets/[^/]+$`},
	"google.cloud.bigquery.v2.TableService.InsertTable":                       {"create", `^projects/[^/]+/datasets/[^/]+/tables/[^/]+$`},
	"google.cloud.bigquery.v2.TableService.DeleteTable":                       {"delete", `^projects/[^/]+/datasets/[^/]+/tables/[^/]+$`},
	"cloudsql.instances.create":                                               {"create", `^projects/[^/]+/instances/[^/]+$`},
	"cloudsql.instances.delete":                                               {"delete", `^projects/[^/]+/instances/[^/]+$`},
	"cloudsql.users.create":                                                   {"create", `^projects/[^/]+/instances/[^/]+/users/[^/]+$`},
	"cloudsql.users.delete":                                                   {"delete", `^projects/[^/]+/instances/[^/]+/users/[^/]+$`},
	"cloudsql.backupRuns.create":                                              {"create", `^projects/[^/]+/instances/[^/]+/backupRuns/[^/]+$`},
	"CreateKeyRing":                                                           {"create", `^projects/[^/]+/locations/[^/]+/keyRings/[^/]+$`},
	"CreateCryptoKey":                                                         {"create", `^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+$`},
	"CreateCryptoKeyVersion":                                                  {"create", `^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+/cryptoKeyVersions/[^/]+$`},
}

// nounVerbErrors checks truth rows against hub ADR-0002, "Noun and verb": every action is create, update or
// delete; a create or a delete is written only on the noun its call creates or deletes (the nouns table); a call
// that names a noun with its own ID writes its row on that noun. It returns one line per wrong row.
func nounVerbErrors(rows []core.TimelineRow) []string {
	var errs []string
	for _, r := range rows {
		id := r.Source + " " + r.SourceEventID + " " + r.SourceAction
		if !slices.Contains(core.ChangeActions, r.Action) {
			errs = append(errs, id+": action "+r.Action+" is not one of create, update, delete")
			continue
		}
		n, ok := nouns[r.SourceAction]
		switch {
		case !ok && r.Action != "update":
			errs = append(errs, id+": "+r.Action+" from a call the nouns table does not list: say which noun it "+r.Action+"s")
		case !ok:
		case r.Action != n.verb:
			errs = append(errs, id+": action "+r.Action+", want "+n.verb)
		case !regexp.MustCompile(n.subject).MatchString(r.Subject):
			errs = append(errs, id+": "+r.Action+" on "+r.Subject+", which is not the noun the call "+n.verb+"s ("+n.subject+")")
		}
	}
	return errs
}

// Every truth writer follows the noun and verb rule (hub ADR-0002 v3.2): the Go change stories, the credential plan
// and the people's facts (lifecycle), revoked_key_used, every GCP write's method table, and the scenario files
// whose rows come from the provider schemas' change declarations. Two runs cover them: every scenario with every
// example and test scenario file over all sources, and the opt-in change stories; both on a fast key rotation, so
// keys are created, disabled and deleted inside the window.
func TestTruthFollowsNounAndVerb(t *testing.T) {
	if testing.Short() {
		t.Skip("two full generate runs")
	}
	t.Parallel()
	cfg := lifecycleConfig(t, fastRotation...)
	dir := t.TempDir()
	files, err := filepath.Glob("../../examples/aws/*.scenario.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("example files: %v %v", files, err)
	}
	more, err := filepath.Glob("testdata/scenariofiles/*.scenario.yaml")
	if err != nil || len(more) == 0 {
		t.Fatalf("test scenario files: %v %v", more, err)
	}
	runs := map[string][]string{
		"all": {"-n", "40000", "--scenarios", "all"},
		"change": {"-n", "20000", "--sources", "aws=0.4,gcp=0.2,okta=0.15,github=0.1,workspace=0.15", "--scenarios",
			"change.s3_bucket_recreated,change.same_second_policy,change.failed_and_interleaved,change.iam_role_path_recreated," +
				"change.self_asserted_session,change.okta_group_rule,change.recycled_unseen_offboarding,change.person_connected_later," +
				"change.recycled_email,revoked_key_used"},
	}
	for _, f := range append(files, more...) {
		runs["all"] = append(runs["all"], "--scenario-file", f)
	}
	seen := map[string]int{}
	for _, name := range []string{"all", "change"} {
		truth := filepath.Join(dir, name+".jsonl")
		args := append([]string{"generate", "--end", "2026-12-01T00:00:00Z", "--days", "30", "--seed", "7", "-q", "--config", cfg,
			"-o", filepath.Join(dir, name+"-events.jsonl"), "--timeline-truth", truth}, runs[name]...)
		if r := runDefault(t, t.Context(), nil, args...); r.code != 0 {
			t.Fatalf("%s: generate: code %d: %s", name, r.code, r.err)
		}
		rows := truthRows(t, truth)
		for _, e := range nounVerbErrors(rows) {
			t.Errorf("%s: %s", name, e)
		}
		for _, r := range rows {
			seen[r.Source+" "+r.SourceAction]++
		}
	}
	// the runs reach every kind of writer: if one stops writing, the check above no longer covers it
	for _, w := range []string{
		"aws.cloudtrail CreateAccessKey", "aws.cloudtrail UpdateAccessKey", "aws.cloudtrail DeleteAccessKey", // plan, revoked_key_used
		"aws.cloudtrail CreateBucket", "aws.cloudtrail DeleteBucket", "aws.cloudtrail CreateRole", "aws.cloudtrail DeleteRole", // change stories, files
		"aws.cloudtrail CreateUser", "aws.cloudtrail AttachRolePolicy", "aws.cloudtrail PutBucketPolicy", // scenario files
		"aws.cloudtrail RunInstances", "aws.cloudtrail CreateTrail", "aws.cloudtrail DeleteTrail", // routine writes, lookalikes
		"gcp.audit storage.buckets.create", "gcp.audit google.iam.admin.v1.CreateServiceAccountKey", // GCP method table
		"okta.system_log user.lifecycle.create", "okta.system_log group.user_membership.add", // Okta
		"google.workspace CREATE_USER", "google.workspace DELETE_USER", "github.audit team.add_member", // Workspace, GitHub
		"lifecycle.plan left_at", // the people's facts
	} {
		if seen[w] == 0 {
			t.Errorf("no %s row in the runs", w)
		}
	}
}

// The check itself: a writer that emits a verb outside the three, a create on the key's user, or an access key
// update written on the user fails it.
func TestNounVerbErrors(t *testing.T) {
	t.Parallel()
	const user, key = "arn:aws:iam::111111111111:user/ci-deploy", "AKIAEXAMPLE234567ABC"
	ok := []core.TimelineRow{
		{SourceAction: "CreateAccessKey", Action: "create", Subject: key},
		{SourceAction: "UpdateAccessKey", Action: "update", Subject: key},
		{SourceAction: "PutBucketPolicy", Action: "update", Subject: "arn:aws:s3:::example-bucket"},
	}
	if errs := nounVerbErrors(ok); len(errs) != 0 {
		t.Fatalf("good rows: %v", errs)
	}
	for _, c := range []struct {
		row  core.TimelineRow
		want string
	}{
		{core.TimelineRow{SourceAction: "UpdateAccessKey", Action: "disable", Subject: key}, "action disable is not one of"},
		{core.TimelineRow{SourceAction: "CreateAccessKey", Action: "create", Subject: user}, "which is not the noun the call creates"},
		{core.TimelineRow{SourceAction: "CreateAccessKey", Action: "update", Subject: user}, "action update, want create"},
		{core.TimelineRow{SourceAction: "UpdateAccessKey", Action: "update", Subject: user}, "which is not the noun the call updates"},
		{core.TimelineRow{SourceAction: "PutBucketTagging", Action: "create", Subject: "arn:aws:s3:::example-bucket"}, "the nouns table does not list"},
	} {
		errs := nounVerbErrors([]core.TimelineRow{c.row})
		if len(errs) != 1 || !strings.Contains(errs[0], c.want) {
			t.Errorf("%+v: got %v, want %q", c.row, errs, c.want)
		}
	}
}

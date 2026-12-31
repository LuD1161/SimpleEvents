package aws

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	awsschema "github.com/LuD1161/SimpleEvents/sources/aws/schema"
)

// fileScenarios compiles every scenario file under examples/aws and the CLI's test files.
func fileScenarios(t *testing.T) map[string]*sdk.ScenarioFile {
	t.Helper()
	var paths []string
	for _, g := range []string{"../../examples/aws/*.scenario.yaml", "../../internal/cli/testdata/scenariofiles/*.scenario.yaml"} {
		m, _ := filepath.Glob(g)
		paths = append(paths, m...)
	}
	if len(paths) < 20 {
		t.Fatalf("found %d scenario files", len(paths))
	}
	out := map[string]*sdk.ScenarioFile{}
	for _, p := range paths {
		src, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`(?m)^schema: \{aws: 1\}`).Match(src) {
			continue // spans other providers: refused by FileScenario, which TestFileHelpers covers
		}
		cp, err := sdk.CompileScenarioFile(p, map[string]fs.FS{"aws": awsschema.FS})
		if err != nil {
			t.Fatal(err)
		}
		out[p] = cp
	}
	return out
}

// Every AWS-only scenario file renders: each incident yields records and labels that carry the file's scenario
// and incident (the engine stamps the class), NoEvent labels carry a known reason, and one seed gives one output.
// Files that use a provider with no file renderer are refused with the actions no source can render.
func TestFileScenariosRender(t *testing.T) {
	for path, cp := range fileScenarios(t) {
		sc, st, err := FileScenario(cp)
		if err != nil {
			if !strings.Contains(err.Error(), "no renderer yet for") || strings.Contains(err.Error(), "aws.") {
				t.Errorf("%s: %v", path, err)
			}
			continue
		}
		gen := func() ([]sdk.Ev, string) {
			evs := sdk.GenerateIncident(sdktest.Ctx(3), sc, end-30*86400, sc.Name+"-1")
			b, _ := json.Marshal(evs)
			return evs, string(b)
		}
		evs, a := gen()
		if len(evs) == 0 {
			t.Errorf("%s: no events (its Plan found no subject)", path)
			continue
		}
		for _, e := range evs {
			if e.NoEvent {
				if r := e.Label.NoEvent.Reason; r != sdk.ReasonAuthRejected && r != sdk.ReasonDeliveryGap {
					t.Errorf("%s: NoEvent reason %q", path, r)
				}
				continue
			}
			if e.Label.Scenario != sc.Name || e.Label.Incident == nil || *e.Label.Incident != sc.Name+"-1" {
				t.Errorf("%s: label %+v", path, e.Label)
			}
			if strings.Contains(string(mustJSON(t, e.Record)), "{hex:") {
				t.Errorf("%s: a name template was not filled: %s", path, mustJSON(t, e.Record))
			}
		}
		if _, b := gen(); a != b {
			t.Errorf("%s: two generations with one seed differ", path)
		}
		if st.Incidents.Load() != 2 || st.Records.Load()+st.NoEvents.Load() != int64(2*len(evs)) {
			t.Errorf("%s: stats %d incidents, %d records, %d NoEvents for 2 x %d events", path, st.Incidents.Load(), st.Records.Load(), st.NoEvents.Load(), len(evs))
		}
	}
}

func TestFileScenarioWebIdentityUsesRepositoryOIDC(t *testing.T) {
	cp := fileScenarios(t)["../../examples/aws/ci_terraform_apply.scenario.yaml"]
	if cp == nil {
		t.Fatal("ci_terraform_apply scenario was not compiled")
	}
	sc, _, err := FileScenario(cp)
	if err != nil {
		t.Fatal(err)
	}
	var assume sdk.Ev
	for _, e := range sdk.GenerateIncident(sdktest.Ctx(3), sc, end-30*86400, sc.Name+"-1") {
		if rec(e)["eventName"] == "AssumeRoleWithWebIdentity" {
			assume = e
			break
		}
	}
	if assume.Record == nil {
		t.Fatal("scenario did not render AssumeRoleWithWebIdentity")
	}
	r := rec(assume)
	if got := str0(ident(assume), "type"); got != "WebIdentityUser" {
		t.Fatalf("identity type %q, want WebIdentityUser", got)
	}
	sub := str0(r["responseElements"].(map[string]any), "subjectFromWebIdentityToken")
	if !strings.Contains(sub, "repo:example-org@") || !strings.Contains(sub, "/infra@") || !strings.Contains(sub, ":ref:refs/heads/main") {
		t.Fatalf("token subject %q does not identify the scenario repository", sub)
	}
	if assume.Label.Attribution.Kind != "repo" || assume.Label.Attribution.Value != "example-org/infra@refs/heads/main" {
		t.Fatalf("label attribution %+v does not identify the scenario repository", assume.Label.Attribution)
	}
}

func TestFileScenarioSAMLUsesSAMLUser(t *testing.T) {
	cp := fileScenarios(t)["../../examples/aws/saml_federation.scenario.yaml"]
	if cp == nil {
		t.Fatal("saml_federation scenario was not compiled")
	}
	sc, _, err := FileScenario(cp)
	if err != nil {
		t.Fatal(err)
	}
	evs := sdk.GenerateIncident(sdktest.Ctx(3), sc, end-30*86400, sc.Name+"-1")
	var assume, write sdk.Ev
	for _, e := range evs {
		name := fmt.Sprint(rec(e)["eventName"])
		if name == "AssumeRoleWithSAML" {
			assume = e
		} else if strings.HasPrefix(name, "UpdateFunctionConfiguration") {
			write = e
		}
	}
	if assume.Record == nil {
		t.Fatal("scenario did not render AssumeRoleWithSAML")
	}
	r := rec(assume)
	if got := str0(ident(assume), "type"); got != "SAMLUser" {
		t.Fatalf("identity type %q, want SAMLUser", got)
	}
	sessionARN := str(sub(r["responseElements"].(map[string]any), "assumedRoleUser"), "arn")
	if !strings.Contains(sessionARN, ":assumed-role/") {
		t.Fatalf("session arn %q", sessionARN)
	}
	if write.Record == nil {
		var names []string
		for _, e := range evs {
			names = append(names, fmt.Sprint(rec(e)["eventName"]))
		}
		t.Fatalf("no follow-on write; events %v", names)
	}
	if str0(ident(write), "arn") != sessionARN || str0(ident(write), "type") != "AssumedRole" {
		t.Fatalf("follow-on write identity %v, want AssumedRole with arn %s", ident(write), sessionARN)
	}
	if assume.Label.Attribution.Kind != "person" || assume.Label.Attribution.Confidence != "high" {
		t.Fatalf("label attribution %+v", assume.Label.Attribution)
	}
}

func TestFileScenarioWebIdentityHonorsSessionName(t *testing.T) {
	src, err := os.ReadFile("../../examples/aws/ci_terraform_apply.scenario.yaml")
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(src), "repo: example-org/infra, duration: 1h}", "repo: example-org/infra, duration: 1h, session_name: chosen-session}", 1)
	if edited == string(src) {
		t.Fatal("scenario anchor not found")
	}
	path := filepath.Join(t.TempDir(), "web_identity_session_name.scenario.yaml")
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	cp, err := sdk.CompileScenarioFile(path, map[string]fs.FS{"aws": awsschema.FS})
	if err != nil {
		t.Fatal(err)
	}
	sc, _, err := FileScenario(cp)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range sdk.GenerateIncident(sdktest.Ctx(3), sc, end-30*86400, sc.Name+"-1") {
		if rec(e)["eventName"] != "AssumeRoleWithWebIdentity" {
			continue
		}
		if got := str(sub(rec(e)["responseElements"].(map[string]any), "assumedRoleUser"), "arn"); !strings.HasSuffix(got, "/chosen-session") {
			t.Fatalf("session arn %q does not carry the scenario session_name", got)
		}
		return
	}
	t.Fatal("scenario did not render AssumeRoleWithWebIdentity")
}

// A regional scenario resource's record always carries that resource's region: bind: {region: ...} selects the
// world resource in that region, and the record, its truth subject and its ARN all agree. A region value the
// schema does not know, or a bind key the entity type does not have, is rejected by the checker.
func TestFileScenarioRegion(t *testing.T) {
	dir := t.TempDir()
	write := func(name, src string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const regionScenarioSrc = `language: 1
scenario: region_bound
summary: A regional resource is changed in the region its bind names.
schema: {aws: 1}
labels: {class: benign_control}
entities:
  person: {eng: {bind: {active: true}}}
  aws.lambda.function: {fn: {bind: {account: prod, region: us-west-2}}}
times: {t0: start}
events:
  - {id: change, do: aws.lambda.UpdateFunctionConfiguration, at: t0, actor: person.eng, function: aws.lambda.function.fn}
`
	good := write("region.scenario.yaml", regionScenarioSrc)
	cp, err := sdk.CompileScenarioFile(good, map[string]fs.FS{"aws": awsschema.FS})
	if err != nil {
		t.Fatal(err)
	}
	sc, _, err := FileScenario(cp)
	if err != nil {
		t.Fatal(err)
	}
	evs := sdk.GenerateIncident(sdktest.Ctx(3), sc, end-30*86400, sc.Name+"-1")
	if len(evs) == 0 {
		t.Fatal("no event rendered")
	}
	rec := rec(evs[0])
	if got := str(rec, "awsRegion"); got != "us-west-2" {
		t.Errorf("record awsRegion %q, want us-west-2", got)
	}
	if len(evs[0].Changes) == 0 || !strings.HasPrefix(evs[0].Changes[0].Subject, "arn:aws:lambda:us-west-2:") {
		t.Errorf("truth subject %v does not name the bound region", evs[0].Changes)
	}
	for _, tc := range []struct{ name, src, want string }{
		{"unknown region", strings.ReplaceAll(regionScenarioSrc, "us-west-2", "mars-1"), "region"},
		{"bucket has no region bind", `language: 1
scenario: bad_bind
summary: A bucket cannot bind a region.
schema: {aws: 1}
labels: {class: benign_control}
entities:
  person: {eng: {bind: {active: true}}}
  aws.s3.bucket: {b: {bind: {account: prod, region: us-east-1}}}
times: {t0: start}
events:
  - {id: list, do: aws.s3.ListBuckets, at: t0, actor: person.eng}
`, "no bind key"},
	} {
		path := write(strings.ReplaceAll(tc.name, " ", "_")+".scenario.yaml", tc.src)
		if _, err := sdk.CompileScenarioFile(path, map[string]fs.FS{"aws": awsschema.FS}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want it rejected mentioning %q", tc.name, err, tc.want)
		}
	}
}

// PutRolePolicy's request has the fields AWS requires (roleName, policyName, policyDocument, the document a JSON
// policy string) and none of the scenario-only policy/iam_policy fields.
func TestFilePutRolePolicyShape(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "put_role_policy.scenario.yaml")
	src := `language: 1
scenario: inline_policy_put
summary: An inline policy is put on a role.
schema: {aws: 1}
labels: {class: benign_control}
entities:
  person: {eng: {bind: {active: true}}}
  aws.iam.role: {role: {bind: {account: prod}}}
times: {t0: start}
events:
  - {id: put, do: aws.iam.PutRolePolicy, at: t0, actor: person.eng, role: aws.iam.role.role, policy: admin}
`
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	cp, err := sdk.CompileScenarioFile(path, map[string]fs.FS{"aws": awsschema.FS})
	if err != nil {
		t.Fatal(err)
	}
	sc, _, err := FileScenario(cp)
	if err != nil {
		t.Fatal(err)
	}
	evs := sdk.GenerateIncident(sdktest.Ctx(3), sc, end-30*86400, sc.Name+"-1")
	if len(evs) != 1 {
		t.Fatalf("%d events", len(evs))
	}
	rec := rec(evs[0])
	if name := str(rec, "eventName"); name != "PutRolePolicy" {
		t.Fatalf("eventName %q", name)
	}
	p := sub(rec, "requestParameters")
	if str(p, "roleName") == "" || str(p, "policyName") == "" || str(p, "policyDocument") == "" {
		t.Errorf("request missing a required field: %v", p)
	}
	for _, absent := range []string{"policy", "policyArn", "policy_arn", "iam_policy"} {
		if _, ok := p[absent]; ok {
			t.Errorf("request carries %q: %v", absent, p)
		}
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(str(p, "policyDocument")), &doc); err != nil || doc["Version"] != "2012-10-17" {
		t.Errorf("policyDocument is not a policy JSON string: %q (%v)", str(p, "policyDocument"), err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The doc's key rotation plans the disable and the delete of the bound key, so the credential plan agrees with
// the records.
func TestFileScenarioPlansKeyChanges(t *testing.T) {
	for path, cp := range fileScenarios(t) {
		if cp.Name != "key_rotation_clean" {
			continue
		}
		sc, _, err := FileScenario(cp)
		if err != nil {
			t.Fatal(err)
		}
		evs := sdk.GenerateIncident(sdktest.Ctx(5), sc, end-30*86400, "k-1")
		var names []string
		for _, e := range evs {
			names = append(names, rec(e)["eventName"].(string))
		}
		if strings.Join(names, ",") != "CreateAccessKey,ListBuckets,UpdateAccessKey,DeleteAccessKey" {
			t.Fatalf("%s: %v", path, names)
		}
		if evs[2].Changes == nil || evs[3].Changes == nil {
			t.Fatalf("%s: the key changes carry no timeline truth", path)
		}
		// the key is its own entity (hub ADR-0002, "Noun and verb"): create, update status, delete, user in related
		seq, subjects, lives := changeRows(evs)
		if strings.Join(seq, ",") != "create CreateAccessKey,update UpdateAccessKey status:,delete DeleteAccessKey" {
			t.Fatalf("%s: key rows %v", path, seq)
		}
		// the new key starts its own lifetime; the old key, bound to a planned key, is disabled and deleted
		for i, e := range []sdk.Ev{evs[0], evs[2], evs[3]} {
			ch := e.Changes[0]
			if !strings.HasPrefix(ch.Subject, "AKIA") || ch.Entity != "aws:"+ch.Subject || len(ch.Related) != 1 ||
				ch.Related[0] != evs[0].Changes[0].Related[0] || !strings.Contains(ch.Related[0], ":user/") {
				t.Fatalf("%s: row %d %+v", path, i, ch)
			}
		}
		if lives[0] != sdk.LifetimeByID+subjects[0] || subjects[1] == subjects[0] || subjects[2] != subjects[1] || lives[2] != lives[1] {
			t.Fatalf("%s: subjects %v lifetimes %v", path, subjects, lives)
		}
		if p := evs[2].Changes[0].Paths[0]; p.After != KeyInactive {
			t.Fatalf("%s: status after %q", path, p.After)
		}
		return
	}
	t.Fatal("key_rotation_clean not found")
}

func TestFileHelpers(t *testing.T) {
	c := sdktest.Ctx(1)
	if n := fileName(c, "user{hex:4}-{hex:6}"); len(n) != len("user")+4+1+6 || strings.Contains(n, "{") {
		t.Fatalf("fileName %q", n)
	}
	if fileName(c, "plain") != "plain" || fileName(c, "bad{hex:3") != "bad{hex:3" {
		t.Fatal("fileName changed a plain or broken template")
	}
	if camel("expire_days") != "expireDays" || camel("acl") != "acl" {
		t.Fatal("camel")
	}
	for _, typ := range []string{"aws.s3.bucket", "aws.iam.role", "aws.iam.policy", "aws.cloudtrail.trail", "aws.lambda.function", "aws.kms.key"} {
		if !strings.HasPrefix(fileARN(typ, "111111111111", "us-east-1", "x"), "arn:aws:") {
			t.Fatalf("fileARN %s", typ)
		}
	}
	if fileAccount(c, "staging") != staging(c) || fileAccount(c, "prod") != prod(c) {
		t.Fatal("fileAccount")
	}
	if _, _, ok := fileCall(sdk.FileEvent{Action: "okta.user.lifecycle.deactivate"}); ok {
		t.Fatal("fileCall accepted another provider")
	}
	if _, err := fileScenarioOf("okta.user.no_such_event"); err == nil {
		t.Fatal("FileScenario accepted an action no source renders")
	}
	if _, err := fileScenarioOf("gcp.iam.SetIamPolicy"); err == nil {
		t.Fatal("FileScenario accepted a provider with no file renderer")
	}
}

func fileScenarioOf(action string) (sdk.Scenario, error) {
	sc, _, err := FileScenario(&sdk.ScenarioFile{Name: "x", Events: []sdk.FileEvent{{Action: action}}})
	return sc, err
}

// changeRows are the truth changes of evs in order: action, source action and path, with each row's subject and
// lifetime.
func changeRows(evs []sdk.Ev) (seq []string, subjects, lives []string) {
	for _, e := range evs {
		for _, ch := range e.Changes {
			s := ch.Action + " " + ch.SourceAction
			for _, p := range ch.Paths {
				s += " " + p.Path + ":" + p.Op
			}
			seq, subjects, lives = append(seq, s), append(subjects, ch.Subject), append(lives, ch.Lifetime)
		}
	}
	return seq, subjects, lives
}

// An action's change effect in the schema gives a file's events the truth rows the Go change stories write: the
// same verbs and paths, a lifetime the file's create starts, and none for a failed call.
func TestFileChangeTruth(t *testing.T) {
	files := fileScenarios(t)
	compile := func(name string) *sdk.ScenarioFile {
		t.Helper()
		cp, err := sdk.CompileScenarioFile("../../examples/aws/"+name+".scenario.yaml", map[string]fs.FS{"aws": awsschema.FS})
		if err != nil {
			t.Fatal(err)
		}
		return cp
	}
	gen := func(cp *sdk.ScenarioFile) []sdk.Ev {
		t.Helper()
		sc, _, err := FileScenario(cp)
		if err != nil {
			t.Fatal(err)
		}
		return sdk.GenerateIncident(sdktest.Ctx(3), sc, end-30*86400, sc.Name+"-1")
	}
	if len(files) == 0 {
		t.Fatal("no files")
	}
	want := "create CreateBucket,update PutBucketPolicy bucketPolicy:set,update PutBucketLifecycle LifecycleConfiguration:set," +
		"delete DeleteBucket,create CreateBucket,update PutBucketPolicy bucketPolicy:set"

	// the file names two bucket entities: one lifetime each
	seq, subj, lives := changeRows(gen(compile("change.s3_bucket_recreated")))
	if strings.Join(seq, ",") != want {
		t.Fatalf("rows %v, want %s", seq, want)
	}
	if subj[0] != subj[3] || subj[4] != subj[5] || subj[0] == subj[4] || lives[0] != lives[3] || lives[4] != lives[5] || lives[0] == lives[4] {
		t.Fatalf("subjects %v, lifetimes %v", subj, lives)
	}

	// the checker refuses a second create of one entity; rendered anyway (the plan's resolved file retargeted to
	// one bucket), it starts a new lifetime of that entity
	sc, _, err := FileScenario(compile("change.s3_bucket_recreated"))
	if err != nil {
		t.Fatal(err)
	}
	plan := sc.Plan
	sc.Plan = func(p *sdk.Planner, sl sdk.Slot) (sdk.Handles, error) {
		h, err := plan(p, sl)
		if err != nil {
			return h, err
		}
		inc := h.(*filePlan).inc
		bkt, again := -1, -1
		for i, x := range inc.Entities {
			switch x.Name {
			case "bkt":
				bkt = i
			case "again":
				again = i
			}
		}
		for i := range inc.Events {
			e := &inc.Events[i]
			for j := range e.Fields {
				if e.Fields[j].Ent == again {
					e.Fields[j].Ent = bkt
				}
			}
			if e.Change != nil && e.Change.Ent == again {
				e.Change.Ent = bkt
			}
		}
		return h, nil
	}
	seq, subj, lives = changeRows(sdk.GenerateIncident(sdktest.Ctx(3), sc, end-30*86400, sc.Name+"-1"))
	if strings.Join(seq, ",") != want || subj[0] != subj[5] || lives[0] != lives[3] || lives[4] != lives[5] || lives[0] == lives[4] {
		t.Fatalf("one entity created twice: rows %v, subjects %v, lifetimes %v", seq, subj, lives)
	}

	// the denied policy makes no row; the role existed before the window and gains one policy (op add)
	seq, subj, lives = changeRows(gen(compile("change.failed_and_interleaved")))
	want = "create CreateBucket,update PutBucketPolicy bucketPolicy:set,update PutBucketAcl AccessControlPolicy:set," +
		"update PutBucketPolicy bucketPolicy:set,update AttachRolePolicy attachedPolicies:add"
	if strings.Join(seq, ",") != want {
		t.Fatalf("rows %v, want %s", seq, want)
	}
	if n := len(lives) - 1; lives[n] != sdk.LifetimePreWindow || !strings.Contains(subj[n], ":role/") || lives[0] == sdk.LifetimePreWindow {
		t.Fatalf("subjects %v, lifetimes %v", subj, lives)
	}
}

// A scenario file's PutBucketTagging logs S3's Tagging document, the shape SimpleChange reads a tag change from,
// never the file's tags field as a flat string.
func TestFilePutBucketTaggingShape(t *testing.T) {
	cp, err := sdk.CompileScenarioFile("../../examples/aws/change.self_asserted_session.scenario.yaml", map[string]fs.FS{"aws": awsschema.FS})
	if err != nil {
		t.Fatal(err)
	}
	sc, _, err := FileScenario(cp)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, e := range sdk.GenerateIncident(sdktest.Ctx(3), sc, end-30*86400, sc.Name+"-1") {
		rec, _ := e.Record.(map[string]any)
		if str(rec, "eventName") != "PutBucketTagging" {
			continue
		}
		seen++
		p := sub(rec, "requestParameters")
		if _, flat := p["tags"]; flat {
			t.Errorf("requestParameters keeps the file's tags field: %v", p)
		}
		tags, _ := sub(sub(p, "Tagging"), "TagSet")["Tag"].([]any)
		if len(tags) != 1 {
			t.Fatalf("TagSet %v, want one tag", sub(p, "Tagging"))
		}
		tag, _ := tags[0].(map[string]any)
		if tag["Key"] != "cost-center" || !strings.HasPrefix(fmt.Sprint(tag["Value"]), "cost-center-") || str(p, "bucketName") == "" {
			t.Errorf("tag %v, bucket %q", tag, str(p, "bucketName"))
		}
	}
	if seen != 1 {
		t.Fatalf("%d PutBucketTagging records, want 1", seen)
	}
	got := fmt.Sprint(fileTags(sdktest.Ctx(1), " env=prod, ,owner = ops "))
	if got != "[map[Key:env Value:prod] map[Key:owner Value:ops]]" {
		t.Errorf("fileTags: %s", got)
	}
}

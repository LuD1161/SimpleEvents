package aws

import (
	"encoding/json"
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
		if !strings.HasPrefix(fileARN(typ, "111111111111", "x"), "arn:aws:") {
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

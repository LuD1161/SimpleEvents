package config

import (
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v3"
)

func mustParse(t *testing.T, src string, o Options) *Config {
	t.Helper()
	c, err := Parse("test.yaml", []byte(src), o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func parseErr(t *testing.T, src string) string {
	t.Helper()
	_, err := Parse("test.yaml", []byte(src), Options{})
	if err == nil {
		t.Fatal("want an error")
	}
	return err.Error()
}

// edit replaces old with new in the default file, failing when old is absent.
func edit(t *testing.T, old, new string) string {
	t.Helper()
	s := string(defaultYAML)
	if !strings.Contains(s, old) {
		t.Fatalf("default.yaml lacks %q", old)
	}
	return strings.Replace(s, old, new, 1)
}

func lineOf(t *testing.T, src, needle string) int {
	t.Helper()
	i := strings.Index(src, needle)
	if i < 0 {
		t.Fatalf("no %q", needle)
	}
	return strings.Count(src[:i], "\n") + 1
}

func TestDefaultParsesAndIsEmbedded(t *testing.T) {
	disk, err := os.ReadFile("default.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if string(DefaultYAML()) != string(disk) {
		t.Fatal("embedded default differs from default.yaml")
	}
	c := Default()
	if c.AWS == nil || c.GCP == nil || c.Okta == nil || c.GitHub == nil || c.Workspace == nil {
		t.Fatal("the default configures every source")
	}
	_, o, err := Load("", Options{})
	if err != nil || !o.Builtin() || len(o.Short()) != 12 || !strings.HasPrefix(o.Describe(), "config: built-in default (sha256 ") {
		t.Fatalf("%v %+v", err, o)
	}
}

func TestUnknownKeyNamesLineAndSuggests(t *testing.T) {
	src := edit(t, "{name: deploy-legacy, owner:", "{name: deploy-legacy, ownr:")
	msg := parseErr(t, src)
	want := `unknown key "ownr" in aws.iam_users[0] (did you mean "owner"?)`
	if !strings.Contains(msg, want) || !strings.HasPrefix(msg, "test.yaml:"+itoa(lineOf(t, src, "ownr"))+":") {
		t.Fatalf("got %q", msg)
	}
	msg = parseErr(t, src+"\nzzz_unrelated: 1\n")
	if !strings.Contains(msg, `unknown key "zzz_unrelated" at the top level`) || strings.Contains(msg, "zzz_unrelated\" at the top level (did") {
		t.Fatalf("got %q", msg)
	}
}

func TestMissingRequiredKey(t *testing.T) {
	src := edit(t, "  - {handle: hana.kim, name: Hana Kim, team: data, home: Seoul}", "  - {handle: hana.kim, name: Hana Kim, home: Seoul}")
	msg := parseErr(t, src)
	if !strings.Contains(msg, `missing required key "team" in people[4]`) || !strings.Contains(msg, ":"+itoa(lineOf(t, src, "handle: hana.kim"))+":") {
		t.Fatalf("got %q", msg)
	}
	if msg := parseErr(t, "version: 1\n"); !strings.Contains(msg, `missing required key "people"`) {
		t.Fatalf("got %q", msg)
	}
	if msg := parseErr(t, ""); !strings.Contains(msg, "empty") {
		t.Fatalf("got %q", msg)
	}
	if msg := parseErr(t, edit(t, "version: 1", "version: one")); !strings.Contains(msg, "test.yaml:") {
		t.Fatalf("type errors name the file: %q", msg)
	}
	// A type error names the file, the line and the key path, like every other error.
	src = edit(t, "version: 1", "version: one")
	want := "test.yaml:" + itoa(lineOf(t, src, "version: one")) + `: version: expected a whole number, got "one"`
	if msg := parseErr(t, src); msg != want {
		t.Fatalf("got %q, want %q", msg, want)
	}
	src = edit(t, "{handle: hana.kim, name: Hana Kim, team: data, home: Seoul}", "{handle: hana.kim, name: Hana Kim, team: data, home: Seoul, offboarded: lots}")
	if msg := parseErr(t, src); !strings.Contains(msg, `people[4].offboarded: expected true or false, got "lots"`) {
		t.Fatalf("got %q", msg)
	}
	src = edit(t, "outside_hours_weight: 0.3", "outside_hours_weight: lots")
	if msg := parseErr(t, src); !strings.Contains(msg, `outside_hours_weight: expected a number, got "lots"`) || strings.Contains(msg, "unmarshal") {
		t.Fatalf("got %q", msg)
	}
	// A misspelled required key is one problem (the unknown key and its suggestion), not two.
	src = edit(t, "{handle: hana.kim, name: Hana Kim, team: data,", "{handle: hana.kim, name: Hana Kim, taem: data,")
	if msg := parseErr(t, src); !strings.Contains(msg, `unknown key "taem" in people[4] (did you mean "team"?)`) || strings.Contains(msg, "missing required") {
		t.Fatalf("got %q", msg)
	}
}

func TestBadReferences(t *testing.T) {
	for _, tc := range []struct{ old, new, want string }{
		{"{name: deploy-legacy, owner: priya.sharma}", "{name: deploy-legacy, owner: nobody}", `aws.iam_users[0].owner: "nobody" is not a handle in people`},
		{"    - account: staging ", "    - account: qa ", `aws.resources[1].account: "qa" is not an env in aws.accounts`},
		{"far_locations: [Sydney,", "far_locations: [Atlantis,", `okta.far_locations[0]: "Atlantis" is not a name in locations`},
		{"{handle: arjun.mehta,", "{handle: priya.sharma,", `people[1].handle: duplicate handle "priya.sharma"`},
		{"team: platform, home: Bengaluru}", "team: platform, home: Atlantis}", `people[0].home: "Atlantis" is not a name in locations`},
		{"timezone: Asia/Kolkata}", "timezone: Mars/Olympus}", `locations[0].timezone: "Mars/Olympus" is not an IANA time zone`},
		{"end: \"18:00\"", "end: \"08:00\"", `company.working_hours.end: 08:00 is not after start 09:00`},
		{"weekdays: [mon,", "weekdays: [mon, funday,", `is not one of mon`},
		{"min_travel_km: 5000", "min_travel_km: 25000", `no okta.far_locations entry is at least 25000 km`},
		{"people: 203.0.113.0/25", "people: 203.0.113.7/25", `has host bits set`},
		{"{id: \"222222222222\", env: staging}", "{id: \"222222222222\", env: prod}", `needs an entry with env staging`},
		{"workspace:\n  customer_id: C0a1b2c3d4e", "workspace:\n  customer_id: nope", `workspace.customer_id`},
	} {
		msg := parseErr(t, edit(t, tc.old, tc.new))
		if !strings.Contains(msg, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.new, msg, tc.want)
		}
	}
	// Without an IAM user owned by an offboarded person (the default has several), the offboarding scenarios have
	// no key to use.
	src := string(defaultYAML)
	for _, owned := range []string{"mateo-cli, owner: mateo.rossi", "grace-terraform, owner: grace.mwangi", "ravi-cli, owner: ravi.iyer", "liam-deploy, owner: liam.walsh"} {
		if !strings.Contains(src, owned) {
			t.Fatalf("default.yaml lacks %q", owned)
		}
		src = strings.Replace(src, owned, strings.Split(owned, ",")[0], 1)
	}
	if msg := parseErr(t, src); !strings.Contains(msg, "needs a user owned by an offboarded person") {
		t.Errorf("no offboarded owner: got %q", msg)
	}
}

func TestRealLookingValuesNeedTheFlag(t *testing.T) {
	for _, tc := range []struct{ old, new, key string }{
		{"domain: example.com", "domain: acme.io", "company.domain"},
		{"people: 203.0.113.0/25", "people: 10.20.0.0/16", "networks.people"},
		{`{id: "111111111111", env: prod}`, `{id: "123412341234", env: prod}`, "aws.accounts[0].id"},
		{"{id: example-prod-111111,", "{id: acme-prod-111111,", "gcp.projects[0].id"},
		{"org: example.okta.com", "org: acme.okta.com", "okta.org"},
		{"org: example-org ", "org: acme ", "github.org"},
	} {
		src := edit(t, tc.old, tc.new)
		msg := parseErr(t, src)
		if !strings.Contains(msg, tc.key+":") || !strings.Contains(msg, "--allow-real-values") {
			t.Errorf("%s: got %q", tc.new, msg)
		}
		mustParse(t, src, Options{AllowReal: true})
	}
}

func TestShowRoundTrips(t *testing.T) {
	c := Default()
	b, err := Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	back := mustParse(t, string(b), Options{})
	if !reflect.DeepEqual(c, back) {
		t.Fatal("config show output does not parse back to the same configuration")
	}
}

func TestSectionsAreOptional(t *testing.T) {
	src := string(defaultYAML)
	i := strings.Index(src, "# GitHub audit log.")
	j := strings.Index(src, "# Google Workspace")
	c := mustParse(t, src[:i]+src[j:], Options{})
	if c.GitHub != nil || c.Workspace == nil {
		t.Fatal("a left-out section stays nil")
	}
	if msg := parseErr(t, src[:i]+"github:\n"+src[j:]); !strings.Contains(msg, "github: empty section") {
		t.Fatalf("got %q", msg)
	}
}

// Every field is documented, and every key in default.yaml carries a comment: on its line, above it, or (for the
// keys of an inline {..} list item) on the list it belongs to.
func TestEverythingDocumented(t *testing.T) {
	var ks []keyDoc
	keys(typeOfConfig, "", &ks)
	for _, k := range ks {
		if k.doc == "" {
			t.Errorf("%s has no doc tag", k.path)
		}
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(defaultYAML, &doc); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(defaultYAML), "\n")
	commented := func(line int) bool {
		if strings.Contains(lines[line-1], "#") {
			return true
		}
		for l := line - 1; l >= 1; l-- {
			s := strings.TrimSpace(lines[l-1])
			if strings.HasPrefix(s, "#") {
				return true
			}
			if s != "" && !strings.HasPrefix(s, "- {") {
				return false
			}
		}
		return false
	}
	var walk func(n *yaml.Node, path string, inherited bool)
	walk = func(n *yaml.Node, path string, inherited bool) {
		switch n.Kind {
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				key, val := n.Content[i], n.Content[i+1]
				ok := inherited || commented(key.Line)
				if !ok {
					t.Errorf("default.yaml:%d: key %s has no comment", key.Line, join(path, key.Value))
				}
				walk(val, join(path, key.Value), ok && (val.Kind == yaml.SequenceNode || val.Style == yaml.FlowStyle))
			}
		case yaml.SequenceNode:
			for _, it := range n.Content {
				walk(it, path+"[]", inherited)
			}
		}
	}
	walk(doc.Content[0], "", false)
}

func TestSchemaAndReference(t *testing.T) {
	s, err := Schema()
	if err != nil || !strings.Contains(string(s), `"additionalProperties": false`) || !strings.Contains(string(s), `"handle"`) {
		t.Fatalf("%v", err)
	}
	ref := Reference()
	for _, want := range []string{"DO NOT EDIT", "`aws.iam_users[].owner`", string(defaultYAML)} {
		if !strings.Contains(ref, want) {
			t.Errorf("reference lacks %.60q", want)
		}
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// change_stories is optional (the built-in values apply when it is left out) and its values are checked.
func TestChangeStories(t *testing.T) {
	src := string(defaultYAML)
	i := strings.Index(src, "# The change stories:")
	if i < 0 {
		t.Fatal("default.yaml has no change_stories section")
	}
	c := mustParse(t, src[:i], Options{})
	if c.ChangeStories != nil || c.Changes() != *Default().ChangeStories || c.Changes().GroupRule.MaxMembers != 40 {
		t.Fatalf("left out: %+v", c.Changes())
	}
	for _, tc := range []struct{ old, new, want string }{
		{"max_members: 40", "max_members: 0", "change_stories.group_rule.max_members: must be >= 1"},
		{"step_seconds: {min: 30, max: 600}", "step_seconds: {min: 30, max: 6}", "change_stories.step_seconds.max"},
		{"spacing_ms: {min: 20, max: 400}", "spacing_ms: {min: -1, max: 400}", "change_stories.group_rule.spacing_ms.min"},
		{"recreate_after_minutes: {min: 5, max: 120}", "recreate_after_minutes: {min: 5, max: 1}", "recreate_after_minutes.max"},
		{"rehire_after_days: {min: 2, max: 4}", "rehire_after_days: {min: 2, max: 1}", "rehire_after_days.max"},
		{"aws_after_days: {min: 1, max: 3}", "aws_after_days: {min: 1, max: 0}", "aws_after_days.max"},
	} {
		if msg := parseErr(t, edit(t, tc.old, tc.new)); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.new, msg, tc.want)
		}
	}
	var none Config
	if got := none.Changes(); got != *Default().ChangeStories {
		t.Fatalf("zero config: %+v", got)
	}
}

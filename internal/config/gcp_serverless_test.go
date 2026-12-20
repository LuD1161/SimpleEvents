package config

import (
	"strings"
	"testing"
)

// Each edit of gcp.serverless breaks one rule; the error names the key path and the problem. The section is optional.
func TestGCPServerlessValidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(s *GCPServerless)
		want []string
	}{
		{"service place and name", func(s *GCPServerless) {
			s.Services[0].Project, s.Services[1].Region, s.Services[2].Name = "qa", "mars-1", "Bad_Name"
		}, []string{`gcp.serverless.services[0].project: "qa" is not an env`, `gcp.serverless.services[1].region: "mars-1"`,
			`gcp.serverless.services[2].name: "Bad_Name" is not a Cloud Run service id`}},
		{"duplicate and no prod service", func(s *GCPServerless) {
			s.Services = []GCPRunService{{Project: "staging", Name: "a", Region: "us-central1"}, {Project: "staging", Name: "a", Region: "us-central1"}}
		}, []string{"duplicate service", "gcp.serverless.services: needs a service in project prod"}},
		{"function fields", func(s *GCPServerless) {
			s.Functions[0].Name, s.Functions[0].Runtime, s.Functions[0].EntryPoint = "-x", "Python 3", ""
			s.Functions[1] = s.Functions[2]
		}, []string{`functions[0].name: "-x"`, `functions[0].runtime: "Python 3"`, "functions[0].entry_point: must not be empty", "duplicate function"}},
		{"accounts", func(s *GCPServerless) {
			s.RuntimeAccount, s.InvokerGrant.Invokers = "nobody-here", []string{"x"}
		}, []string{`gcp.serverless.runtime_account: "nobody-here" is not a service_accounts entry`,
			`gcp.serverless.invoker_grant.invokers[0]: "x" is not a service account name`}},
		{"names and memory", func(s *GCPServerless) {
			s.ImageRepository, s.SourceBucket, s.Memory = "Apps!", "/x", []string{"1GB"}
		}, []string{"image_repository", "source_bucket", "gcp.serverless.memory: needs at least two", `memory[0]: "1GB"`}},
		{"rates and ranges", func(s *GCPServerless) {
			s.Deploy.Rate, s.HandChange.TerraformManaged, s.Preview.KeepHours, s.ViewerGrant.Groups = Rate{}, 2, Range{Min: 3, Max: 1}, []string{"Bad Group"}
		}, []string{"gcp.serverless.deploy: needs exactly one of", "hand_change.terraform_managed: must be within [0, 1]",
			"preview.keep_hours.max: must be >= min", `viewer_grant.groups[0]: "Bad Group"`}},
		{"no groups or invokers", func(s *GCPServerless) { s.ViewerGrant.Groups, s.InvokerGrant.Invokers = nil, nil },
			[]string{"viewer_grant.groups: needs at least one group", "invoker_grant.invokers: needs at least one service account"}},
	} {
		c := Default()
		tc.edit(c.GCP.Serverless)
		msg := validateStruct(c, Options{})
		for _, w := range tc.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: want %q in:\n%s", tc.name, w, msg)
			}
		}
	}
	c := Default()
	c.GCP.Serverless = nil
	if msg := validateStruct(c, Options{}); msg != "" {
		t.Fatalf("a configuration without gcp.serverless should validate: %s", msg)
	}
}

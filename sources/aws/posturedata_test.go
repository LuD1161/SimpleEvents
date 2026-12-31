package aws

import "testing"

// Synthetic posture-write specs are available only to coverage-once, so routine API-run generation stays based
// on captured services. Every spec holds one reviewed write shape for a service named in posture-drift coverage.
func TestPostureWriteSpecsAreCoverageOnceOnly(t *testing.T) {
	t.Parallel()
	want := map[string]string{
		"apigateway":   "CreateRestApi",
		"autoscaling":  "CreateLaunchConfiguration",
		"codebuild":    "CreateProject",
		"cloudfront":   "UpdateDistribution",
		"dms":          "CreateEndpoint",
		"elb":          "CreateLoadBalancer",
		"elbv2":        "CreateLoadBalancer",
		"redshift":     "CreateTags",
		"waf":          "CreateRule",
		"wafv2":        "UpdateWebACL",
		"waf-regional": "CreateRule",
	}
	regular := map[string]bool{}
	for _, service := range apiServices() {
		regular[service] = true
	}
	coverage := apiCoverageSpecSet()
	for service, operation := range want {
		if regular[service] {
			t.Errorf("%s posture write is available to routine api_run", service)
		}
		spec := coverage[service]
		if spec == nil {
			t.Errorf("%s missing from coverage-once specs", service)
			continue
		}
		op, ok := spec.Operations[operation]
		if !ok || op.ReadOnly || op.Logged != "yes" {
			t.Errorf("%s:%s is not a logged write: %+v, present %v", service, operation, op, ok)
		}
	}
}

package config

import (
	"fmt"
	"regexp"
	"slices"
)

// GCPServerless shapes Cloud Run and Cloud Functions traffic in the gcp source: which services and functions
// exist, the planned writes to them and the benign public preview service that resembles the planted
// gcp_cloud_run_public_invoker. Left out, the gcp source writes no Cloud Run or Cloud Functions entries. Kept in its
// own file so the other GCP sections stay as they are.
type GCPServerless struct {
	Services        []GCPRunService     `yaml:"services" req:"1" doc:"Cloud Run services (google_cloud_run_v2_service). The prod project needs at least one."`
	Functions       []GCPFunction       `yaml:"functions" req:"1" doc:"Cloud Run functions, 2nd gen (google_cloudfunctions2_function)."`
	RuntimeAccount  string              `yaml:"runtime_account" req:"1" doc:"Service account revisions and functions run as: a service_accounts entry (the part before @<project>.iam.gserviceaccount.com) of every project that has services or functions."`
	ImageRepository string              `yaml:"image_repository" req:"1" doc:"Artifact Registry repository a service's container image is pulled from: <region>-docker.pkg.dev/<project>/<this>/<service>:<commit>."`
	SourceBucket    string              `yaml:"source_bucket" req:"1" doc:"Suffix of the Cloud Storage bucket a function's source archive is uploaded to: the bucket is <project><this>."`
	Memory          []string            `yaml:"memory" req:"1" doc:"Memory limits a hand change moves a service (containers[].resources.limits.memory) or function (serviceConfig.availableMemory) between, in Mi or Gi. At least two when gcp.writes.repeat_identical is false."`
	Deploy          GCPServerlessDeploy `yaml:"deploy" req:"1" doc:"CI deploys a new revision: Terraform in GitHub Actions, through Workload Identity Federation (the token exchange and GenerateAccessToken first), updates a managed service's image (UpdateService) or a managed function's source (UpdateFunction)."`
	HandChange      GCPServerlessHand   `yaml:"hand_change" req:"1" doc:"A person changes a service's or function's memory limit from the console (UpdateService, UpdateFunction)."`
	InvokerGrant    GCPInvokerGrant     `yaml:"invoker_grant" req:"1" doc:"Terraform in CI grants a service account roles/run.invoker on a managed service (Services.SetIamPolicy), or revokes one once every pair is granted."`
	ViewerGrant     GCPViewerGrant      `yaml:"viewer_grant" req:"1" doc:"Terraform in CI grants a team's Google group roles/cloudfunctions.viewer on a managed function (SetIamPolicy), or revokes one once every pair is granted."`
	TempFunction    GCPTempFunction     `yaml:"temp_function" req:"1" doc:"An engineer creates a test function from the console (CreateFunction) and deletes it again (DeleteFunction)."`
	Preview         GCPRunPreview       `yaml:"preview" req:"1" doc:"Benign lookalike of gcp_cloud_run_public_invoker: Terraform in CI creates a pull request's preview service (CreateService), makes it public (allUsers roles/run.invoker, Services.SetIamPolicy) and deletes it later (DeleteService). The planted attack is a person granting allUsers on an existing service."`
}

// GCPRunService is one Cloud Run service.
type GCPRunService struct {
	Project   string `yaml:"project" req:"1" doc:"Env of the project the service runs in."`
	Name      string `yaml:"name" req:"1" doc:"Service id: lowercase letters, digits and dashes, starting with a letter, at most 49 characters."`
	Region    string `yaml:"region" req:"1" doc:"Region of the service: one of gcp.regions."`
	Terraform string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the service is not managed in Terraform."`
}

// GCPFunction is one Cloud Run function (2nd gen).
type GCPFunction struct {
	Project    string `yaml:"project" req:"1" doc:"Env of the project the function runs in."`
	Name       string `yaml:"name" req:"1" doc:"Function id: lowercase letters, digits and dashes, starting with a letter, at most 63 characters."`
	Region     string `yaml:"region" req:"1" doc:"Region of the function: one of gcp.regions."`
	Runtime    string `yaml:"runtime" req:"1" doc:"buildConfig.runtime, for example python312, nodejs22 or go123."`
	EntryPoint string `yaml:"entry_point" req:"1" doc:"buildConfig.entryPoint: the function in the source that runs."`
	Terraform  string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the function is not managed in Terraform."`
}

// GCPServerlessDeploy shapes the CI deploy of a new revision.
type GCPServerlessDeploy struct {
	Rate       `yaml:",inline"`
	GapSeconds Range `yaml:"gap_seconds" req:"1" doc:"Seconds between two calls of one deploy (token exchange, access token, write)."`
}

// GCPServerlessHand shapes the console change of a memory limit.
type GCPServerlessHand struct {
	Rate             `yaml:",inline"`
	TerraformManaged float64 `yaml:"terraform_managed" req:"1" doc:"Share of hand changes made to a service or function in Terraform (drift), in [0, 1]; the rest go to ones outside Terraform."`
}

// GCPInvokerGrant shapes Terraform's invoker grants on services.
type GCPInvokerGrant struct {
	Rate     `yaml:",inline"`
	Invokers []string `yaml:"invokers" req:"1" doc:"Service accounts granted roles/run.invoker: service_accounts entries of every project that has services or functions."`
}

// GCPViewerGrant shapes Terraform's viewer grants on functions.
type GCPViewerGrant struct {
	Rate   `yaml:",inline"`
	Groups []string `yaml:"groups" req:"1" doc:"Google groups granted roles/cloudfunctions.viewer: the part before @<company domain>."`
}

// GCPTempFunction shapes the test function an engineer creates and deletes.
type GCPTempFunction struct {
	Rate        `yaml:",inline"`
	KeepSeconds Range `yaml:"keep_seconds" req:"1" doc:"Seconds from creating the function to deleting it."`
}

// GCPRunPreview shapes the public preview service lookalike.
type GCPRunPreview struct {
	Rate       `yaml:",inline"`
	KeepHours  Range `yaml:"keep_hours" req:"1" doc:"Hours from creating the preview service to deleting it."`
	GapSeconds Range `yaml:"gap_seconds" req:"1" doc:"Seconds between two calls of one pipeline run (token exchange, access token, writes)."`
}

var (
	// runServiceRe is a Cloud Run service id (CreateServiceRequest.service_id): lowercase letters, digits and
	// dashes, starting with a letter, not ending with a dash, at most 49 characters.
	// https://cloud.google.com/run/docs/reference/rpc/google.cloud.run.v2#createservicerequest
	runServiceRe = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,47}[a-z0-9])?$`)
	// functionIDRe is a function id (Function.name's last segment, CreateFunctionRequest.function_id).
	functionIDRe = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)
	runtimeRe    = regexp.MustCompile(`^[a-z]+[0-9]+$`)
	memoryRe     = regexp.MustCompile(`^[1-9][0-9]*(Mi|Gi)$`)
	groupRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	bucketSufRe  = regexp.MustCompile(`^[-a-z0-9_.]{1,30}$`)
)

// gcpServerless validates gcp.serverless.
func (v *validator) gcpServerless(g *GCP) {
	s := g.Serverless
	if s == nil {
		return
	}
	p := "gcp.serverless"
	envs := map[string]bool{}
	for _, x := range g.Projects {
		envs[x.Env] = true
	}
	used := map[string]bool{} // envs with a service or function
	prodRun := false
	seen := map[string]bool{}
	for i, x := range s.Services {
		path := fmt.Sprintf("%s.services[%d]", p, i)
		v.serverlessPlace(path, x.Project, x.Region, envs, g.Regions)
		if !runServiceRe.MatchString(x.Name) {
			v.addf(path+".name", "%q is not a Cloud Run service id", x.Name)
		}
		if k := "service/" + x.Project + "/" + x.Region + "/" + x.Name; seen[k] {
			v.addf(path+".name", "duplicate service %q in %s %s", x.Name, x.Project, x.Region)
		} else {
			seen[k] = true
		}
		used[x.Project] = true
		prodRun = prodRun || x.Project == "prod"
	}
	if !prodRun {
		v.addf(p+".services", "needs a service in project prod (gcp_cloud_run_public_invoker targets it)")
	}
	for i, x := range s.Functions {
		path := fmt.Sprintf("%s.functions[%d]", p, i)
		v.serverlessPlace(path, x.Project, x.Region, envs, g.Regions)
		if !functionIDRe.MatchString(x.Name) {
			v.addf(path+".name", "%q is not a function id", x.Name)
		}
		if k := "function/" + x.Project + "/" + x.Region + "/" + x.Name; seen[k] {
			v.addf(path+".name", "duplicate function %q in %s %s", x.Name, x.Project, x.Region)
		} else {
			seen[k] = true
		}
		if !runtimeRe.MatchString(x.Runtime) {
			v.addf(path+".runtime", "%q is not a runtime id (letters then version digits, for example python312)", x.Runtime)
		}
		if x.EntryPoint == "" {
			v.addf(path+".entry_point", "must not be empty")
		}
		used[x.Project] = true
	}
	v.serviceAccount(p+".runtime_account", s.RuntimeAccount, g, used)
	v.serviceAccounts(p+".invoker_grant.invokers", s.InvokerGrant.Invokers, g, used)
	if !runServiceRe.MatchString(s.ImageRepository) {
		v.addf(p+".image_repository", "%q is not an Artifact Registry repository id", s.ImageRepository)
	}
	if !bucketSufRe.MatchString(s.SourceBucket) {
		v.addf(p+".source_bucket", "%q is not a bucket name suffix", s.SourceBucket)
	}
	if len(s.Memory) < 1 || (len(s.Memory) < 2 && !g.Writes.RepeatIdentical) {
		v.addf(p+".memory", "needs at least two limits: with gcp.writes.repeat_identical false a hand change moves to another one")
	}
	for i, m := range s.Memory {
		if !memoryRe.MatchString(m) {
			v.addf(fmt.Sprintf("%s.memory[%d]", p, i), "%q is not a memory limit in Mi or Gi", m)
		}
	}
	unique(v, p+".memory", s.Memory, func(m string) string { return m })
	v.rate(p+".deploy", s.Deploy.Rate)
	v.rng(p+".deploy.gap_seconds", s.Deploy.GapSeconds, 0)
	v.rate(p+".hand_change", s.HandChange.Rate)
	v.shares(p+".hand_change", false, share{"terraform_managed", s.HandChange.TerraformManaged})
	v.rate(p+".invoker_grant", s.InvokerGrant.Rate)
	v.rate(p+".viewer_grant", s.ViewerGrant.Rate)
	if len(s.ViewerGrant.Groups) == 0 {
		v.addf(p+".viewer_grant.groups", "needs at least one group")
	}
	for i, x := range s.ViewerGrant.Groups {
		if !groupRe.MatchString(x) {
			v.addf(fmt.Sprintf("%s.viewer_grant.groups[%d]", p, i), "%q is not the local part of a group address", x)
		}
	}
	v.rate(p+".temp_function", s.TempFunction.Rate)
	v.rng(p+".temp_function.keep_seconds", s.TempFunction.KeepSeconds, 0)
	v.rate(p+".preview", s.Preview.Rate)
	v.rng(p+".preview.keep_hours", s.Preview.KeepHours, 0)
	v.rng(p+".preview.gap_seconds", s.Preview.GapSeconds, 0)
}

// serverlessPlace checks a service's or function's project env and region.
func (v *validator) serverlessPlace(path, env, region string, envs map[string]bool, regions []string) {
	if !envs[env] {
		v.addf(path+".project", "%q is not an env in gcp.projects", env)
	}
	if !contains(regions, region) {
		v.addf(path+".region", "%q is not one of gcp.regions", region)
	}
}

// serviceAccounts checks a list of service account names: at least one, each valid (serviceAccount).
func (v *validator) serviceAccounts(path string, names []string, g *GCP, used map[string]bool) {
	if len(names) == 0 {
		v.addf(path, "needs at least one service account")
	}
	for i, n := range names {
		v.serviceAccount(fmt.Sprintf("%s[%d]", path, i), n, g, used)
	}
}

// serviceAccount checks that name is a service account id and a service_accounts entry of every env in used.
func (v *validator) serviceAccount(path, name string, g *GCP, used map[string]bool) {
	if !saNameRe.MatchString(name) {
		v.addf(path, "%q is not a service account name (6 to 30 lowercase letters, digits and dashes)", name)
		return
	}
	for _, r := range g.Resources {
		if used[r.Project] && !slices.ContainsFunc(r.ServiceAccounts, func(sa GCPResource) bool { return sa.Name == name }) {
			v.addf(path, "%q is not a service_accounts entry of project %s", name, r.Project)
		}
	}
}

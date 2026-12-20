package gcp

// Cloud Run services and Cloud Run functions (2nd gen): their Admin Activity entries, the baseline that makes
// them, the public preview service lookalike and the planted public invoker grant.
//
// Record shapes, and what each rests on:
//   - Cloud Run methods, permissions and log: the method table of https://cloud.google.com/run/docs/audit-logging
//     (serviceName run.googleapis.com; google.cloud.run.v2.Services.CreateService, UpdateService, DeleteService and
//     SetIamPolicy, each ADMIN_WRITE in the Admin Activity log, with permissions run.services.create, .update,
//     .delete and .setIamPolicy, none marked long-running in the log). v1's ReplaceService (the Knative-style API)
//     is not written: Terraform's google_cloud_run_v2_service calls the v2 API, and every caller here uses v2.
//   - Cloud Functions methods: the method table of https://cloud.google.com/functions/docs/monitoring/audit-logging
//     (serviceName cloudfunctions.googleapis.com; google.cloud.functions.v2.FunctionService.CreateFunction,
//     UpdateFunction and DeleteFunction, ADMIN_WRITE and long-running; SetIamPolicy of google.iam.v1.IAMPolicy,
//     logged under the bare methodName "SetIamPolicy", ADMIN_WRITE, permission cloudfunctions.functions.setIamPolicy).
//     A long-running method logs an operation.first and an operation.last entry; as for Compute Engine (catalog.go),
//     each change here is the single-entry form without the operation field.
//   - Requests: the RPC references https://cloud.google.com/run/docs/reference/rpc/google.cloud.run.v2
//     (CreateServiceRequest parent, service_id, service; UpdateServiceRequest service; DeleteServiceRequest name;
//     Service ingress and template, RevisionTemplate service_account and containers, Container image and resources;
//     IngressTraffic INGRESS_TRAFFIC_ALL) and https://cloud.google.com/functions/docs/reference/rpc/google.cloud.functions.v2
//     (CreateFunctionRequest parent, function_id, function; UpdateFunctionRequest function, update_mask;
//     DeleteFunctionRequest name; BuildConfig runtime, entry_point, source.storage_source{bucket, object};
//     ServiceConfig available_memory, service_account_email, ingress_settings ALLOW_ALL; Environment GEN_2), in
//     their JSON names (the REST references .../run/docs/reference/rest/v2/projects.locations.services and
//     .../functions/docs/reference/rest/v2/projects.locations.functions). SetIamPolicy carries
//     google.iam.v1.SetIamPolicyRequest (resource, policy). Making a service public is a roles/run.invoker binding
//     for allUsers (https://cloud.google.com/run/docs/authenticating/public).
//   - The monitored resource: cloud_run_revision (labels service_name, revision_name, location,
//     configuration_name) and cloud_function (function_name, region), from
//     https://cloud.google.com/logging/docs/api/v2/resource-list. Binary Authorization's Cloud Run audit log queries
//     filter Admin Activity entries on resource.type cloud_run_revision with resource.labels.service_name and
//     location (https://cloud.google.com/binary-authorization/docs/run/viewing-audit-logs-cloud-run).
//
// Not documented, so our reading: no page shows a whole Cloud Run or Cloud Functions write entry. The entries carry
// the cloud_run_revision labels the Binary Authorization queries use (service_name, location) and leave out
// revision_name and configuration_name, whose value on a service-level change no page gives; resourceName of a
// create is the new service or function (the target), as for Compute Engine's inserts; the entries carry no
// response (the methods return an Operation, whose logged form no page shows); a SetIamPolicy carries its binding
// change as serviceData.policyDelta, as the gcp source's other SetIamPolicy entries do. Which API version the
// console calls is not documented; the console's entries here use v2 too.
//
// Each successful write carries its timeline truth row (truth.go, methodChanges). Rates, sizes and names are
// configuration (gcp.serverless); the code here is mechanics.

import (
	"math/rand/v2"
	"slices"

	"google.golang.org/protobuf/proto"

	iampb "google.golang.org/genproto/googleapis/iam/v1" //nolint:staticcheck // see iamAuditData

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
)

const (
	runService = "run.googleapis.com"
	runRType   = "cloud_run_revision"
	runPrefix  = "google.cloud.run.v2.Services."
	fnService  = "cloudfunctions.googleapis.com"
	fnRType    = "cloud_function"
	fnPrefix   = "google.cloud.functions.v2.FunctionService."
	runInvoker = "roles/run.invoker"
	fnViewer   = "roles/cloudfunctions.viewer"
	// allUsers is the IAM member that stands for anyone on the internet.
	allUsers = "allUsers"
)

// The methods, by their short name. Cloud Functions' SetIamPolicy is logged as the bare "SetIamPolicy", the same
// methodName as the project's (cloudresourcemanager.googleapis.com); serviceName tells them apart.
const (
	runCreate = runPrefix + "CreateService"
	runUpdate = runPrefix + "UpdateService"
	runDelete = runPrefix + "DeleteService"
	runSetIam = runPrefix + "SetIamPolicy"
	fnCreate  = fnPrefix + "CreateFunction"
	fnUpdate  = fnPrefix + "UpdateFunction"
	fnDelete  = fnPrefix + "DeleteFunction"
	fnSetIam  = "SetIamPolicy"
)

// runSvc is one Cloud Run service, resolved to its project id.
type runSvc struct {
	project, name, region string
	managed               bool
}

func (s runSvc) rn() string {
	return "projects/" + s.project + "/locations/" + s.region + "/services/" + s.name
}

// function is one Cloud Run function (2nd gen), resolved to its project id.
type function struct {
	project, name, region, runtime, entry string
	managed                               bool
}

func (f function) rn() string {
	return "projects/" + f.project + "/locations/" + f.region + "/functions/" + f.name
}

// envOf is the env of project id in the configuration.
func envOf(w *sdk.World, project string) string {
	for _, p := range w.GCP.Projects {
		if p.ID == project {
			return p.Env
		}
	}
	return ""
}

// servicesIn are the configured Cloud Run services of project, in configuration order (none without the section).
func servicesIn(w *sdk.World, project string) []runSvc {
	sl := w.GCP.Serverless
	if sl == nil {
		return nil
	}
	env := envOf(w, project)
	var out []runSvc
	for _, s := range sl.Services {
		if s.Project == env {
			out = append(out, runSvc{project, s.Name, s.Region, s.Terraform != ""})
		}
	}
	return out
}

// functionsIn are the configured functions of project, in configuration order (none without the section).
func functionsIn(w *sdk.World, project string) []function {
	sl := w.GCP.Serverless
	if sl == nil {
		return nil
	}
	env := envOf(w, project)
	var out []function
	for _, f := range sl.Functions {
		if f.Project == env {
			out = append(out, function{project, f.Name, f.Region, f.Runtime, f.EntryPoint, f.Terraform != ""})
		}
	}
	return out
}

// slState is what the baseline knows about one service or function, so a write always changes something: its
// memory limit (an index into gcp.serverless.memory), the members its IAM role binding grants, and its image or
// source revision.
type slState struct {
	memory  int
	members []string
	commit  string
}

func slStateOf(c *sdk.Ctx, rn string) *slState {
	m, ok := c.Sessions["gcp.serverless"].(map[string]*slState)
	if !ok {
		m = map[string]*slState{}
		c.Sessions["gcp.serverless"] = m
	}
	s, ok := m[rn]
	if !ok {
		s = &slState{memory: int(c.Stable("gcp-serverless-memory", rn) % uint64(len(c.World.GCP.Serverless.Memory)))}
		m[rn] = s
	}
	return s
}

// nextMemory is the limit a hand change moves to from cur: any other, or with gcp.writes.repeat_identical any at all.
func nextMemory(c *sdk.Ctx, cur int) int {
	n := len(c.World.GCP.Serverless.Memory)
	if c.World.GCP.Writes.RepeatIdentical || n < 2 {
		return c.Intn(n)
	}
	return (cur + 1 + c.Intn(n-1)) % n
}

// runtimeSA is the service account revisions and functions of project run as.
func runtimeSA(c *sdk.Ctx, project string) string {
	return c.World.GCP.Serverless.RuntimeAccount + "@" + project + ".iam.gserviceaccount.com"
}

// ---------------------------------------------------------------- records

// slEv is one Cloud Run or Cloud Functions write entry. sd, when set, is the policy delta of a SetIamPolicy.
func slEv(c *sdk.Ctx, ts float64, a actor, project, service, method, rn, rtype string, labels map[string]string,
	permission string, managed bool, req map[string]any, sd proto.Message, scenario, inc string, dets []string) sdk.Ev {
	return emit(c, ts, a, call{project: project, service: service, method: method, resourceName: rn, rtype: rtype,
		labels: labels, permission: permission, write: true, managed: managed, request: mustStruct(req), serviceData: sd,
		scenario: scenario, incident: inc, detections: dets})
}

func runLabels(s runSvc) map[string]string {
	return map[string]string{"service_name": s.name, "location": s.region}
}

func fnLabels(f function) map[string]string {
	return map[string]string{"function_name": f.name, "region": f.region}
}

// runBody is the Service a create or update sends: public ingress, and one container of the image at commit with the
// memory limit at index mem, running as the runtime service account.
func runBody(c *sdk.Ctx, s runSvc, commit string, mem int) map[string]any {
	sl := c.World.GCP.Serverless
	image := s.region + "-docker.pkg.dev/" + s.project + "/" + sl.ImageRepository + "/" + s.name + ":" + commit
	return map[string]any{"ingress": "INGRESS_TRAFFIC_ALL", "template": map[string]any{
		"serviceAccount": runtimeSA(c, s.project),
		"containers": []any{map[string]any{"image": image,
			"resources": map[string]any{"limits": map[string]any{"memory": sl.Memory[mem]}}}}}}
}

func runCreateEv(c *sdk.Ctx, ts float64, a actor, s runSvc) sdk.Ev {
	st := slStateOf(c, s.rn())
	st.commit = c.Hex(7)
	req := map[string]any{"@type": "type.googleapis.com/google.cloud.run.v2.CreateServiceRequest",
		"parent": "projects/" + s.project + "/locations/" + s.region, "serviceId": s.name, "service": runBody(c, s, st.commit, st.memory)}
	return slEv(c, ts, a, s.project, runService, runCreate, s.rn(), runRType, runLabels(s), "run.services.create", s.managed,
		req, nil, "baseline", "", nil)
}

// runUpdateEv replaces s's spec: a new image (deploy), or with newMemory another memory limit (hand change). Either
// way UpdateService sends the whole service, so a new revision rolls out.
func runUpdateEv(c *sdk.Ctx, ts float64, a actor, s runSvc, newMemory bool) sdk.Ev {
	st := slStateOf(c, s.rn())
	if newMemory {
		st.memory = nextMemory(c, st.memory)
	}
	if !newMemory || st.commit == "" {
		st.commit = c.Hex(7)
	}
	body := runBody(c, s, st.commit, st.memory)
	body["name"] = s.rn()
	req := map[string]any{"@type": "type.googleapis.com/google.cloud.run.v2.UpdateServiceRequest", "service": body}
	return slEv(c, ts, a, s.project, runService, runUpdate, s.rn(), runRType, runLabels(s), "run.services.update", s.managed,
		req, nil, "baseline", "", nil)
}

func runDeleteEv(c *sdk.Ctx, ts float64, a actor, s runSvc) sdk.Ev {
	req := map[string]any{"@type": "type.googleapis.com/google.cloud.run.v2.DeleteServiceRequest", "name": s.rn()}
	return slEv(c, ts, a, s.project, runService, runDelete, s.rn(), runRType, runLabels(s), "run.services.delete", s.managed,
		req, nil, "baseline", "", nil)
}

// policyReq is a SetIamPolicyRequest on rn whose policy binds role to members (SetIamPolicy replaces the whole policy).
func policyReq(rn, role string, members []string) map[string]any {
	ms := make([]any, len(members))
	for i, m := range members {
		ms[i] = m
	}
	bindings := []any{}
	if len(ms) > 0 {
		bindings = []any{map[string]any{"role": role, "members": ms}}
	}
	return map[string]any{"@type": "type.googleapis.com/google.iam.v1.SetIamPolicyRequest", "resource": rn,
		"policy": map[string]any{"bindings": bindings}}
}

// iamChange adds member to (or with remove, removes it from) the role binding the state of rn holds, and returns
// the request and the policy delta of that SetIamPolicy.
func iamChange(c *sdk.Ctx, rn, role, member string, remove bool) (map[string]any, proto.Message) {
	st := slStateOf(c, rn)
	action := iampb.BindingDelta_ADD //nolint:staticcheck // see iamAuditData
	if remove {
		action = iampb.BindingDelta_REMOVE //nolint:staticcheck // see iamAuditData
		st.members = slices.DeleteFunc(st.members, func(m string) bool { return m == member })
	} else {
		st.members = append(st.members, member)
	}
	return policyReq(rn, role, st.members), iamAuditData(action, role, member)
}

// runSetIamEv changes the run.invoker binding of s.
func runSetIamEv(c *sdk.Ctx, ts float64, a actor, s runSvc, member string, remove bool) sdk.Ev {
	req, sd := iamChange(c, s.rn(), runInvoker, member, remove)
	return slEv(c, ts, a, s.project, runService, runSetIam, s.rn(), runRType, runLabels(s), "run.services.setIamPolicy",
		s.managed, req, sd, "baseline", "", nil)
}

// fnBody is the Function a create sends.
func fnBody(c *sdk.Ctx, f function, commit string, mem int) map[string]any {
	sl := c.World.GCP.Serverless
	return map[string]any{"name": f.rn(), "environment": "GEN_2",
		"buildConfig": map[string]any{"runtime": f.runtime, "entryPoint": f.entry, "source": fnSource(c, f, commit)},
		"serviceConfig": map[string]any{"availableMemory": sl.Memory[mem], "serviceAccountEmail": runtimeSA(c, f.project),
			"ingressSettings": "ALLOW_ALL"}}
}

// fnSource is the storage source of f's archive at commit.
func fnSource(c *sdk.Ctx, f function, commit string) map[string]any {
	return map[string]any{"storageSource": map[string]any{"bucket": f.project + c.World.GCP.Serverless.SourceBucket,
		"object": f.name + "/" + commit + ".zip"}}
}

func fnCreateEv(c *sdk.Ctx, ts float64, a actor, f function) sdk.Ev {
	st := slStateOf(c, f.rn())
	st.commit = c.Hex(7)
	req := map[string]any{"@type": "type.googleapis.com/google.cloud.functions.v2.CreateFunctionRequest",
		"parent": "projects/" + f.project + "/locations/" + f.region, "functionId": f.name, "function": fnBody(c, f, st.commit, st.memory)}
	return slEv(c, ts, a, f.project, fnService, fnCreate, f.rn(), fnRType, fnLabels(f), "cloudfunctions.functions.create",
		f.managed, req, nil, "baseline", "", nil)
}

// fnUpdateEv deploys new source to f (deploy), or with newMemory moves it to another memory limit (hand change).
// The request names what it changes in update_mask (a FieldMask, a comma-separated string in JSON).
func fnUpdateEv(c *sdk.Ctx, ts float64, a actor, f function, newMemory bool) sdk.Ev {
	st := slStateOf(c, f.rn())
	fn := map[string]any{"name": f.rn()}
	mask := "buildConfig.source"
	if newMemory {
		st.memory = nextMemory(c, st.memory)
		fn["serviceConfig"] = map[string]any{"availableMemory": c.World.GCP.Serverless.Memory[st.memory]}
		mask = "serviceConfig.availableMemory"
	} else {
		st.commit = c.Hex(7)
		fn["buildConfig"] = map[string]any{"source": fnSource(c, f, st.commit)}
	}
	req := map[string]any{"@type": "type.googleapis.com/google.cloud.functions.v2.UpdateFunctionRequest", "function": fn,
		"updateMask": mask}
	return slEv(c, ts, a, f.project, fnService, fnUpdate, f.rn(), fnRType, fnLabels(f), "cloudfunctions.functions.update",
		f.managed, req, nil, "baseline", "", nil)
}

func fnDeleteEv(c *sdk.Ctx, ts float64, a actor, f function) sdk.Ev {
	req := map[string]any{"@type": "type.googleapis.com/google.cloud.functions.v2.DeleteFunctionRequest", "name": f.rn()}
	return slEv(c, ts, a, f.project, fnService, fnDelete, f.rn(), fnRType, fnLabels(f), "cloudfunctions.functions.delete",
		f.managed, req, nil, "baseline", "", nil)
}

func fnSetIamEv(c *sdk.Ctx, ts float64, a actor, f function, member string, remove bool) sdk.Ev {
	req, sd := iamChange(c, f.rn(), fnViewer, member, remove)
	return slEv(c, ts, a, f.project, fnService, fnSetIam, f.rn(), fnRType, fnLabels(f), "cloudfunctions.functions.setIamPolicy",
		f.managed, req, sd, "baseline", "", nil)
}

// ---------------------------------------------------------------- baseline

// serverlessSpecs are the planned Cloud Run and Cloud Functions sequences (gcp.serverless), none without the section.
func serverlessSpecs(w *sdk.World, pickProject func(*rand.Rand) string) []cadence.Spec {
	sl := w.GCP.Serverless
	if sl == nil {
		return nil
	}
	return []cadence.Spec{
		{Kind: "serverless.deploy", Rate: sl.Deploy.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			project := pickProject(r)
			if len(slPool(w, project, true)) == 0 {
				return nil
			}
			return &cadence.Seq{Next: slDeploy(project)}
		}},
		{Kind: "serverless.hand_change", Rate: sl.HandChange.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			project := pickProject(r)
			managed := r.Float64() < sl.HandChange.TerraformManaged
			if len(slPool(w, project, managed)) == 0 {
				return nil
			}
			return &cadence.Seq{Next: slHandChange(project, managed)}
		}},
		{Kind: "serverless.invoker_grant", Rate: sl.InvokerGrant.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			project := pickProject(r)
			if !slices.ContainsFunc(servicesIn(w, project), func(s runSvc) bool { return s.managed }) {
				return nil
			}
			return &cadence.Seq{Next: invokerGrant(project)}
		}},
		{Kind: "serverless.viewer_grant", Rate: sl.ViewerGrant.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			project := pickProject(r)
			if !slices.ContainsFunc(functionsIn(w, project), func(f function) bool { return f.managed }) {
				return nil
			}
			return &cadence.Seq{Next: viewerGrant(project)}
		}},
		{Kind: "serverless.temp_function", Rate: sl.TempFunction.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			project := pickProject(r)
			if len(functionsIn(w, project)) == 0 {
				return nil // no runtime to copy
			}
			return &cadence.Seq{Next: tempFunction(project)}
		}},
		{Kind: "lookalikes.public_preview_service", Rate: sl.Preview.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			project := pickProject(r)
			if len(servicesIn(w, project)) == 0 {
				return nil
			}
			return &cadence.Seq{Next: cadence.Lookalike("public_preview_service", previewService(project))}
		}},
	}
}

// slTarget is one service or function a write may change: exactly one of svc and fn is set.
type slTarget struct {
	svc *runSvc
	fn  *function
}

// slPool are the services and functions of project in Terraform (managed) or outside it.
func slPool(w *sdk.World, project string, managed bool) []slTarget {
	var out []slTarget
	for _, s := range servicesIn(w, project) {
		if s.managed == managed {
			out = append(out, slTarget{svc: &s})
		}
	}
	for _, f := range functionsIn(w, project) {
		if f.managed == managed {
			out = append(out, slTarget{fn: &f})
		}
	}
	return out
}

// slDeploy is CI deploying a new revision of a managed service or function of project: the GitHub Actions run
// exchanges its OIDC token, gets an access token for the deploy service account, and Terraform updates the image
// (UpdateService) or the source archive (UpdateFunction), as every GCP deploy does (changes.go, deploy).
func slDeploy(project string) cadence.Next {
	var a actor
	var rp sdk.CIRepo
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		gap := cadence.Gap(c, c.World.GCP.Serverless.Deploy.GapSeconds)
		step++
		switch step {
		case 1:
			rp = sdk.Pick(c, c.World.CIRepos)
			a = ciActor(c, project, &rp)
			return exchangeToken(c, ts, a, project, rp, "baseline", ""), gap, false
		case 2:
			return accessToken(c, ts, federatedActor(a, wifPrincipal(c, project, rp)), deploySA(project), "baseline", ""), gap, false
		}
		t := sdk.Pick(c, slPool(c.World, project, true))
		if t.svc != nil {
			return runUpdateEv(c, ts, a, *t.svc, false), 0, true
		}
		return fnUpdateEv(c, ts, a, *t.fn, false), 0, true
	}
}

// slHandChange is a person moving a service or function of project to another memory limit from the console.
func slHandChange(project string, managed bool) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		p := sdk.PersonAt(c, ts)
		a := personActor(p, true, sdk.HomeIP(c, p, ts))
		t := sdk.Pick(c, slPool(c.World, project, managed))
		if t.svc != nil {
			return runUpdateEv(c, ts, a, *t.svc, true), 0, true
		}
		return fnUpdateEv(c, ts, a, *t.fn, true), 0, true
	}
}

// grantOrRevoke picks a (resource, member) pair whose member the resource's binding lacks, to grant; once every pair
// is granted it revokes a granted one instead (with gcp.writes.repeat_identical true it grants it again), so every
// write changes the policy.
func grantOrRevoke(c *sdk.Ctx, rns, members []string) (rn, member string, remove bool) {
	type pair struct{ rn, m string }
	var fresh, held []pair
	for _, r := range rns {
		st := slStateOf(c, r)
		for _, m := range members {
			if slices.Contains(st.members, m) {
				held = append(held, pair{r, m})
			} else {
				fresh = append(fresh, pair{r, m})
			}
		}
	}
	if len(fresh) > 0 {
		x := sdk.Pick(c, fresh)
		return x.rn, x.m, false
	}
	x := sdk.Pick(c, held)
	return x.rn, x.m, !c.World.GCP.Writes.RepeatIdentical
}

// invokerGrant is Terraform in CI granting a service account roles/run.invoker on a managed service of project
// (google_cloud_run_v2_service_iam_member), or revoking one once all are granted.
func invokerGrant(project string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		byRN := map[string]runSvc{}
		var rns, members []string
		for _, s := range servicesIn(c.World, project) {
			if s.managed {
				byRN[s.rn()] = s
				rns = append(rns, s.rn())
			}
		}
		for _, n := range c.World.GCP.Serverless.InvokerGrant.Invokers {
			members = append(members, "serviceAccount:"+n+"@"+project+".iam.gserviceaccount.com")
		}
		rn, m, remove := grantOrRevoke(c, rns, members)
		return runSetIamEv(c, ts, ciActor(c, project, nil), byRN[rn], m, remove), 0, true
	}
}

// viewerGrant is Terraform in CI granting a team group roles/cloudfunctions.viewer on a managed function of project
// (google_cloudfunctions2_function_iam_member), or revoking one once all are granted.
func viewerGrant(project string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		byRN := map[string]function{}
		var rns, members []string
		for _, f := range functionsIn(c.World, project) {
			if f.managed {
				byRN[f.rn()] = f
				rns = append(rns, f.rn())
			}
		}
		for _, g := range c.World.GCP.Serverless.ViewerGrant.Groups {
			members = append(members, "group:"+g+"@"+c.World.ActivePeople[0].Domain)
		}
		rn, m, remove := grantOrRevoke(c, rns, members)
		return fnSetIamEv(c, ts, ciActor(c, project, nil), byRN[rn], m, remove), 0, true
	}
}

// tempFunction is an engineer creating a test function test-<hex> from the console, with the runtime of one of the
// project's functions, and deleting it gcp.serverless.temp_function.keep_seconds later.
func tempFunction(project string) cadence.Next {
	var p sdk.Person
	var f function
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		t := c.World.GCP.Serverless.TempFunction
		step++
		if step == 1 {
			p = sdk.PersonFor(c, ts, t.KeepSeconds.Max)
			like := sdk.Pick(c, functionsIn(c.World, project))
			f = function{project, "test-" + c.Hex(6), sdk.Pick(c, c.World.GCPRegions), like.runtime, like.entry, false}
			return fnCreateEv(c, ts, personActor(p, true, sdk.HomeIP(c, p, ts)), f), cadence.Gap(c, t.KeepSeconds), false
		}
		return fnDeleteEv(c, ts, personActor(p, true, sdk.HomeIP(c, p, ts)), f), 0, true
	}
}

// previewService is the lookalike of gcp_cloud_run_public_invoker: a pull request's pipeline creates a preview copy
// preview-<hex>-<service> of one of project's services and makes it public (allUsers roles/run.invoker), as a
// preview URL reviewers open in a browser must be; a later pipeline run deletes it. Each run starts with the
// federated token exchange.
func previewService(project string) cadence.Next {
	var a actor
	var rp sdk.CIRepo
	var s runSvc
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		pv := c.World.GCP.Serverless.Preview
		gap := cadence.Gap(c, pv.GapSeconds)
		step++
		switch step {
		case 1, 5:
			rp = sdk.Pick(c, c.World.CIRepos)
			a = ciActor(c, project, &rp)
			if step == 1 {
				like := sdk.Pick(c, servicesIn(c.World, project))
				s = runSvc{project, "preview-" + c.Hex(6) + "-" + like.name, like.region, true}
			}
			return exchangeToken(c, ts, a, project, rp, "baseline", ""), gap, false
		case 2, 6:
			return accessToken(c, ts, federatedActor(a, wifPrincipal(c, project, rp)), deploySA(project), "baseline", ""), gap, false
		case 3:
			return runCreateEv(c, ts, a, s), gap, false
		case 4:
			return runSetIamEv(c, ts, a, s, allUsers, false), 3600 * c.Uniform(pv.KeepHours.Min, pv.KeepHours.Max), false
		}
		return runDeleteEv(c, ts, a, s), 0, true
	}
}

// ---------------------------------------------------------------- scenario

// publicInvokerScenario plants a Cloud Run service made publicly invokable: a person, from the console, adds
// allUsers to the roles/run.invoker binding of a prod service that is not meant to be public, outside change
// control. A Terraform-managed service is preferred, so the change is also unplanned drift. No ATT&CK technique
// names this exposure precisely, so the scenario carries none.
var publicInvokerScenario = sdk.Scenario{Name: "gcp_cloud_run_public_invoker", Source: Kind,
	Summary:    "A person makes a prod Cloud Run service publicly invokable from the console (Services.SetIamPolicy adding allUsers to roles/run.invoker). When the service is Terraform-managed, the change is also unplanned.",
	Detections: []string{"gcp_cloud_run_public"}, GenAt: scPublicInvoker, Class: sdk.ClassMisconfiguration}

func scPublicInvoker(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	all := servicesIn(c.World, prod(c))
	svcs := slices.DeleteFunc(slices.Clone(all), func(s runSvc) bool { return !s.managed })
	if len(svcs) == 0 {
		svcs = all
	}
	if len(svcs) == 0 {
		return nil
	}
	s := sdk.Pick(c, svcs)
	a := userActor(c, sdk.PickPresent(c, c.World.ActivePeople, ts), true)
	dets := []string{"gcp_cloud_run_public"}
	if s.managed {
		dets = append(dets, "unplanned_change_managed_resource")
	}
	// The grant adds allUsers to the binding the service holds now; the scenario does not keep it in the baseline's
	// state, whose writes are generated in time order while incidents are not.
	members := append(slices.Clone(slStateOf(c, s.rn()).members), allUsers)
	req := policyReq(s.rn(), runInvoker, members)
	sd := iamAuditData(iampb.BindingDelta_ADD, runInvoker, allUsers) //nolint:staticcheck // see iamAuditData
	return []sdk.Ev{slEv(c, ts, a, s.project, runService, runSetIam, s.rn(), runRType, runLabels(s), "run.services.setIamPolicy",
		s.managed, req, sd, "gcp_cloud_run_public_invoker", inc, dets)}
}

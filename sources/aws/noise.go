package aws

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/apispec"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// Machine noise (aws.events.machine_noise): routine writes machines make, replayed from the captured runs
// (apidata) rather than built here, so every record keeps the request, response and identity the capture logged.
// Each kind is a fragment of one service's capture: the records of that kind, in the capture's order and with its
// pauses, replayed by apiReplay. A kind whose service has no captured run, or whose capture lacks the records,
// plans nothing. The one exception is states_task, the task tokens of Step Functions, which no capture has: its
// records are built here. Besides the noise proper, the same machinery replays single captured writes that are
// real changes (ssm_command's SendCommand, the KMS grant kinds), each with its answer-key row; the exempt writes
// (the agent's heartbeats, association status and inventory, an image's layer uploads) get none.

// noiseKind is one kind of machine noise: the service whose capture holds it, the fragment it replays, and
// whether a CI job makes its calls (the fragment then opens with the job's OIDC session).
type noiseKind struct {
	service string
	withCI  bool
	cut     func(spec *apispec.Spec) []apispec.Call
}

// noiseKinds are the kinds of machine noise, by their key under aws.events.machine_noise.
var noiseKinds = map[string]noiseKind{
	"ssm_heartbeat":    {service: "ssm", cut: ssmHeartbeats},
	"ecr_push":         {service: "ecr", withCI: true, cut: ecrPush},
	"ssm_association":  {service: "ssm", cut: agentStep("UpdateInstanceAssociationStatus")},
	"ssm_inventory":    {service: "ssm", cut: agentStep("PutInventory")},
	"ssm_command":      {service: "ssm", withCI: true, cut: ciCall("SendCommand", runShellScript)},
	"kms_create_grant": {service: "kms", withCI: true, cut: ciCall("CreateGrant", plainGrant)},
	"kms_retire_grant": {service: "kms", withCI: true, cut: ciCall("RetireGrant", nil)},
	// Agent and service reports: the instance's SSM Agent and AWS Config, never a CI job.
	"ssm_compliance":     {service: "ssm", cut: agentStep("PutComplianceItems")},
	"ssm_patch_snapshot": {service: "ssm", cut: agentCall("GetDeployablePatchSnapshotForInstance")},
	"config_evaluations": {service: "config", cut: configEvaluations},
}

// ssmAgent is the key of the SSM capture's service entry for an instance's agent: the instance profile's role,
// in a session named by the instance id.
const ssmAgent = "ec2.amazonaws.com"

// agentStep is the capture's first successful record of op, as the instance's SSM Agent makes it: a record the
// agent logged (UpdateInstanceAssociationStatus) as it is, a call the run made itself (PutInventory, which only
// a CI caller made in the capture) moved to the agent's session, its request and response as captured.
func agentStep(op string) func(spec *apispec.Spec) []apispec.Call {
	return func(spec *apispec.Spec) []apispec.Call {
		var found *apispec.Step
		visit := func(st apispec.Step) {
			if found == nil && st.Op == op && st.Error == "" && (st.Service == ssmAgent || st.Service == "" && st.Caller == "ci") {
				found = &st
			}
		}
		for _, st := range spec.Before {
			visit(st)
		}
		for _, call := range spec.Calls {
			visit(call.Step)
			for _, st := range call.After {
				visit(st)
			}
		}
		if found == nil || spec.Services[ssmAgent].Role == "" {
			return nil
		}
		st := *found
		st.Caller, st.Service, st.Count = "", ssmAgent, 1
		return []apispec.Call{{Step: st}}
	}
}

// agentCall is a call of op the capture only has from a CI job or as a failure, re-made as the instance's SSM
// Agent: a successful ordinary call from the agent's session, with no error or error keys.
func agentCall(op string) func(spec *apispec.Spec) []apispec.Call {
	return func(spec *apispec.Spec) []apispec.Call {
		for _, call := range spec.Calls {
			st := call.Step
			if st.Op != op || st.Service != "" {
				continue
			}
			st.Caller, st.Service, st.Error, st.Message, st.Response = "", ssmAgent, "", nil, nil
			st.Keys, st.Count, st.Pause = 0, 1, 0
			st.Identity, st.Via, st.Api, st.Source, st.Event = "", "", "", "", ""
			if spec.Services[ssmAgent].Role == "" {
				return nil
			}
			return []apispec.Call{{Step: st}}
		}
		return nil
	}
}

// configEvaluations is the capture's successful PutEvaluations, made by AWS Config as itself (AWSService,
// invokedBy config.amazonaws.com) instead of by a CI job.
func configEvaluations(spec *apispec.Spec) []apispec.Call {
	for _, call := range spec.Calls {
		st := call.Step
		if st.Op != "PutEvaluations" || st.Caller != "ci" || st.Error != "" {
			continue
		}
		st.Caller, st.Service = "", ""
		st.Identity, st.Via = apispec.IdentityService, "config.amazonaws.com"
		return []apispec.Call{{Step: st}}
	}
	return nil
}

// ciCall is the capture's first successful call of op by the CI job that keep accepts (any, when nil), without
// the records logged after it.
func ciCall(op string, keep func(params map[string]any) bool) func(spec *apispec.Spec) []apispec.Call {
	return func(spec *apispec.Spec) []apispec.Call {
		for _, call := range spec.Calls {
			if call.Op != op || call.Caller != "ci" || call.Error != "" {
				continue
			}
			params, _ := call.Params.(map[string]any)
			if keep == nil || keep(params) {
				return []apispec.Call{{Step: call.Step}}
			}
		}
		return nil
	}
}

// runShellScript is a SendCommand of AWS-RunShellScript to instances by id, with no comment: a script run on one
// instance, not a command to a tag's targets.
func runShellScript(p map[string]any) bool {
	_, ids := p["instanceIds"]
	_, comment := p["comment"]
	return ids && !comment && p["documentName"] == "AWS-RunShellScript"
}

// plainGrant is a CreateGrant with neither constraints nor a retiring principal: a role granted operations on the key.
func plainGrant(p map[string]any) bool {
	_, constraints := p["constraints"]
	_, retiring := p["retiringPrincipal"]
	return !constraints && !retiring
}

// ssmInventoryTypes are the AWS inventory types an SSM Agent reports, one drawn per PutInventory.
var ssmInventoryTypes = []string{"AWS:Application", "AWS:AWSComponent", "AWS:InstanceInformation", "AWS:Network", "AWS:Service"}

// ssmHeartbeats are the SSM Agent's heartbeats in the capture: every UpdateInstanceInformation the instance
// profile's role session made (a step of the instance's service), before the first call or after one, in order.
func ssmHeartbeats(spec *apispec.Spec) []apispec.Call {
	var out []apispec.Call
	keep := func(st apispec.Step) {
		if st.Op == "UpdateInstanceInformation" && st.Service != "" && st.Error == "" {
			out = append(out, apispec.Call{Step: st})
		}
	}
	for _, st := range spec.Before {
		keep(st)
	}
	for _, call := range spec.Calls {
		keep(call.Step)
		for _, st := range call.After {
			keep(st)
		}
	}
	return out
}

// ecrPush is the capture's first image push, as a docker client makes it: from the GetAuthorizationToken before
// the first InitiateLayerUpload (the client signing in to the registry) through the first PutImage after it.
func ecrPush(spec *apispec.Spec) []apispec.Call {
	first := -1
	for i, call := range spec.Calls {
		if call.Op == "InitiateLayerUpload" {
			first = i
			break
		}
	}
	if first < 0 {
		return nil
	}
	start := first
	for i := first - 1; i >= 0; i-- {
		if spec.Calls[i].Op == "GetAuthorizationToken" {
			start = i
			break
		}
	}
	for i := first; i < len(spec.Calls); i++ {
		if spec.Calls[i].Op == "PutImage" {
			return append([]apispec.Call(nil), spec.Calls[start:i+1]...)
		}
	}
	return nil
}

// Placeholders the fragments use for what the capture logged as a constant but a replay must vary: the
// Availability Zone id of the instance's Region (the capture's was its own Region's) and the tag of a push (the
// capture's was its run's one tag). Their numbers are above any a capture uses.
const (
	noiseAZID = apispec.Ref("r9001")
	noiseTag  = apispec.Ref("r9002")
)

// noiseLiterals are the request fields of a fragment replaced by a placeholder, by operation.
var noiseLiterals = map[string]map[string]apispec.Ref{
	"UpdateInstanceInformation": {"availabilityZoneId": noiseAZID},
	"PutImage":                  {"imageTag": noiseTag},
}

// noiseSpec is the fragment a kind replays, as a spec of its own: the capture with only the fragment's records,
// the first with no pause, and the request fields of noiseLiterals as placeholders. nil when the kind's service
// has no captured run or the fragment is empty. Built once per kind: the specs are read-only after loading.
func noiseSpec(kind string) *apispec.Spec {
	noiseOnce.Do(func() {
		noiseSpecs = map[string]*apispec.Spec{}
		for name, k := range noiseKinds {
			full := apiSpecSet()[k.service]
			if full == nil {
				continue
			}
			calls := k.cut(full)
			if len(calls) == 0 {
				continue
			}
			calls[0].Pause = 0
			for i := range calls {
				params, ok := calls[i].Params.(map[string]any)
				if !ok {
					continue
				}
				for field, ref := range noiseLiterals[calls[i].Op] {
					if _, has := params[field]; has {
						p := maps.Clone(params)
						p[field] = apispec.Parts{ref}
						params = p
					}
				}
				calls[i].Params = params
			}
			frag := *full
			frag.Before, frag.Calls = nil, calls
			noiseSpecs[name] = &frag
		}
	})
	return noiseSpecs[kind]
}

var (
	noiseOnce  sync.Once
	noiseSpecs map[string]*apispec.Spec
)

// noiseTarget is what one replay is about: a world resource, and the role an instance's agent acts as.
type noiseTarget struct {
	res  sdk.Resource
	role string
}

// noiseTargets are, per account, the world resources a kind can replay against: for a heartbeat, the account's
// instances (listed and generated) when the instance role is one of the account's roles; for a push, the
// account's ECR repositories managed in Terraform (CI pushes to the repositories it manages). An account with
// none has no stream: the replay never names a resource the world does not have.
func noiseTargets(w *sdk.World, kind string) map[string][]noiseTarget {
	n := w.AWS.Events.MachineNoise
	out := map[string][]noiseTarget{}
	if kind == "kms_create_grant" || kind == "kms_retire_grant" {
		// The account's application key in each Region (kmsKeyARN): its ARN is drawn per run, so the bind names it.
		for _, a := range []string{w.AWSProd, w.AWSStaging} {
			if len(out[a]) > 0 {
				continue
			}
			for _, region := range w.AWSRegions {
				out[a] = append(out[a], noiseTarget{sdk.Resource{Kind: "aws_kms_key", Account: a, Region: region}, ""})
			}
		}
		return out
	}
	role := ""
	switch kind {
	case "ssm_heartbeat":
		role = n.SSMHeartbeat.InstanceRole
	case "ssm_association":
		role = n.SSMAssociation.InstanceRole
	case "ssm_inventory":
		role = n.SSMInventory.InstanceRole
	case "ssm_compliance":
		role = n.SSMCompliance.InstanceRole
	case "ssm_patch_snapshot":
		role = n.SSMPatchSnapshot.InstanceRole
	}
	roles := map[string]bool{}
	for _, r := range w.Resources {
		if r.Kind == "aws_iam_role" {
			roles[r.Account+"\x00"+r.Name] = true
		}
	}
	for _, r := range w.Resources {
		switch {
		case role != "" && r.Kind == "aws_instance" && roles[r.Account+"\x00"+role]:
			out[r.Account] = append(out[r.Account], noiseTarget{r, role})
		case kind == "ssm_command" && r.Kind == "aws_instance":
			out[r.Account] = append(out[r.Account], noiseTarget{r, ""})
		case kind == "ecr_push" && r.Kind == "aws_ecr_repository" && r.Managed:
			out[r.Account] = append(out[r.Account], noiseTarget{r, ""})
		case kind == "config_evaluations" && r.Kind == "aws_s3_bucket":
			out[r.Account] = append(out[r.Account], noiseTarget{r, ""})
		}
	}
	return out
}

// noiseBind names a replay's world resource in place of the capture's drawn names: the heartbeat's instance
// (its id, which names the role session too), its instance role and its host name, and the Availability Zone
// id of its Region; the push's repository and a short commit id as its tag.
func noiseBind(kind string, t noiseTarget) func(c *sdk.Ctx, names, ids map[string]string) {
	return func(c *sdk.Ctx, names, ids map[string]string) {
		switch kind {
		case "ssm_heartbeat":
			ids["i1"] = t.res.Name
			names["r24"] = t.role
			names["r42"] = ec2HostName(c, t.res)
			names[string(noiseAZID)] = azID(t.res.Region, 1)
		case "ecr_push":
			names["r1"] = t.res.Name
			names[string(noiseTag)] = c.Hex(7)
		case "ssm_association", "ssm_inventory", "ssm_compliance", "ssm_patch_snapshot":
			ids["i1"] = t.res.Name
			names["r24"] = t.role
			if kind == "ssm_inventory" {
				names["r33"] = sdk.Pick(c, ssmInventoryTypes)
			}
		case "config_evaluations":
			names["r9"] = t.res.Name
		case "ssm_command":
			ids["i1"] = t.res.Name
		case "kms_create_grant", "kms_retire_grant":
			arn := kmsKeyARN(c, t.res.Account, t.res.Region)
			ids["i1"] = arn[strings.LastIndex(arn, "/")+1:]
			if kind == "kms_create_grant" {
				names["r3"] = managedRoleName(c, t.res.Account) // the grantee
			}
		}
	}
}

// ec2HostName is an instance's private DNS name, stable per instance: ip-<address>.ec2.internal in us-east-1,
// ip-<address>.<region>.compute.internal elsewhere, the address in the default VPC's range (172.31.0.0/16).
func ec2HostName(c *sdk.Ctx, r sdk.Resource) string {
	h := c.Stable("ec2-host", r.Account, r.Name)
	host := fmt.Sprintf("ip-172-31-%d-%d", h%256, (h>>8)%254+1)
	if r.Region == "us-east-1" {
		return host + ".ec2.internal"
	}
	return host + "." + r.Region + ".compute.internal"
}

// azID is the id of Availability Zone n of a Region, as AWS names them: the Region's short code and azN
// (use1-az1 in us-east-1, euw1-az1 in eu-west-1, apne1-az1 in ap-northeast-1).
func azID(region string, n int) string {
	parts := strings.Split(region, "-")
	if len(parts) != 3 {
		return region + "-az" + strconv.Itoa(n)
	}
	dir := map[string]string{"east": "e", "west": "w", "north": "n", "south": "s", "central": "c",
		"northeast": "ne", "northwest": "nw", "southeast": "se", "southwest": "sw"}[parts[1]]
	return parts[0] + dir + parts[2] + "-az" + strconv.Itoa(n)
}

// noisePlan lists the planned machine noise: per kind configured, one stream per account that has a resource
// to replay it against (prod first, then staging), each slot one replay against one of them, drawn per slot, in
// that resource's Region.
func noisePlan(w *sdk.World) []cadence.Spec {
	n := w.AWS.Events.MachineNoise
	if n == nil {
		return nil
	}
	type configured struct {
		kind string
		rate *cfg.Rate
	}
	var kinds []configured
	if n.SSMHeartbeat != nil {
		kinds = append(kinds, configured{"ssm_heartbeat", &n.SSMHeartbeat.Rate})
	}
	if n.ECRPush != nil {
		kinds = append(kinds, configured{"ecr_push", &n.ECRPush.Rate})
	}
	if n.StatesTask != nil {
		// After the kinds above, so enabling it left their draws unchanged.
		kinds = append(kinds, configured{"states_task", &n.StatesTask.Rate})
	}
	// The SSM agent's other reports and the captured CI writes come last, for the same reason.
	if n.SSMAssociation != nil {
		kinds = append(kinds, configured{"ssm_association", &n.SSMAssociation.Rate})
	}
	if n.SSMInventory != nil {
		kinds = append(kinds, configured{"ssm_inventory", &n.SSMInventory.Rate})
	}
	if n.SSMCommand != nil {
		kinds = append(kinds, configured{"ssm_command", &n.SSMCommand.Rate})
	}
	if n.KMSCreateGrant != nil {
		kinds = append(kinds, configured{"kms_create_grant", &n.KMSCreateGrant.Rate})
	}
	if n.KMSRetireGrant != nil {
		kinds = append(kinds, configured{"kms_retire_grant", &n.KMSRetireGrant.Rate})
	}
	// The agent and service reports come last, so enabling one leaves every kind above unchanged.
	if n.SSMCompliance != nil {
		kinds = append(kinds, configured{"ssm_compliance", &n.SSMCompliance.Rate})
	}
	if n.SSMPatchSnapshot != nil {
		kinds = append(kinds, configured{"ssm_patch_snapshot", &n.SSMPatchSnapshot.Rate})
	}
	if n.ConfigEvaluations != nil {
		kinds = append(kinds, configured{"config_evaluations", &n.ConfigEvaluations.Rate})
	}
	var specs []cadence.Spec
	machines := stateMachines(w)
	for _, kc := range kinds {
		if kc.kind == "states_task" {
			// Task tokens are not in any captured run, so these records are built here instead of replayed:
			// per account with state machines, one report per slot against one of them, drawn per slot.
			var accounts []string
			for _, a := range []string{w.AWSProd, w.AWSStaging} {
				if len(machines[a]) > 0 && !slices.Contains(accounts, a) {
					accounts = append(accounts, a)
				}
			}
			if len(accounts) == 0 {
				continue
			}
			specs = append(specs, cadence.Spec{Kind: "events.machine_noise.states_task", Rate: *kc.rate, Units: len(accounts),
				Make: func(r *rand.Rand, _ float64, unit int) *cadence.Seq {
					ms := machines[accounts[unit]]
					m := ms[r.IntN(len(ms))]
					return &cadence.Seq{Next: func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
						return sendTaskCall(c, ts, m), 0, true
					}}
				}})
			continue
		}
		if noiseSpec(kc.kind) == nil {
			continue
		}
		kind, k := kc.kind, noiseKinds[kc.kind]
		targets := noiseTargets(w, kind)
		var accounts []string
		for _, a := range []string{w.AWSProd, w.AWSStaging} {
			if len(targets[a]) > 0 && !slices.Contains(accounts, a) {
				accounts = append(accounts, a)
			}
		}
		if len(accounts) == 0 {
			continue
		}
		specs = append(specs, cadence.Spec{Kind: "events.machine_noise." + kind, Rate: *kc.rate, Units: len(accounts),
			Make: func(r *rand.Rand, _ float64, unit int) *cadence.Seq {
				account := accounts[unit]
				t := targets[account][r.IntN(len(targets[account]))]
				repo := 0
				if nr := len(w.CIRepos); nr > 0 {
					repo = r.IntN(nr)
				}
				return &cadence.Seq{Next: apiReplay(noiseSpec(kind), k.service, repo, account, t.res.Region,
					apiReplayOpts{ci: k.withCI, truth: true, bind: noiseBind(kind, t)})}
			}})
	}
	return specs
}

// sendTaskNames are the task-token calls, in draw order.
var sendTaskNames = []string{"SendTaskHeartbeat", "SendTaskSuccess", "SendTaskFailure"}

// sendTask is one task-token report: a workload worker telling Step Functions that the task its token names
// made progress (SendTaskHeartbeat), succeeded (SendTaskSuccess) or failed (SendTaskFailure). The record
// carries only the token: it names the task and nothing else, so the report changes no resource and names no
// machine (the answer key exempts it). The documentation sweep (apirun.go) emits one of each against a
// synthetic machine, since the streams are off in the default configuration.
func sendTask(c *sdk.Ctx, ts float64, a *Actor, name string, m sdk.Resource) sdk.Ev {
	return Event(c, ts, a, Call{Source: "states.amazonaws.com", Name: name, Region: m.Region, Account: m.Account,
		Params: map[string]any{"taskToken": "AAAA" + c.B32(36)}})
}

// sendTaskCall draws one task-token report (machine noise states_task): the caller, a Lambda function or an
// ECS task as the executions' workers are, and the call, drawn with the configured weights (3:2:1 when left
// out), in the proportions a fleet of workers polling keeps.
func sendTaskCall(c *sdk.Ctx, ts float64, m sdk.Resource) sdk.Ev {
	s := c.World.AWS.Baseline.Services
	svc := "lambda"
	if cfg.ChooseWeighted(c.Float(), s.Lambda, s.ECSTask) == 1 {
		svc = "ecs_task"
	}
	w := [3]float64{3, 2, 1}
	if n := c.World.AWS.Events.MachineNoise; n != nil && n.StatesTask != nil {
		w = n.StatesTask.Weights()
	}
	name := sendTaskNames[cfg.ChooseWeighted(c.Float(), w[0], w[1], w[2])]
	return sendTask(c, ts, workload(c, ts, svc, m.Account), name, m)
}

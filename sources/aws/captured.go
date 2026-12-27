package aws

import (
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/apispec"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sources/aws/schema"
	yaml "go.yaml.in/yaml/v3"
)

// Captured reads (aws.baseline.captured) put calls the API coverage runs captured into the everyday read mix. A
// captured call's record is built from its captured step (apiRecord), so the request and response keep the
// verified shape; only the caller is the baseline's (a person, a CI job or a workload). The calls offered are the
// read-only ones a caller makes in its own session against the service's own API, with no error: a step a service
// role, a service event or another API made carries an identity the baseline does not have. Writes are not
// offered yet: their timeline truth is not modelled for a captured shape (see docs/decisions.md).

// capturedStep is the captured step a call of the read mix replays, and the spec it comes from.
type capturedStep struct {
	spec *apispec.Spec
	step apispec.Step
}

// capturedSteps are the captured read-only calls by name (service:eventName), the first eligible step of each.
var capturedSteps = sync.OnceValue(func() map[string]capturedStep {
	out := map[string]capturedStep{}
	for _, svc := range apiServices() {
		spec := apiSpecSet()[svc]
		for _, call := range spec.Calls {
			st := call.Step
			if !capturedEligible(st) {
				continue
			}
			name := hostPrefix(spec.Source) + ":" + firstNonEmpty(st.Name, st.Op)
			if _, seen := out[name]; !seen {
				out[name] = capturedStep{spec: spec, step: st}
			}
		}
	}
	return out
})

// capturedEligible says whether a captured call can join the read mix: a successful read-only call the run's own
// caller made in its session, to the service's own API, logged as an ordinary API call.
func capturedEligible(st apispec.Step) bool {
	return st.ReadOnly && st.Error == "" && st.Message == nil && (st.Caller == "" || st.Caller == "ci") &&
		st.Service == "" && st.Api == "" && st.Identity == "" && st.Source == "" && st.Issuer == nil &&
		st.Via == "" && st.Event == "" && st.Agent == "" && st.Region == "" && st.RequestID == nil && !st.Data &&
		// an IAM user has no session to name: a call whose record names the caller's session is left out
		!slices.Contains(apispec.Refs([]any{st.Params, st.Response, st.Resources}), apispec.Ref("caller-session"))
}

// CapturedCalls lists the captured read-only calls the read mix may name (aws.baseline.captured), sorted.
func CapturedCalls() []string {
	out := make([]string, 0, len(capturedSteps()))
	for n := range capturedSteps() {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func init() { cfg.RegisterCatalog("aws.baseline.captured", CapturedCalls()) }

// capturedRead is one captured call of the read mix, made by its configured caller in account.
func capturedRead(c *sdk.Ctx, ts float64, account, call, caller string) sdk.Ev {
	cs := capturedSteps()[call]
	w := c.World
	var a *Actor
	switch caller {
	case "person":
		a = baselineSSO(c, ts, sdk.PersonAt(c, ts), account, capturedPermissionSet(c, call), false)
	case "ci":
		if a = liveCI(c, ts, account); a == nil {
			_, a = ciSession(c, ts, account, sdk.Pick(c, w.CIRepos), w.AWS.Events.Deploy.SessionMinutes*60)
		}
	default: // workload
		kind := "lambda"
		if s := w.AWS.Baseline.Services; cfg.ChooseWeighted(c.Float(), s.Lambda, s.ECSTask) == 1 {
			kind = "ecs_task"
		}
		a = workload(c, ts, kind, account)
	}
	names, ids := capturedFill(c, cs.spec)
	region := sdk.Pick(c, w.AWSRegions)
	return apiRecord(c, ts, cs.spec, apiStep{Step: cs.step, call: true}, a, account, region, ts, names, ids, "", apiSessionName(a), nil)
}

// capturedFill is the names and ids a captured read names: the names of the service's run (the same in every
// run of a seed, so reads keep naming the same resources), and ids drawn for this record.
func capturedFill(c *sdk.Ctx, spec *apispec.Spec) (names, ids map[string]string) {
	key := "aws.captured.names." + spec.Service
	names, ok := c.Sessions[key].(map[string]string)
	if !ok {
		names = apiNames(c, spec)
		c.Sessions[key] = names
	}
	return names, apiIDs(c, spec)
}

// capturedPermissionSet is the permission set of a person's captured read: one of aws.baseline.permission_sets.reads
// whose policy grants the call, else the console set (aws.baseline.permission_sets.console), so a captured read
// always succeeds as captured. A set grants a call its configured not_granted list leaves out and, for the AWS
// managed ReadOnlyAccess and PowerUserAccess sets, one their policy grants (the aws.permission_set_grants rule).
func capturedPermissionSet(c *sdk.Ctx, call string) string {
	ps := c.World.AWSBaseline.PermissionSet
	var ok []string
	for _, n := range ps.Reads {
		if permissionSetGrants(c, n, call) {
			ok = append(ok, n)
		}
	}
	if len(ok) == 0 {
		return ps.Console
	}
	return sdk.Pick(c, ok)
}

// permissionSetGrants says whether the permission set named set grants call (service:eventName).
func permissionSetGrants(c *sdk.Ctx, set, call string) bool {
	svc, name, _ := strings.Cut(call, ":")
	if i := strings.IndexAny(name, "0123456789"); i > 0 { // the IAM action: Lambda logs ListFunctions20150331
		name = name[:i]
	}
	action := svc + ":" + name
	for _, p := range c.World.AWS.SSOPermissionSets {
		if p.Name == set && (slices.Contains(p.NotGranted, call) || slices.Contains(p.NotGranted, action)) {
			return false
		}
	}
	switch set {
	case "ReadOnlyAccess":
		return !readOnlyAccessLacks(action)
	case "PowerUserAccess":
		return !powerUserAccessLacks(action)
	}
	return true
}

// capturedActions are the scenario actions of schema/v1/captured.actions.yaml by name: the captured calls the
// schema's own actions do not already make.
var capturedActions = sync.OnceValue(func() map[string]bool {
	b, err := schema.FS.ReadFile("v1/captured.actions.yaml")
	if err != nil {
		panic(err)
	}
	var f struct {
		Actions map[string]any `yaml:"actions"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil {
		panic("aws: schema/v1/captured.actions.yaml: " + err.Error())
	}
	out := make(map[string]bool, len(f.Actions))
	for n := range f.Actions {
		out[n] = true
	}
	return out
})

// capturedAction is the captured call a scenario action of captured.actions.yaml names (aws.<service>.<eventName>),
// or false for any other action.
func capturedAction(action string) (capturedStep, bool) {
	if !capturedActions()[action] {
		return capturedStep{}, false
	}
	parts := strings.SplitN(action, ".", 3)
	cs, ok := capturedSteps()[parts[1]+":"+parts[2]]
	return cs, ok
}

// capturedFileCall is the call a scenario file's captured action makes, by actor a in account and region: the
// captured step's record with the file's caller.
func capturedFileCall(c *sdk.Ctx, ts float64, cs capturedStep, a *Actor, account, region string) (Call, *Actor) {
	names, ids := capturedFill(c, cs.spec)
	return apiRecordCall(c, ts, cs.spec, apiStep{Step: cs.step, call: true}, a, account, region, ts, names, ids, "", apiSessionName(a), nil)
}

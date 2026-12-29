package aws

import (
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"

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
			if !capturedEligible(spec, st) {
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

// mutatingVerbs are the verbs of calls that change state. The captured readOnly flag is the service's word, and
// some services log a state change as read only (ECR's PutAccountSetting, Sign-In's RevokeOAuth2Token, Logs'
// StopQuery), so a call whose verb (after a Batch prefix) is one of these is never offered as a read.
var mutatingVerbs = []string{"Accept", "Activate", "Add", "Allocate", "Apply", "Archive", "Associate", "Attach", "Authorize",
	"Cancel", "Change", "Close", "Copy", "Create", "Deactivate", "Delete", "Deregister", "Detach", "Disable", "Disassociate",
	"Enable", "Execute", "Grant", "Import", "Merge", "Modify", "Move", "Open", "Promote", "Publish", "Purge", "Put", "Reboot",
	"Register", "Reject", "Release", "Remove", "Rename", "Replace", "Request", "Reset", "Restore", "Retire", "Revoke", "Rotate",
	"Run", "Schedule", "Send", "Set", "Start", "Stop", "Tag", "Terminate", "Untag", "Update", "Upload"}

// capturedDenied are captured read-only calls whose verb reads as a read but that start work or keep state, each
// with the reason: never offered as a read.
var capturedDenied = map[string]string{
	"iam:GenerateCredentialReport":           "starts generating the account's credential report, which IAM keeps",
	"iam:GenerateServiceLastAccessedDetails": "starts a job whose report IAM keeps",
}

// mutating says whether the event name names a state change by its verb.
func mutating(name string) bool {
	verb := strings.TrimPrefix(name, "Batch")
	for _, v := range mutatingVerbs {
		if rest, ok := strings.CutPrefix(verb, v); ok && (rest == "" || unicode.IsUpper(rune(rest[0]))) {
			return true
		}
	}
	return false
}

// capturedEligible says whether a captured call can join the read mix: a successful read-only call the run's own
// caller made in its session, to the service's own API, logged as an ordinary API call, whose verb changes nothing.
func capturedEligible(spec *apispec.Spec, st apispec.Step) bool {
	name := firstNonEmpty(st.Name, st.Op)
	if mutating(name) || capturedDenied[hostPrefix(spec.Source)+":"+name] != "" {
		return false
	}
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

// capturedRead is one captured call of the read mix, made by its configured caller in account. A person reads with
// a permission set of aws.baseline.permission_sets.reads that grants the call, and is denied when none does; any
// read fails at aws.baseline.errors.share, as a catalog read does (readPermissionSet, readError). CI reads only in
// a live deploy's session when aws.baseline.ci_reads_only_in_deploys is set; with no deploy running the slot is a
// workload's read, as a catalog CI read becomes a services read.
func capturedRead(c *sdk.Ctx, ts float64, account, call, caller string) sdk.Ev {
	w := c.World
	var a *Actor
	notGranted := false
	switch caller {
	case "person":
		var set string
		set, notGranted = readPermissionSet(c, call)
		a = baselineSSO(c, ts, sdk.PersonAt(c, ts), account, set, false)
	case "ci":
		if a = liveCI(c, ts, account); a == nil {
			if w.AWSBaseline.CIReadsInDeploy {
				a = capturedWorkload(c, ts, account)
			} else {
				_, a = ciSession(c, ts, account, sdk.Pick(c, w.CIRepos), w.AWS.Events.Deploy.SessionMinutes*60)
			}
		}
	default: // workload
		a = capturedWorkload(c, ts, account)
	}
	return capturedReadBy(c, ts, account, call, a, notGranted)
}

// capturedReadBy is the captured read call made by a.
func capturedReadBy(c *sdk.Ctx, ts float64, account, call string, a *Actor, notGranted bool) sdk.Ev {
	cs := capturedSteps()[call]
	names, ids := capturedFill(c, cs.spec)
	region := sdk.Pick(c, c.World.AWSRegions)
	k, a := apiRecordCall(c, ts, cs.spec, apiStep{Step: cs.step, call: true}, a, account, region, ts, names, ids, "", apiSessionName(a), nil)
	if e := readError(c, a, read{source: k.Source, name: k.Name}, k.Params, notGranted); e != nil {
		capturedFailed(&k, e)
	}
	return Event(c, ts, a, k)
}

// capturedFailed makes a captured successful call fail with e: no responseElements, and the error keys added to
// the captured record's keys, which a successful call's lack.
func capturedFailed(k *Call, e *ErrInfo) {
	k.Err, k.Response = e, nil
	if k.Keyset != nil {
		keys := append([]string(nil), k.Keyset...)
		for _, key := range []string{"errorCode", "errorMessage"} {
			if !slices.Contains(keys, key) {
				keys = append(keys, key)
			}
		}
		k.Keyset = keys
	}
}

// capturedWorkload is a Lambda function or an ECS task, by aws.baseline.services.
func capturedWorkload(c *sdk.Ctx, ts float64, account string) *Actor {
	kind := "lambda"
	if s := c.World.AWS.Baseline.Services; cfg.ChooseWeighted(c.Float(), s.Lambda, s.ECSTask) == 1 {
		kind = "ecs_task"
	}
	return workload(c, ts, kind, account)
}

// capturedFill is the names and ids a captured read names: the names of the service's run (the same in every
// run of a seed, so reads keep naming the same resources), and no ids: each is drawn when the record first names it
// (apiFill.ref). A service has up to hundreds, a read names a few.
func capturedFill(c *sdk.Ctx, spec *apispec.Spec) (names, ids map[string]string) {
	key := "aws.captured.names." + spec.Service
	names, ok := c.Sessions[key].(map[string]string)
	if !ok {
		names = apiNames(c, spec)
		c.Sessions[key] = names
	}
	return names, map[string]string{}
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

package aws

import (
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	awsschema "github.com/LuD1161/SimpleEvents/sources/aws/schema"
)

// statesWorld is the default world with two state machines in each account and both Step Functions streams
// planned, a copy so the shared default is left as it is.
func statesWorld() *sdk.World {
	// A fresh world, not a copy of the shared default: copying it would race with tests that draw from it.
	fresh, err := sdktest.NewWorld(nil)
	if err != nil {
		panic(err)
	}
	w := fresh
	a := *w.AWS
	perDay := 24.0
	a.Events.StartExecution = &cfg.Planned{Rate: cfg.Rate{PerDay: &perDay}}
	a.Events.MachineNoise = &cfg.AWSMachineNoise{StatesTask: &cfg.StatesTask{Rate: cfg.Rate{PerDay: &perDay}}}
	w.AWS = &a
	w.Resources = slices.Clone(w.Resources)
	for _, acct := range []string{w.AWSProd, w.AWSStaging} {
		for _, m := range []struct{ name, region string }{{"orders-api", "us-east-1"}, {"billing-worker", "eu-west-1"}} {
			w.Resources = append(w.Resources, sdk.Resource{Kind: "aws_states_state_machine", Name: m.name, Region: m.region, Account: acct,
				ARN: fmt.Sprintf("arn:aws:states:%s:%s:stateMachine:%s", m.region, acct, m.name)})
		}
	}
	return w
}

// machineOf is the account's state machine whose ARN is arn, and whether it has one.
func machineOf(w *sdk.World, account, arn string) (sdk.Resource, bool) {
	for _, r := range w.Resources {
		if r.Kind == "aws_states_state_machine" && r.Account == account && r.ARN == arn {
			return r, true
		}
	}
	return sdk.Resource{}, false
}

// planSpecOf is the planned spec whose kind is "events."+name, failing the test when it is not planned.
func planSpecOf(t *testing.T, w *sdk.World, name string) cadence.Spec {
	t.Helper()
	for _, sp := range plan(w) {
		if sp.Kind == "events."+name {
			return sp
		}
	}
	t.Fatalf("events.%s is not planned", name)
	return cadence.Spec{}
}

// specRecords drives n occurrences of a planned spec the way the queue does (one Make per occurrence), and
// returns their events. seed draws the records and the replay's resource.
func specRecords(t *testing.T, w *sdk.World, sp cadence.Spec, unit int, seed uint64, n int) []sdk.Ev {
	t.Helper()
	r := rand.New(rand.NewPCG(seed, 2))
	c := sdktest.Ctx(int64(seed))
	c.World = w
	ts := float64(apiSweepStart)
	var out []sdk.Ev
	for range n {
		s := sp.Make(r, ts, unit)
		if s == nil {
			continue
		}
		for {
			e, gap, done := s.Next(c, ts)
			if e.Record != nil {
				out = append(out, e)
			}
			if done {
				break
			}
			ts += gap + 12
		}
		ts += 12
	}
	return out
}

// workloadRoleOf is the role a record's AssumedRole session runs as.
func workloadRoleOf(r map[string]any) string {
	arn := str(sub(r, "userIdentity"), "arn")
	_, rest, _ := strings.Cut(arn, "assumed-role/")
	role, _, _ := strings.Cut(rest, "/")
	return role
}

// An execution start is a workload calling StartExecution on one of the account's machines, drawn per
// execution: the record names it as the request did (about a quarter of the requests through a version or
// alias), the response's execution names the machine and never the qualifier, and the truth row's subject is
// the ARN as requested while its entity is the machine the ARN names.
func TestStartExecutionStream(t *testing.T) {
	t.Parallel()
	w := statesWorld()
	sp := planSpecOf(t, w, "start_execution")
	if sp.Units != 2 {
		t.Fatalf("%d units, want one per account with state machines", sp.Units)
	}
	roles := map[string]bool{w.AWS.Baseline.Workloads.LambdaRole: true, w.AWS.Baseline.Workloads.ECSTaskRole: true}
	qualified := 0
	for seed := uint64(1); seed <= 40; seed++ {
		unit := int(seed % 2)
		account := []string{w.AWSProd, w.AWSStaging}[unit]
		for i, e := range specRecords(t, w, sp, unit, seed, 3) {
			r, p := rec(e), sub(rec(e), "requestParameters")
			if str(r, "eventName") != "StartExecution" || str(r, "eventSource") != "states.amazonaws.com" {
				t.Fatalf("record %d: %s %s", i, str(r, "eventSource"), str(r, "eventName"))
			}
			if str(r, "recipientAccountId") != account {
				t.Errorf("record %d: in account %s, want %s", i, str(r, "recipientAccountId"), account)
			}
			arn := str(p, "stateMachineArn")
			m, ok := machineOf(w, account, sfnBase(arn))
			if !ok {
				t.Fatalf("record %d: %s is not one of the %s account's machines", i, arn, account)
			}
			if str(r, "awsRegion") != m.Region {
				t.Errorf("record %d: in %s, want the machine's %s", i, str(r, "awsRegion"), m.Region)
			}
			// the qualifier, when the request carries one, is a version or alias of the machine
			if base := sfnBase(arn); base != arn {
				qualified++
				q, _, _ := strings.Cut(strings.TrimPrefix(arn, base+":"), ":")
				if !slices.Contains([]string{"prod", "live", "1", "2"}, q) {
					t.Errorf("record %d: qualifier %q", i, q)
				}
			}
			// the response's execution names the machine, never the qualifier
			exec := str(sub(r, "responseElements"), "executionArn")
			if want := "arn:aws:states:" + m.Region + ":" + account + ":execution:" + m.Name + ":" + str(p, "name"); exec != want {
				t.Errorf("record %d: executionArn %q, want %q", i, exec, want)
			}
			if _, ok := sub(r, "responseElements")["startDate"]; !ok {
				t.Errorf("record %d: no startDate", i)
			}
			if str(p, "name") == "" || str(p, "input") == "" {
				t.Errorf("record %d: name %q, input %q", i, str(p, "name"), str(p, "input"))
			}
			// the caller is a workload session of a Lambda function or an ECS task
			uid := sub(r, "userIdentity")
			if str(uid, "type") != "AssumedRole" || !roles[workloadRoleOf(r)] {
				t.Errorf("record %d: caller %v, want a workload session", i, uid)
			}
			// the truth row: the execution is an add of the machine's executions
			if len(e.Changes) != 1 {
				t.Fatalf("record %d: %d changes", i, len(e.Changes))
			}
			ch := e.Changes[0]
			if ch.Subject != sfnBase(arn) || ch.Entity != "aws:"+sfnBase(arn) || ch.Action != "update" || ch.Kind != "" {
				t.Errorf("record %d: change %+v, subject %q entity %q, want subject %q entity %q", i, ch, ch.Subject, ch.Entity, sfnBase(arn), "aws:"+sfnBase(arn))
			}
			if ch.Lifetime != sdk.LifetimePreWindow {
				t.Errorf("record %d: lifetime %q, want a machine the run never created", i, ch.Lifetime)
			}
			if len(ch.Paths) != 1 || ch.Paths[0].Path != "executions" || ch.Paths[0].Op != "add" || ch.Paths[0].After != exec {
				t.Errorf("record %d: paths %+v, want executions add with after %q", i, ch.Paths, exec)
			}
		}
	}
	if qualified == 0 || qualified == 120 { // about a quarter of the 120 records name a qualifier
		t.Errorf("%d of 120 executions named a version or alias, want some of each", qualified)
	}
}

// The machine is drawn with aws.resource_skew: with the skew up, the draws concentrate on the first machines
// instead of spreading evenly.
func TestStartExecutionSkew(t *testing.T) {
	t.Parallel()
	w, err := sdktest.NewWorld(nil)
	if err != nil {
		t.Fatal(err)
	}
	a := *w.AWS
	perDay := 24.0
	a.Events.StartExecution = &cfg.Planned{Rate: cfg.Rate{PerDay: &perDay}}
	a.ResourceSkew = 2
	w.AWS = &a
	w.Resources = slices.Clone(w.Resources)
	const n = 20
	for i := range n {
		name := fmt.Sprintf("flow-%02d", i)
		w.Resources = append(w.Resources, sdk.Resource{Kind: "aws_states_state_machine", Name: name, Region: "us-east-1", Account: w.AWSStaging,
			ARN: "arn:aws:states:us-east-1:" + w.AWSStaging + ":stateMachine:" + name})
	}
	sp := planSpecOf(t, w, "start_execution")
	if sp.Units != 1 {
		t.Fatalf("%d units, want one: only staging has machines", sp.Units)
	}
	drawn := map[string]int{}
	for _, e := range specRecords(t, w, sp, 0, 9, 600) {
		arn := str(sub(rec(e), "requestParameters"), "stateMachineArn")
		if _, ok := machineOf(w, w.AWSStaging, sfnBase(arn)); !ok {
			t.Fatalf("execution of %s, not one of the staging account's machines", arn)
		}
		drawn[sfnBase(arn)]++
	}
	if len(drawn) < 12 {
		t.Errorf("%d machines drawn of %d, want most of them reachable", len(drawn), n)
	}
	top := 0
	for _, k := range drawn {
		top = max(top, k)
	}
	if top < 90 { // uniform would be 30; the skew puts more than a quarter on the first machine
		t.Errorf("the first machine took %d of 600 draws, want the skew to concentrate them", top)
	}
}

// A task-token report carries the token alone, by a workload session, in the machine's Region: it changes no
// resource (the answer key exempts it) and names none.
func TestStatesTaskNoise(t *testing.T) {
	t.Parallel()
	w := statesWorld()
	sp := planSpecOf(t, w, "machine_noise.states_task")
	if sp.Units != 2 {
		t.Fatalf("%d units, want one per account with state machines", sp.Units)
	}
	roles := map[string]bool{w.AWS.Baseline.Workloads.LambdaRole: true, w.AWS.Baseline.Workloads.ECSTaskRole: true}
	names := map[string]int{}
	for seed := uint64(1); seed <= 20; seed++ {
		unit := int(seed % 2)
		account := []string{w.AWSProd, w.AWSStaging}[unit]
		for i, e := range specRecords(t, w, sp, unit, seed, 4) {
			r, p := rec(e), sub(rec(e), "requestParameters")
			name := str(r, "eventName")
			if !slices.Contains(sendTaskNames, name) || str(r, "eventSource") != "states.amazonaws.com" {
				t.Fatalf("record %d: %s %s", i, str(r, "eventSource"), name)
			}
			names[name]++
			if str(r, "recipientAccountId") != account {
				t.Errorf("record %d: in account %s, want %s", i, str(r, "recipientAccountId"), account)
			}
			// the token is all the request carries
			if len(p) != 1 {
				t.Fatalf("record %d: request parameters %v, want the token alone", i, p)
			}
			if token := str(p, "taskToken"); !strings.HasPrefix(token, "AAAA") || len(token) != 40 {
				t.Errorf("record %d: taskToken %q", i, token)
			}
			if v, ok := r["responseElements"]; !ok || v != nil {
				t.Errorf("record %d: responseElements %v, want null", i, v)
			}
			if _, ok := r["resources"]; ok {
				t.Errorf("record %d: resources %v: the token names no resource", i, r["resources"])
			}
			uid := sub(r, "userIdentity")
			if str(uid, "type") != "AssumedRole" || !roles[workloadRoleOf(r)] {
				t.Errorf("record %d: caller %v, want a workload session", i, uid)
			}
			if e.Label.Write == nil || !*e.Label.Write || len(e.Changes) != 0 {
				t.Errorf("record %d: a successful write without a row (exempt): write=%v changes=%d", i, e.Label.Write, len(e.Changes))
			}
		}
	}
	for _, name := range sendTaskNames {
		if names[name] == 0 {
			t.Errorf("no %s in the run", name)
		}
		if _, ok := truthExempt[name]; !ok {
			t.Errorf("%s is not exempt from the answer key", name)
		}
	}
	if names["SendTaskHeartbeat"] <= names["SendTaskFailure"] { // drawn 3:2:1; four standard deviations apart
		t.Errorf("draws %v, want heartbeats to dominate failures", names)
	}
}

// A world without state machines plans neither stream, however the configuration asks for them.
func TestStatesStreamsNeedMachines(t *testing.T) {
	t.Parallel()
	w, err := sdktest.NewWorld(nil)
	if err != nil {
		t.Fatal(err)
	}
	a := *w.AWS
	perDay := 24.0
	a.Events.StartExecution = &cfg.Planned{Rate: cfg.Rate{PerDay: &perDay}}
	a.Events.MachineNoise = &cfg.AWSMachineNoise{StatesTask: &cfg.StatesTask{Rate: cfg.Rate{PerDay: &perDay}}}
	w.AWS = &a
	for _, sp := range plan(w) {
		if sp.Kind == "events.start_execution" || sp.Kind == "events.machine_noise.states_task" {
			t.Errorf("%s planned for an account without state machines", sp.Kind)
		}
	}
}

// startExecutionFile renders a scenario file that starts an execution, and returns its record.
func startExecutionFile(t *testing.T, dir, scenario string, qualifier bool) sdk.Ev {
	t.Helper()
	event := `  - {id: run, do: aws.states.StartExecution, at: t0, actor: person.eng, machine: aws.states.state_machine.orders, name: nightly-import, input: '{"batch": "2026-12-28"}'}`
	if qualifier {
		event = strings.Replace(event, "input:", "qualifier: live, input:", 1)
	}
	src := `language: 1
scenario: ` + scenario + `
summary: A workload starts one execution of a state machine.
schema: {aws: 1}
labels: {class: benign_control}
entities:
  person: {eng: {bind: {active: true}}}
  aws.states.state_machine: {orders: {bind: {account: prod, region: us-east-1, name: orders}}}
times: {t0: start}
events:
` + event + `
`
	p := filepath.Join(dir, scenario+".scenario.yaml")
	if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	cp, err := sdk.CompileScenarioFile(p, map[string]fs.FS{"aws": awsschema.FS})
	if err != nil {
		t.Fatal(err)
	}
	sc, _, err := FileScenario(cp)
	if err != nil {
		t.Fatal(err)
	}
	evs := sdk.GenerateIncident(sdktest.Ctx(11), sc, end-30*86400, sc.Name+"-1")
	for _, e := range evs {
		if !e.NoEvent && rec(e)["eventName"] == "StartExecution" {
			return e
		}
	}
	t.Fatalf("no StartExecution record in %d events", len(evs))
	return sdk.Ev{}
}

// A file-rendered execution start carries the machine's ARN, its qualifier when the file names one, and the
// truth row names the machine itself, without the qualifier, and the execution as the path's after value.
func TestStartExecutionFileTruth(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const machine = "arn:aws:states:us-east-1:111111111111:stateMachine:orders"
	for _, tc := range []struct {
		qualifier bool
		arn       string
	}{
		{true, machine + ":live"},
		{false, machine},
	} {
		e := startExecutionFile(t, dir, fmt.Sprintf("sfn_file_q%v", tc.qualifier), tc.qualifier)
		r, p := rec(e), sub(rec(e), "requestParameters")
		if str(p, "stateMachineArn") != tc.arn {
			t.Errorf("qualifier %v: stateMachineArn %q, want %q", tc.qualifier, str(p, "stateMachineArn"), tc.arn)
		}
		if str(p, "name") != "nightly-import" || str(p, "input") != `{"batch": "2026-12-28"}` {
			t.Errorf("qualifier %v: name %q, input %q", tc.qualifier, str(p, "name"), str(p, "input"))
		}
		exec := str(sub(r, "responseElements"), "executionArn")
		if want := "arn:aws:states:us-east-1:111111111111:execution:orders:nightly-import"; exec != want {
			t.Errorf("qualifier %v: executionArn %q, want %q", tc.qualifier, exec, want)
		}
		if str(r, "awsRegion") != "us-east-1" {
			t.Errorf("qualifier %v: region %q", tc.qualifier, str(r, "awsRegion"))
		}
		if len(e.Changes) != 1 {
			t.Fatalf("qualifier %v: %d changes", tc.qualifier, len(e.Changes))
		}
		ch := e.Changes[0]
		if ch.Subject != machine || ch.Entity != "aws:"+machine || ch.Action != "update" {
			t.Errorf("qualifier %v: change subject %q entity %q action %q", tc.qualifier, ch.Subject, ch.Entity, ch.Action)
		}
		if len(ch.Paths) != 1 || ch.Paths[0].Path != "executions" || ch.Paths[0].Op != "add" || ch.Paths[0].After != exec {
			t.Errorf("qualifier %v: paths %+v, want executions add with after %q", tc.qualifier, ch.Paths, exec)
		}
	}
}

// The Step Functions callback mix follows aws.events.machine_noise.states_task's weights: 24:89:1 uses
// a custom mix (heartbeat, success, failure), and left out the weights stay 3:2:1.
func TestStatesTaskCallbackWeights(t *testing.T) {
	t.Parallel()
	counts := func(t *testing.T, w *sdk.World, n int) map[string]int {
		t.Helper()
		sp := planSpecOf(t, w, "machine_noise.states_task")
		out := map[string]int{}
		for seed := uint64(1); seed <= 12; seed++ {
			for _, e := range specRecords(t, w, sp, 0, seed, n/12) {
				out[str(rec(e), "eventName")]++
			}
		}
		if total := out["SendTaskHeartbeat"] + out["SendTaskSuccess"] + out["SendTaskFailure"]; total != n {
			t.Fatalf("%d task reports, want %d (%v)", total, n, out)
		}
		return out
	}
	// Default: 3:2:1.
	def := counts(t, statesWorld(), 6000)
	for name, want := range map[string]float64{"SendTaskHeartbeat": 3.0 / 6, "SendTaskSuccess": 2.0 / 6, "SendTaskFailure": 1.0 / 6} {
		if got := float64(def[name]) / 6000; got < want-0.03 || got > want+0.03 {
			t.Errorf("default %s share %.3f, want %.3f (%v)", name, got, want, def)
		}
	}
	// Configured: 24:89:1.
	w := statesWorld()
	hb, su, fa := 24.0, 89.0, 1.0
	w.AWS.Events.MachineNoise.StatesTask.Heartbeat = &hb
	w.AWS.Events.MachineNoise.StatesTask.Success = &su
	w.AWS.Events.MachineNoise.StatesTask.Failure = &fa
	got := counts(t, w, 11400)
	for name, want := range map[string]float64{"SendTaskHeartbeat": 24.0 / 114, "SendTaskSuccess": 89.0 / 114, "SendTaskFailure": 1.0 / 114} {
		if g := float64(got[name]) / 11400; g < want-0.02 || g > want+0.02 {
			t.Errorf("24:89:1 %s share %.4f, want %.4f (%v)", name, g, want, got)
		}
	}
}

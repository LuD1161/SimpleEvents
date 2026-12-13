// Package acme is the template for a new SimpleEvents source. It emits the audit log of "Acme", a fictional
// SaaS vendor, as event kind acme.audit. Nothing about Acme is real: copy this folder to sources/<name>, rename
// the package and the identifiers, and replace every TODO with your vendor's documented facts.
// docs/adding-a-source.md walks through each step.
//
// The folder name starts with an underscore, so the go tool skips it: `go build ./...`, `go vet ./...` and
// `go test ./...` never compile it, and sources/all does not link it. Only the parse-level layout checks in
// sources/all (TestSourcesImportOnlySDK, TestNoMagicRates) read its files.
//
// TODO(vendor): replace this comment with the record format the source follows and links to the vendor pages
// that document it (the audit log reference, the API that returns the records, the streaming format).
package acme

import (
	"github.com/LuD1161/SimpleEvents/sdk"
)

// Kind is the event source id carried in records and labels: "<vendor>.<log>", lowercase.
// TODO(vendor): set the kind, for example "acme.audit".
const Kind = "acme.audit"

// Name is the key users pass to --sources (for example --sources acme=1). It must match the folder name under
// sources/, because TestMovedSourcesAreComplete looks for sources/<Name()>.
const Name = "acme"

type source struct{}

// init links the source into the generator. The event catalog (catalog.go) and the sanity rules (sanity.go)
// register from their own init functions in this package.
func init() { sdk.Register(source{}) }

func (source) Name() string { return Name }
func (source) Kind() string { return Kind }

// A source can also implement Available(w *sdk.World) bool to switch itself off when the configuration has no
// section for it (see sources/github). This template has no configuration section yet (config.go explains
// why), so it is always available and runs only when --sources names it.

// Baseline returns one routine record at ts: a person who is working at ts does one everyday action from the
// address they use that day. Routine traffic has scenario "baseline" and no detections.
//
// TODO(realism): which actions happen and how often is realism, so the weights belong in configuration
// (acme.baseline.actions), not in code. Until source sections are pluggable (config.go), keep the choice
// uniform with sdk.Pick and do not add literal weights or probabilities: TestNoMagicRates fails on them.
func (source) Baseline(c *sdk.Ctx, ts float64) sdk.Ev {
	p := sdk.PersonAt(c, ts)
	a := sdk.Pick(c, baselineActions)
	rec := record(c, ts, recordOpts{
		action: a.action, actor: personActor(c, p), target: projectTarget(c), ip: sdk.HomeIP(c, p, ts),
	})
	return ev(ts, rec, sdk.LabelOpts{Write: a.write,
		Attribution: sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}})
}

// baselineAction is one everyday action and whether it changes something (the label's write field).
type baselineAction struct {
	action string
	write  bool
}

// baselineActions are the routine actions. Every action here needs a row in catalog.go.
// TODO(vendor): replace with the vendor's own event names for everyday activity.
var baselineActions = []baselineAction{
	{action: "user.session.start", write: false},
	{action: "project.view", write: false},
	{action: "project.update", write: true},
}

// Retime moves e to ts and rewrites every timestamp inside the record. The engine calls it to deliver an event
// late or to squeeze an incident into the run window, so a field left behind makes the record disagree with
// itself.
// TODO(vendor): rewrite every time field your record carries (receive times keep their offset: use delta).
func (source) Retime(e *sdk.Ev, ts, _ float64) {
	e.TS = ts
	e.Record.(map[string]any)["published"] = sdk.ISOMillis(ts)
}

// Scenarios lists the planted incidents of this source, in documentation order. Summary is required: the
// docs/scenarios.md scenario table and docs/events.md are generated from it.
//
// TODO(scenarios): add one entry per incident. Name it "<name>_<what happens>". List the detection ids a good
// rule should raise, the MITRE ATT&CK (Attack) or Stratus Red Team (Stratus) id when one maps, and the Class
// (sdk.ClassAttack, ...). When the evidence that tells the attack from its lookalike sits on a step other than
// the labelled one, list that step's event name in Anchors.
func (source) Scenarios() []sdk.Scenario {
	return []sdk.Scenario{
		{Name: "acme_offboarded_api_key", Source: Kind,
			Summary:    "An offboarded person's account signs in and creates an API key.",
			Detections: []string{"offboarded_still_active"}, Attack: "T1078.004", GenAt: offboardedAPIKey, Class: sdk.ClassAttack},
	}
}

// signInToKeySeconds is how long after signing in the offboarded account creates its key. It is part of the
// scenario script (what the attack is), not baseline realism.
// To draw it instead (c.Uniform), add "<name>/source.go:offboardedAPIKey" to the allowlist in
// sources/all/magic_test.go with the reason "planted attack script".
const signInToKeySeconds = 40

// offboardedAPIKey builds one incident: a sign-in, then the key creation that carries the detection label.
// The first event must be the earliest. Every event carries the scenario and incident; only the step a rule
// should fire on carries the detection.
func offboardedAPIKey(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	p := sdk.Pick(c, c.World.Offboarded)
	ip := c.IPIn(c.World.Net.FarAway)
	attr := sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}
	const scenario = "acme_offboarded_api_key"

	login := record(c, ts, recordOpts{action: "user.session.start", actor: personActor(c, p), target: projectTarget(c), ip: ip})
	t2 := ts + signInToKeySeconds
	key := record(c, t2, recordOpts{action: "api_key.create", actor: personActor(c, p),
		target: map[string]any{"type": "api_key", "id": c.Hex(16), "name": "automation-" + c.Hex(4)}, ip: ip})

	return []sdk.Ev{
		ev(ts, login, sdk.LabelOpts{Scenario: scenario, Incident: inc, Attribution: attr}),
		ev(t2, key, sdk.LabelOpts{Scenario: scenario, Incident: inc, Write: true, Console: true, Attribution: attr,
			Detections: []string{"offboarded_still_active"}}),
	}
}

// ev wraps a record into an event with its ground-truth label. The label's event_id is the record's own id,
// which is what users join predictions on.
func ev(ts float64, rec map[string]any, o sdk.LabelOpts) sdk.Ev {
	return sdk.Ev{TS: ts, Source: Kind, Record: rec, Label: sdk.NewLabel(rec["id"].(string), Kind, o)}
}

package aws

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/scenario"
	"github.com/LuD1161/SimpleEvents/sdk"
)

// Scenario files rendered into CloudTrail records. A checked file (scenario.Compiled) becomes an sdk.Scenario on
// the place-first contract: Plan draws every time from the incident's own stream, binds the file's entities to
// world subjects and holds the keys it touches on the run's credential plan; Gen renders each event through the
// same record builders the Go scenarios use, so a file's records, labels and timeline truth have their shape.

// fileActions are the actions a file may use today, each with its renderer.
var fileActions = map[string]bool{
	"aws.iam.CreateAccessKey": true, "aws.iam.UpdateAccessKey": true, "aws.iam.DeleteAccessKey": true,
}

// fileRead finds the read call a catalog id such as AwsApiCall/ListBuckets names.
func fileRead(catalog string) (read, bool) {
	name := strings.TrimPrefix(catalog, "AwsApiCall/")
	for _, r := range reads {
		if r.name == name {
			return r, true
		}
	}
	return read{}, false
}

// FileScenario turns a compiled scenario file into a scenario. It fails when the file uses an action this build
// cannot render yet.
func FileScenario(cp *scenario.Compiled) (sdk.Scenario, error) {
	var missing []string
	for _, e := range cp.Events {
		if fileActions[e.Action] {
			continue
		}
		if _, ok := fileRead(e.Catalog); ok {
			continue
		}
		missing = append(missing, e.Action)
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return sdk.Scenario{}, fmt.Errorf("scenario file %s: no renderer yet for %s", cp.Name, strings.Join(slices.Compact(missing), ", "))
	}
	span := cp.MaxSpan
	return sdk.Scenario{
		Name: cp.Name, Source: Kind, Summary: cp.Summary, Detections: cp.Detections, Attack: cp.Attack, Stratus: cp.Stratus,
		Class: cp.Class, Anchors: cp.Anchors, MaxSpan: func(*sdk.World) float64 { return span }, MinScale: cp.MinScale,
		Plan: func(p *sdk.Planner, sl sdk.Slot) (sdk.Handles, error) { return planFile(cp, p, sl) },
		Gen:  func(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev { return genFile(cp, c, sl, h.(*filePlan)) },
	}, nil
}

// fileEnt is what Plan bound one entity to.
type fileEnt struct {
	person  sdk.Person
	user    sdk.IamUser
	account string
	key     sdk.KeyRef
	hasKey  bool
}

// filePlan is what a file's Plan secured: every time node in epoch seconds, and each entity's subject.
type filePlan struct {
	times []float64
	ents  []fileEnt
}

// fileAccount maps a bind's account name to the world's account id.
func fileAccount(c *sdk.Ctx, name string) string {
	if name == "staging" {
		return staging(c)
	}
	return prod(c)
}

func planFile(cp *scenario.Compiled, p *sdk.Planner, sl sdk.Slot) (*filePlan, error) {
	c := p.C
	h := &filePlan{times: make([]float64, len(cp.Times)), ents: make([]fileEnt, len(cp.Entities))}
	for i, t := range cp.Times {
		base := sl.At
		for j, a := range t.Anchors {
			if j == 0 || h.times[a] > base {
				base = h.times[a]
			}
		}
		d := float64(t.Lo) + c.Float()*float64(t.Hi-t.Lo)
		h.times[i] = base + d/1e6*sl.Scale
	}
	// the first and last time each entity is touched, for holds
	first, last := map[int]float64{}, map[int]float64{}
	touch := func(ent int, ts float64) {
		if ent < 0 {
			return
		}
		if f, ok := first[ent]; !ok || ts < f {
			first[ent] = ts
		}
		last[ent] = max(last[ent], ts)
	}
	for _, e := range cp.Events {
		ts := h.times[e.At]
		touch(e.Actor, ts)
		touch(e.Credential, ts)
		for _, f := range e.Fields {
			touch(f.Ent, ts)
		}
	}
	used := map[string]bool{}
	for i, e := range cp.Entities {
		if !e.Bound {
			continue
		}
		switch e.Type {
		case "person":
			var pool []sdk.Person
			for _, q := range c.World.ActivePeople {
				if t := e.Bind["team"]; t != "" && q.Team != t {
					continue
				}
				if !used[q.Handle] {
					pool = append(pool, q)
				}
			}
			if len(pool) == 0 {
				return nil, sdk.ErrNoSubject
			}
			h.ents[i].person = sdk.Pick(c, pool)
			used[h.ents[i].person.Handle] = true
		case "aws.iam.user":
			if err := bindFileUser(cp, p, h, i, first, used); err != nil {
				return nil, err
			}
		}
	}
	// bound keys take their user's claimed key; a disable the file makes is planned on it
	for i, e := range cp.Entities {
		if e.Type != "aws.iam.access_key" || !e.Bound {
			continue
		}
		u, ok := e.BindRefs["user"]
		if !ok || !h.ents[u].hasKey {
			return nil, sdk.ErrNoSubject
		}
		h.ents[i] = h.ents[u]
	}
	for _, e := range cp.Events {
		if e.Action != "aws.iam.UpdateAccessKey" || fileValue(e, "status") != KeyInactive {
			continue
		}
		k := fileEntOf(e, "key")
		if k >= 0 && cp.Entities[k].Bound && !p.Revoke(h.ents[k].key, h.times[e.At]) {
			return nil, sdk.ErrNoSubject
		}
	}
	return h, nil
}

// bindFileUser binds IAM user entity i: a user (not the one baseline scripts call as) in the bind's account whose
// one key the incident can claim from its first touch on.
func bindFileUser(cp *scenario.Compiled, p *sdk.Planner, h *filePlan, i int, first map[int]float64, used map[string]bool) error {
	c := p.C
	e := cp.Entities[i]
	acct := fileAccount(c, e.Bind["account"])
	from := first[i]
	for j, k := range cp.Entities {
		if u, ok := k.BindRefs["user"]; ok && u == i {
			if f, ok := first[j]; ok && f < from {
				from = f
			}
		}
	}
	owned := c.World.OwnedIamUser().Name
	users := slices.DeleteFunc(slices.Clone(c.World.IamUsers), func(u sdk.IamUser) bool { return u.Name == owned || used["user/"+u.Name] })
	for _, u := range shuffled(c, users) {
		ref, ok := p.Claim(planned(p, u, acct), from)
		if !ok {
			continue
		}
		used["user/"+u.Name] = true
		h.ents[i] = fileEnt{user: u, account: acct, key: ref, hasKey: true}
		return nil
	}
	return sdk.ErrNoSubject
}

func fileEntOf(e scenario.CEvent, key string) int {
	for _, f := range e.Fields {
		if f.Key == key {
			return f.Ent
		}
	}
	return -1
}

func fileValue(e scenario.CEvent, key string) string {
	for _, f := range e.Fields {
		if f.Key == key {
			return f.Value
		}
	}
	return ""
}

func genFile(cp *scenario.Compiled, c *sdk.Ctx, sl sdk.Slot, h *filePlan) []sdk.Ev {
	order := make([]int, len(cp.Events))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return h.times[cp.Events[order[a]].At] < h.times[cp.Events[order[b]].At] })

	ents := slices.Clone(h.ents)
	keyIDs := map[int]string{}
	keyID := func(k int) string {
		if id, ok := keyIDs[k]; ok {
			return id
		}
		id := c.Lifecycle.View.Ext(c.Lifecycle.View.Key(ents[k].key))
		keyIDs[k] = id
		return id
	}
	ips := map[int]string{}
	actors := map[int]*Actor{}
	actorOf := func(e scenario.CEvent) *Actor {
		if e.Actor < 0 {
			return nil
		}
		x := cp.Entities[e.Actor]
		switch x.Type {
		case "person":
			if a, ok := actors[e.Actor]; ok {
				return a
			}
			a := SSO(c, ents[e.Actor].person, prod(c), "AdministratorAccess", true)
			actors[e.Actor] = a
			return a
		default: // an IAM user signing with a key
			u := ents[e.Actor]
			ip, ok := ips[e.Caller]
			if !ok {
				ip = c.IPIn(c.World.Net.Servers)
				ips[e.Caller] = ip
			}
			return iamUserActor(u.user, u.account, keyID(e.Credential), ip, userID(c, u.user.Name))
		}
	}
	var out []sdk.Ev
	for _, i := range order {
		e := cp.Events[i]
		ts := h.times[e.At]
		a := actorOf(e)
		var k Call
		var changes func(*Actor) []sdk.Change
		switch e.Action {
		case "aws.iam.CreateAccessKey":
			u, kk := fileEntOf(e, "user"), fileEntOf(e, "key")
			user := ents[u]
			ents[kk] = fileEnt{user: user.user, account: user.account}
			resp := createAccessKeyResponse(c, ts, user.user.Name)
			id, _ := resp["accessKey"].(map[string]any)["accessKeyId"].(string)
			keyIDs[kk] = id
			k = iamCall(user.account, "CreateAccessKey", map[string]any{"userName": user.user.Name})
			k.Response = resp
			changes = func(a *Actor) []sdk.Change {
				return keyChange(a, user.account, user.user.Name, "CreateAccessKey", "update", sdk.ChangePath{Path: "accessKeys/" + id, Known: true, Op: "add"}, sl.Incident)
			}
		case "aws.iam.UpdateAccessKey", "aws.iam.DeleteAccessKey":
			kk := fileEntOf(e, "key")
			key, id := ents[kk], keyID(kk)
			if e.Action == "aws.iam.UpdateAccessKey" {
				status := fileValue(e, "status")
				k = UpdateAccessKeyCall(key.account, key.user.Name, id, status)
				action := "disable"
				if status == KeyActive {
					action = "enable"
				}
				changes = func(a *Actor) []sdk.Change {
					return keyChange(a, key.account, key.user.Name, "UpdateAccessKey", action, sdk.ChangePath{Path: "accessKeys/" + id + "/status", Known: true}, sl.Incident)
				}
			} else {
				k = DeleteAccessKeyCall(key.account, key.user.Name, id)
				changes = func(a *Actor) []sdk.Change {
					return keyChange(a, key.account, key.user.Name, "DeleteAccessKey", "update", sdk.ChangePath{Path: "accessKeys/" + id, Known: true, Op: "remove"}, sl.Incident)
				}
			}
		default:
			r, _ := fileRead(e.Catalog)
			acct := prod(c)
			if e.Actor >= 0 && ents[e.Actor].account != "" {
				acct = ents[e.Actor].account
			}
			k = Call{Source: r.source, Name: r.name, Region: "us-east-1", Account: acct, ReadOnly: true, Params: r.params(c, acct, "us-east-1")}
		}
		k.Scenario, k.Incident, k.Detections = cp.Name, sl.Incident, e.Detections
		ev := Event(c, ts, a, k)
		if changes != nil {
			ev.Changes = changes(a)
		}
		out = append(out, ev)
	}
	return out
}

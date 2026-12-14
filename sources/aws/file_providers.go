package aws

import (
	"fmt"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Scenario files beyond AWS. The file plumbing lives here, with the AWS renderer: it binds the file's entities and
// draws its times, and hands each event of another provider, in plain values (sdk.FileCall), to the renderer that
// provider's source registered (sdk.RegisterFileRenderer), which renders it with the builders its Go scenarios
// use. A file whose events span sources becomes one incident spanning them, as the Go stories are: every record
// carries the file's name as its story and the linked person's email.

// fileKind is the event kind of a provider's source: AWS's own, or a registered renderer's.
func fileKind(provider string) (string, bool) {
	if provider == "aws" {
		return Kind, true
	}
	r, ok := sdk.FileRendererOf(provider)
	return r.Kind, ok
}

func fileProvider(action string) string {
	p, _, _ := strings.Cut(action, ".")
	return p
}

// fileRenders reports whether some source renders event e.
func fileRenders(e sdk.FileEvent) bool {
	if fileProvider(e.Action) == "aws" {
		_, _, ok := fileCall(e)
		return ok
	}
	r, ok := sdk.FileRendererOf(fileProvider(e.Action))
	return ok && r.Renders(fileAction(e))
}

// fileAction is e's action without its provider.
func fileAction(e sdk.FileEvent) string {
	return strings.TrimPrefix(e.Action, fileProvider(e.Action)+".")
}

// fileSource is the scenario's Source: the event kinds its events use, in the order they first appear, joined
// with "+" as a story's are.
func fileSource(cp *sdk.ScenarioFile) string {
	var kinds []string
	for _, e := range cp.Events {
		k, ok := fileKind(fileProvider(e.Action))
		if ok && !contains(kinds, k) {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) == 0 {
		return Kind
	}
	return strings.Join(kinds, "+")
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// fileIdentity reports whether typ is a provider's identity of a person: an account a person acts through.
func fileIdentity(typ string) bool {
	return typ == "okta.user" || typ == "workspace.user" || typ == "github.org.user"
}

// planOther binds entity i of a type outside AWS: a named subject (group, app, team, repository) takes its bind's
// name, or one its source picks from the world when the bind names none. Identities are bound by planIdentities,
// once every person is.
func planOther(c *sdk.Ctx, cp *sdk.ScenarioFile, h *filePlan, i int) {
	e := cp.Entities[i]
	h.ents[i].name = cmpOr(e.Bind["name"], e.Bind["branch"]) // a protection rule is named by its branch
	if r, ok := sdk.FileRendererOf(fileProvider(e.Type)); ok && r.Pick != nil && h.ents[i].name == "" {
		h.ents[i].name = r.Pick(c, e.Type)
	}
}

// planIdentities binds each bound identity to its person: the person its bind names, else a person of the world
// in the state the bind asks for. A bound account the file ends (an Okta deactivation) makes that person's
// departure the incident's (FileRenderer.OwnLeave), as the offboarding story does, so the run's plan does not end
// the account too.
func planIdentities(cp *sdk.ScenarioFile, p *sdk.Planner, h *filePlan, used map[string]bool) error {
	c := p.C
	for i, e := range cp.Entities {
		if !fileIdentity(e.Type) || !e.Bound {
			continue
		}
		pi, ok := e.BindRefs["person"]
		if ok && h.ents[pi].person.Handle == "" {
			pool := filePeople(c, cp.Entities[pi])
			var free []sdk.Person
			for _, q := range pool {
				if cp.Entities[pi].Shared || !used["person/"+q.Handle] {
					free = append(free, q)
				}
			}
			if len(free) == 0 {
				return sdk.ErrNoSubject
			}
			h.ents[pi].person = sdk.Pick(c, free)
			used["person/"+h.ents[pi].person.Handle] = true
		}
		if ok {
			h.ents[i].person = h.ents[pi].person
		} else {
			pool := c.World.ActivePeople
			switch e.Bind["state"] {
			case "deactivated", "suspended", "removed":
				pool = c.World.Offboarded
			}
			if len(pool) == 0 {
				return sdk.ErrNoSubject
			}
			h.ents[i].person = sdk.Pick(c, pool)
		}
		h.ents[i].hasPerson = true
	}
	for _, e := range cp.Events {
		u := fileEntOf(e, "user")
		r, ok := fileLeave(e)
		if !ok || u < 0 || !cp.Entities[u].Bound || h.owned[u] || !h.ents[u].person.Offboarded {
			continue
		}
		if err := r.OwnLeave(p, h.ents[u].person, h.times[e.At], func() bool { return true }); err != nil {
			return err
		}
		h.owned[u] = true
	}
	return nil
}

// fileLeave is the renderer of e when e ends a person's account and its source can own that departure.
func fileLeave(e sdk.FileEvent) (sdk.FileRenderer, bool) {
	r, ok := sdk.FileRendererOf(fileProvider(e.Action))
	return r, ok && r.OwnLeave != nil && r.Leaves[fileAction(e)]
}

// fileLeaves is the event that ends the account of the person bound to person entity pi, if the file has one
// whose source can own the departure: the account entity, the time and that source's renderer.
func fileLeaves(cp *sdk.ScenarioFile, h *filePlan, pi int) (int, float64, sdk.FileRenderer, bool) {
	for _, e := range cp.Events {
		u := fileEntOf(e, "user")
		if r, ok := fileLeave(e); ok && u >= 0 {
			if ref, bound := cp.Entities[u].BindRefs["person"]; bound && ref == pi {
				return u, h.times[e.At], r, true
			}
		}
	}
	return -1, 0, sdk.FileRenderer{}, false
}

// createdOther makes the subject of every entity outside AWS that e creates: a new account is a person of its
// own under the file's name (the file cannot tie it to a world person), anything else a name.
func (g *fileGen) createdOther(e sdk.FileEvent) {
	for _, f := range e.Fields {
		if f.Ent < 0 || !g.cp.Entities[f.Ent].Created || g.ents[f.Ent].name != "" || g.ents[f.Ent].hasPerson {
			continue
		}
		x := g.cp.Entities[f.Ent]
		if strings.HasPrefix(x.Type, "aws.") {
			continue
		}
		name := fileName(g.c, cmpOr(x.NameT, strings.ReplaceAll(x.Name, "_", "-")+"-{hex:6}"))
		switch {
		case fileIdentity(x.Type):
			home := sdk.Location{}
			if len(g.c.World.ActivePeople) > 0 {
				home = g.c.World.ActivePeople[0].Home
			}
			g.ents[f.Ent].person = sdk.Person{Handle: name, Name: name, Domain: g.c.World.Domain, Home: home}
			g.ents[f.Ent].hasPerson, g.ents[f.Ent].made = true, true
		case x.Type == "github.pull_request.pull_request":
			if r, ok := sdk.FileRendererOf("github"); ok && r.Pick != nil {
				name = r.Pick(g.c, x.Type) // a pull request is named by its number, which GitHub gives
			}
			g.ents[f.Ent].name = name
		default:
			g.ents[f.Ent].name = name
		}
	}
}

// personOf is the person behind entity i: a person, an identity, an Okta session (its user's) or a token (its
// user's).
func (g *fileGen) personOf(i int) *sdk.Person {
	if i < 0 {
		return nil
	}
	if g.ents[i].hasPerson || g.cp.Entities[i].Type == "person" && g.ents[i].person.Handle != "" {
		p := g.ents[i].person
		return &p
	}
	x := g.cp.Entities[i]
	if u, ok := x.BindRefs["user"]; ok {
		return g.personOf(u)
	}
	return nil
}

// repoOf is the repository of entity i: its own name, or its parent repository's.
func (g *fileGen) repoOf(i int) string {
	if i < 0 {
		return ""
	}
	if g.cp.Entities[i].Type == "github.repo.repository" {
		return g.ents[i].name
	}
	if r, ok := g.cp.Entities[i].BindRefs["repo"]; ok {
		return g.repoOf(r)
	}
	return g.ents[i].repo
}

// values are an event's value fields by key.
func fileValues(e sdk.FileEvent) map[string]string {
	v := map[string]string{}
	for _, f := range e.Fields {
		if f.Ent < 0 {
			v[f.Key] = f.Value
		}
	}
	return v
}

// renderOther renders an event outside AWS through its source's file renderer.
func (g *fileGen) renderOther(e sdk.FileEvent, ts float64) (sdk.Ev, error) {
	g.createdOther(e)
	act := fileAction(e)
	f := sdk.FileCall{Action: act, Actor: g.personOf(e.Actor), User: g.personOf(fileEntOf(e, "user")), Names: map[string]string{},
		Values: fileValues(e), Failed: e.Result == "failure", Scenario: g.cp.Name, Incident: g.sl.Incident, Detections: e.Detections}
	if u := fileEntOf(e, "user"); u >= 0 {
		f.Created = g.ents[u].made
	}
	// an Okta session is its user's: a sign-in mints it, later events name it
	if s := fileEntOf(e, "session"); s >= 0 {
		if f.User == nil {
			f.User = g.personOf(s)
		} else {
			g.ents[s].person, g.ents[s].hasPerson = *f.User, true
		}
	}
	if f.User == nil && e.Actor >= 0 && fileIdentity(g.cp.Entities[e.Actor].Type) {
		f.User = f.Actor // a sign-in names its account as the actor
	}
	if e.Actor >= 0 && g.cp.Entities[e.Actor].Type == "github.bot.app" {
		f.Actor, f.Bot = nil, cmpOr(g.ents[e.Actor].name, "github-actions")
	}
	f.Token = e.Credential >= 0 && g.cp.Entities[e.Credential].Type == "github.personal_access_token.token"
	for _, k := range []string{"group", "app", "team"} {
		if n := g.nameOf(e, k); n != "" {
			f.Names[k] = n
		}
	}
	for _, k := range []string{"repo", "pull_request", "rule"} {
		if i := fileEntOf(e, k); i >= 0 && f.Names["repo"] == "" {
			f.Names["repo"] = g.repoOf(i)
		}
	}
	if i := fileEntOf(e, "pull_request"); i >= 0 {
		f.Names["pull_request"] = g.ents[i].name
		if r := fileEntOf(e, "repo"); r >= 0 {
			g.ents[i].repo = g.repoOf(r)
		}
	}
	if i := fileEntOf(e, "rule"); i >= 0 {
		f.Names["branch"] = g.ents[i].name
	}
	if i := fileEntOf(e, "app"); i >= 0 {
		f.Names["name"] = g.ents[i].name
	}
	r, _ := sdk.FileRendererOf(fileProvider(e.Action))
	return r.Render(g.c, ts, f)
}

// nameOf is the name of the entity in e's field key.
func (g *fileGen) nameOf(e sdk.FileEvent, key string) string {
	if i := fileEntOf(e, key); i >= 0 {
		return cmpOr(g.ents[i].name, strings.ReplaceAll(g.cp.Entities[i].Name, "_", "-"))
	}
	return ""
}

// deadOther is the NoEvent label of an event outside AWS made with a dead credential: the account or token was
// no longer live, so the call was refused and no record was written, as the schema's outcome rows say.
func (g *fileGen) deadOther(e sdk.FileEvent, ts float64) sdk.Ev {
	r, _ := sdk.FileRendererOf(fileProvider(e.Action))
	attr := sdk.Attribution{Kind: "none", Confidence: "none"}
	cred := e.Credential
	if cred < 0 {
		cred = e.Actor
	}
	if p := g.personOf(cred); p != nil {
		attr = sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}
	}
	what := "a dead credential"
	if cred >= 0 {
		what = "the " + g.cp.Entities[cred].Type + " " + g.cp.Entities[cred].Name + ", which was no longer live"
	}
	change := fmt.Sprintf("%s signed with %s: rejected at authentication", fileAction(e), what)
	if e.Error != "" {
		change += " with " + e.Error
	}
	if e.Assumed {
		change += " (outcome assumed: no capture has confirmed this outcome row, rendered because the configuration allows unverified outcomes)"
	}
	if l := g.c.Lifecycle; l != nil {
		l.DeadUses++
	}
	l := sdk.NewNoEventLabel(r.Kind, ts, sdk.NoEvent{Reason: sdk.ReasonAuthRejected, Change: change, Actor: attr.Value,
		WouldBeVisibleVia: r.Unseen}, sdk.LabelOpts{Attribution: attr})
	inc := g.sl.Incident
	l.Incident = &inc
	return sdk.Ev{TS: ts, Source: r.Kind, Label: l, NoEvent: true, Account: r.Account(g.c.World), Region: "global"}
}

// storyPerson is the email of the person a file spanning sources links its events by (labels.person), or "".
func storyPerson(g *fileGen) string {
	for _, i := range g.cp.Person {
		if p := g.personOf(i); p != nil {
			return p.Email()
		}
	}
	return ""
}

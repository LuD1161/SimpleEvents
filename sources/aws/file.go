package aws

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Scenario files rendered into CloudTrail records. A checked file (sdk.ScenarioFile) becomes an sdk.Scenario on
// the place-first contract: Plan draws every time from the incident's own stream, binds the file's entities to
// world subjects and holds the keys it touches on the run's credential plan; Gen renders each event through the
// same record builders the Go scenarios use, so a file's records, labels and timeline truth have their shape.

// fileKinds maps an entity type of the AWS schema to the world's resource kind it binds to.
var fileKinds = map[string]string{
	"aws.s3.bucket": "aws_s3_bucket", "aws.iam.role": "aws_iam_role", "aws.cloudtrail.trail": "aws_cloudtrail",
	"aws.ec2.security_group": "aws_security_group", "aws.ec2.instance": "aws_instance", "aws.ssm.parameter": "aws_ssm_parameter",
	"aws.lambda.function": "aws_lambda_function", "aws.kms.key": "aws_kms_key", "aws.secretsmanager.secret": "aws_secretsmanager_secret",
	"aws.iam.policy": "aws_iam_policy", "aws.iam.policy_version": "aws_iam_policy_version", "aws.s3.object": "aws_s3_object",
	"aws.states.state_machine": "aws_states_state_machine",
}

// fileHosts maps a service of the AWS schema to its CloudTrail event source.
var fileHosts = map[string]string{
	"iam": "iam.amazonaws.com", "s3": "s3.amazonaws.com", "sts": "sts.amazonaws.com", "ec2": "ec2.amazonaws.com",
	"ssm": "ssm.amazonaws.com", "kms": "kms.amazonaws.com", "secretsmanager": "secretsmanager.amazonaws.com",
	"cloudtrail": "cloudtrail.amazonaws.com", "lambda": "lambda.amazonaws.com", "logs": "logs.amazonaws.com",
	"signin": "signin.amazonaws.com", "states": "states.amazonaws.com",
}

// fileParamKeys names the request parameter a resource of each type goes in.
var fileParamKeys = map[string]string{
	"aws.s3.bucket": "bucketName", "aws.iam.role": "roleName", "aws.iam.user": "userName", "aws.cloudtrail.trail": "name",
	"aws.ec2.security_group": "groupId", "aws.ec2.instance": "instanceId", "aws.ssm.parameter": "name",
	"aws.lambda.function": "functionName", "aws.kms.key": "keyId", "aws.secretsmanager.secret": "secretId",
	"aws.iam.policy": "policyArn", "aws.s3.object": "key", "aws.states.state_machine": "stateMachineArn",
}

// fileRead finds the read call of the baseline table a catalog id such as AwsApiCall/ListBuckets names.
func fileRead(catalog string) (read, bool) {
	name := strings.TrimPrefix(catalog, "AwsApiCall/")
	for _, r := range reads {
		if r.name == name {
			return r, true
		}
	}
	return read{}, false
}

// fileCall is the event source and event name of an action.
func fileCall(e sdk.FileEvent) (source, name string, ok bool) {
	parts := strings.Split(e.Action, ".")
	if len(parts) != 3 || parts[0] != "aws" {
		return "", "", false
	}
	source, ok = fileHosts[parts[1]]
	name = parts[2]
	if cs, captured := capturedAction(e.Action); captured {
		return cs.spec.Source, firstNonEmpty(cs.step.Name, cs.step.Op), true
	}
	if _, n, found := strings.Cut(e.Catalog, "/"); found {
		name = n
	}
	return source, name, ok
}

// FileStats counts what one scenario file rendered in a run. Each incident adds to it once, after its Gen, so the
// counting stays off the per-event path.
type FileStats struct {
	Incidents atomic.Int64 // incidents generated
	Records   atomic.Int64 // events written as records
	NoEvents  atomic.Int64 // events that left no record (dead credential, stopped trail)
	GenNanos  atomic.Int64 // time spent in Gen
}

// Reset zeroes the counters, for a run that generated its incidents before (a dry fit of the plan).
func (s *FileStats) Reset() {
	s.Incidents.Store(0)
	s.Records.Store(0)
	s.NoEvents.Store(0)
	s.GenNanos.Store(0)
}

// FileScenario turns a compiled scenario file into a scenario. It fails when the file uses an action no source
// renders from a file. A file whose events span sources is one incident across them, like a Go story.
func FileScenario(cp *sdk.ScenarioFile) (sdk.Scenario, *FileStats, error) {
	var missing []string
	for _, e := range cp.Events {
		if strings.HasPrefix(e.Action, "core.") {
			continue
		}
		if !fileRenders(e) {
			missing = append(missing, e.Action)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return sdk.Scenario{}, nil, fmt.Errorf("scenario file %s: no renderer yet for %s", cp.Name, strings.Join(slices.Compact(missing), ", "))
	}
	span := cp.MaxSpan
	st := &FileStats{}
	return sdk.Scenario{
		Name: cp.Name, Source: fileSource(cp), Summary: cp.Summary, Detections: cp.Detections, Attack: cp.Attack, Stratus: cp.Stratus,
		Class: cp.Class, Anchors: cp.Anchors, MaxSpan: func(*sdk.World) float64 { return span }, MinScale: cp.MinScale,
		Plan: func(p *sdk.Planner, sl sdk.Slot) (sdk.Handles, error) { return planFile(cp, p, sl) },
		Gen: func(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
			t := time.Now()
			fp := h.(*filePlan)
			out := genFile(fp.inc, c, sl, fp)
			var dead int64
			for i := range out {
				if out[i].NoEvent {
					dead++
				}
			}
			st.Incidents.Add(1)
			st.Records.Add(int64(len(out)) - dead)
			st.NoEvents.Add(dead)
			st.GenNanos.Add(int64(time.Since(t)))
			return out
		},
	}, st, nil
}

// fileEnt is what Plan bound one entity to.
type fileEnt struct {
	person  sdk.Person
	user    sdk.IamUser
	account string
	key     sdk.KeyRef
	hasKey  bool
	res     *sdk.Resource
	ip      string // a caller's address
	// outside AWS
	name      string // a group's, app's, team's, repository's or branch's name
	repo      string // a created pull request's repository
	hasPerson bool   // person is the person behind an identity, an Okta session or a token
	made      bool   // the file created this account: no world person is behind it
}

// filePlan is what a file's Plan secured: the incident's resolved file (its variables, picks, counts and
// conditions drawn), every time node in epoch seconds, and each entity's subject.
type filePlan struct {
	inc   *sdk.ScenarioFile
	times []float64
	ents  []fileEnt
	owned map[int]bool // Okta users whose deactivation the incident owns already
}

// fileAccount maps a bind's account name to the world's account id.
func fileAccount(c *sdk.Ctx, name string) string {
	if name == "staging" {
		return staging(c)
	}
	return prod(c)
}

// fileName fills a name template: {hex:N} becomes N hexadecimal digits from the incident's stream.
func fileName(c *sdk.Ctx, t string) string {
	for {
		i := strings.Index(t, "{hex:")
		if i < 0 {
			return t
		}
		j := strings.Index(t[i:], "}")
		if j < 0 {
			return t
		}
		n, _ := strconv.Atoi(t[i+5 : i+j])
		t = t[:i] + c.Hex(max(n, 1)) + t[i+j+1:]
	}
}

// fileARN is the ARN of a resource of type typ named name in account and region. Global types (S3 buckets,
// IAM roles and policies) carry no region in their ARN; every other type does, as the world's own ARNs do.
func fileARN(typ, account, region, name string) string {
	switch typ {
	case "aws.s3.bucket":
		return "arn:aws:s3:::" + name
	case "aws.iam.role":
		return "arn:aws:iam::" + account + ":role/" + name
	case "aws.iam.policy":
		return "arn:aws:iam::" + account + ":policy/" + name
	case "aws.cloudtrail.trail":
		return "arn:aws:cloudtrail:" + region + ":" + account + ":trail/" + name
	case "aws.lambda.function":
		return "arn:aws:lambda:" + region + ":" + account + ":function:" + name
	case "aws.states.state_machine":
		return "arn:aws:states:" + region + ":" + account + ":stateMachine:" + name
	}
	return "arn:aws:" + strings.Split(typ, ".")[1] + ":" + region + ":" + account + ":" + name
}

// fileDefaultRegion is the region of a resource a scenario file creates or binds without naming a region.
const fileDefaultRegion = "us-east-1"

func planFile(file *sdk.ScenarioFile, p *sdk.Planner, sl sdk.Slot) (*filePlan, error) {
	c := p.C
	// every draw of the file comes from the incident's own stream, so it never moves the run's main stream
	cp, err := file.Resolve(rand.New(rand.NewPCG(c.RNG.Uint64(), c.RNG.Uint64())))
	if err != nil {
		return nil, fmt.Errorf("scenario file %s: %w", file.Name, err)
	}
	// The evidence rule: an outcome no capture confirms renders only when the configuration allows it.
	if !c.World.Identities.LifecycleSettings().AllowUnverifiedOutcomes {
		for _, e := range cp.Events {
			if e.Assumed {
				return nil, fmt.Errorf("scenario file %s: event %q relies on an unverified (Assumed) outcome; set identities.lifecycle.allow_unverified_outcomes to render it", file.Name, e.ID)
			}
		}
	}
	h := &filePlan{inc: cp, times: make([]float64, len(cp.Times)), ents: make([]fileEnt, len(cp.Entities)), owned: map[int]bool{}}
	for i, t := range cp.Times {
		base := sl.At
		for j, a := range t.Anchors {
			if j == 0 || h.times[a] > base {
				base = h.times[a]
			}
		}
		d := float64(t.Lo) + c.Float()*float64(t.Hi-t.Lo)
		h.times[i] = base + (time.Duration(d)*time.Microsecond).Seconds()*sl.Scale
	}
	// the first time each entity is touched, for claims
	first, last := map[int]float64{}, map[int]float64{}
	touch := func(ent int, ts float64) {
		if f, ok := first[ent]; ent >= 0 && (!ok || ts < f) {
			first[ent] = ts
		}
		if ent >= 0 {
			last[ent] = max(last[ent], ts)
		}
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
	// a person a user's bind names as owner is bound through the user: the user first, then its owner
	ownerOf := map[int]bool{}
	for _, e := range cp.Entities {
		if o, ok := e.BindRefs["owner"]; ok && e.Type == "aws.iam.user" {
			ownerOf[o] = true
		}
	}
	for i, e := range cp.Entities {
		acct := fileAccount(c, e.Bind["account"])
		switch {
		case ownerOf[i]:
			continue
		case e.Type == "caller":
			prefix, _ := c.World.ByName(cmpOr(e.Keys["network"], "servers"))
			h.ents[i].ip = c.IPIn(prefix)
		case !e.Bound:
			continue
		case e.Type == "person":
			var pool []sdk.Person
			for _, q := range filePeople(c, e) {
				if e.Shared || !used["person/"+q.Handle] {
					pool = append(pool, q)
				}
			}
			if len(pool) == 0 {
				return nil, sdk.ErrNoSubject
			}
			h.ents[i].person = sdk.Pick(c, pool)
			used["person/"+h.ents[i].person.Handle] = true
		case e.Type == "aws.iam.user":
			if err := bindFileUser(cp, p, h, i, first, last, used); err != nil {
				return nil, err
			}
		case e.Type == "aws.iam.root":
			h.ents[i].account = acct
		case e.Type == "aws.iam.access_key":
		case !strings.HasPrefix(e.Type, "aws."):
			planOther(c, cp, h, i)
		default:
			h.ents[i].account = acct
			kind := fileKinds[e.Type]
			q := sdk.Query{Account: acct, Region: e.Bind["region"]}
			if m, ok := e.Bind["managed"]; ok {
				q.Managed = sdk.Managed(m == "true")
			}
			var pool []sdk.Resource
			for _, r := range c.World.Res(kind, q) {
				if e.Shared || !used[kind+"/"+r.Name] {
					pool = append(pool, r)
				}
			}
			var r sdk.Resource
			if len(pool) > 0 {
				r = sdk.Pick(c, pool)
			} else {
				// a type the world does not model yet: a synthetic subject of its own, in the bound region
				region := cmpOr(e.Bind["region"], fileDefaultRegion)
				name := cmpOr(e.Bind["name"], strings.ReplaceAll(e.Name, "_", "-")+"-"+c.Hex(6))
				r = sdk.Resource{Kind: kind, Name: name, ARN: fileARN(e.Type, acct, region, name), Region: region, Account: acct}
			}
			used[kind+"/"+r.Name] = true
			h.ents[i].res = &r
		}
	}
	// bound keys take their user's claimed key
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
	if err := planIdentities(cp, p, h, used); err != nil {
		return nil, err
	}
	// the file's own changes to bound keys go on the credential plan, so baseline traffic sees them
	for _, e := range cp.Events {
		k := fileEntOf(e, "key")
		if k < 0 || !cp.Entities[k].Bound || e.Result != "" && e.Result != "success" {
			continue
		}
		ts := h.times[e.At]
		switch {
		case e.Action == "aws.iam.UpdateAccessKey" && fileValue(e, "status") == KeyInactive:
			if !p.Revoke(h.ents[k].key, ts) {
				return nil, sdk.ErrNoSubject
			}
		case e.Action == "aws.iam.DeleteAccessKey":
			if !p.Delete(h.ents[k].key, ts) {
				return nil, sdk.ErrNoSubject
			}
		}
	}
	return h, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// bindFileUser binds IAM user entity i: a user (not the one baseline scripts call as) in the bind's account whose
// one key the incident can claim from its first touch on.
func bindFileUser(cp *sdk.ScenarioFile, p *sdk.Planner, h *filePlan, i int, first, last map[int]float64, used map[string]bool) error {
	c := p.C
	e := cp.Entities[i]
	acct := fileAccount(c, e.Bind["account"])
	from, ok := first[i]
	until := last[i]
	for j, k := range cp.Entities {
		if u, isKey := k.BindRefs["user"]; isKey && u == i {
			if f, touched := first[j]; touched && (!ok || f < from) {
				from, ok = f, true
			}
			until = max(until, last[j])
		}
	}
	if !ok {
		from = p.C.Start
	}
	until = max(until, from)
	// A file that never disables or deletes the user's key only needs the key active for the incident's span: the
	// user is bound for that span, and other incidents may use it before and after. A file that does change the key
	// claims the user from its first touch on, so the baseline plans no change of it after; the user baseline
	// scripts call as cannot be claimed, since the scripts keep using its key.
	touches := fileTouchesKey(cp, i)
	owned := c.World.OwnedIamUser().Name
	users := slices.DeleteFunc(slices.Clone(c.World.IamUsers), func(u sdk.IamUser) bool { return used["user/"+u.Name] })
	switch e.Bind["owner_tag"] {
	case "present":
		users = slices.DeleteFunc(users, func(u sdk.IamUser) bool { return u.Owner == "" })
	case "absent":
		users = slices.DeleteFunc(users, func(u sdk.IamUser) bool { return u.Owner != "" })
	}
	owner, hasOwner := e.BindRefs["owner"]
	for _, u := range shuffled(c, users) {
		var person sdk.Person
		if hasOwner {
			ok := false
			o := cp.Entities[owner]
			for _, q := range filePeople(c, o) {
				if q.Email() == u.Owner && (o.Shared || !used["person/"+q.Handle]) {
					person, ok = q, true
					break
				}
			}
			if !ok {
				continue
			}
		}
		var ref sdk.KeyRef
		claim := func() bool {
			switch {
			case !touches:
				ref, ok = p.Bind(planned(p, u, acct), from, until)
			case u.Name == owned:
				return false
			default:
				ref, ok = p.Claim(planned(p, u, acct), from)
			}
			return ok
		}
		// An owner whose account the file ends (an Okta deactivation) leaves through the incident, as in the offboarding story: the
		// baseline then plans no cleanup of the key, which stays active for the file to use.
		if ou, at, r, leaves := fileLeaves(cp, h, owner); hasOwner && leaves && person.Offboarded {
			if r.OwnLeave(p, person, at, claim) != nil {
				continue
			}
			h.owned[ou] = true
		} else if !claim() {
			continue
		}
		used["user/"+u.Name] = true
		h.ents[i] = fileEnt{user: u, account: acct, key: ref, hasKey: true}
		if hasOwner {
			used["person/"+person.Handle] = true
			h.ents[owner].person = person
		}
		return nil
	}
	return sdk.ErrNoSubject
}

// filePeople are the world people a person entity's bind fits: active people unless it asks for one who left,
// and of its team when it names one.
func filePeople(c *sdk.Ctx, e sdk.FileEntity) []sdk.Person {
	pool := c.World.ActivePeople
	if e.Bind["active"] == "false" || e.Bind["left"] == "true" || e.Bind["left_ago"] != "" {
		pool = nil
		for _, q := range c.World.People {
			if q.Offboarded {
				pool = append(pool, q)
			}
		}
	}
	var out []sdk.Person
	for _, q := range pool {
		if e.Bind["team"] == "" || q.Team == e.Bind["team"] {
			out = append(out, q)
		}
	}
	return out
}

// fileTouchesKey reports whether the file disables or deletes a key of user entity u.
func fileTouchesKey(cp *sdk.ScenarioFile, u int) bool {
	for _, e := range cp.Events {
		if e.Action != "aws.iam.UpdateAccessKey" && e.Action != "aws.iam.DeleteAccessKey" {
			continue
		}
		if k := fileEntOf(e, "key"); k >= 0 && cp.Entities[k].BindRefs["user"] == u {
			if _, ok := cp.Entities[k].BindRefs["user"]; ok {
				return true
			}
		}
	}
	return false
}

func fileEntOf(e sdk.FileEvent, key string) int {
	for _, f := range e.Fields {
		if f.Key == key {
			return f.Ent
		}
	}
	return -1
}

func fileValue(e sdk.FileEvent, key string) string {
	for _, f := range e.Fields {
		if f.Key == key {
			return f.Value
		}
	}
	return ""
}

// fileGen is the state of one incident's rendering.
type fileGen struct {
	cp       *sdk.ScenarioFile
	c        *sdk.Ctx
	sl       sdk.Slot
	ents     []fileEnt
	keyIDs   map[int]string
	fileKeys map[string]bool // access keys this file created, by id
	actors   map[int]*Actor
	ips      map[int]string
	stopped  map[string]bool // accounts whose trail the file has stopped or deleted
	// lives names the lifetime of each IAM user the file creates (by ARN): its CreateUser starts it, so later
	// changes of the user belong to that lifetime, not to one that began before the window.
	lives map[string]string
	// entLives names the current lifetime of each entity (by index) a create with a change effect started, and
	// creates counts those creates, so a create after a delete starts a new lifetime.
	entLives map[int]string
	creates  map[int]int
}

// change is the truth row of a successful event whose action declares a change effect in the schema: the entity
// the effect names, in the lifetime this file's create started, else one that began before the window. Nil when
// the entity has no ARN the renderer knows.
func (g *fileGen) change(e sdk.FileEvent, a *Actor, sourceAction string) []sdk.Change {
	eff := e.Change
	x, typ := g.ents[eff.Ent], g.cp.Entities[eff.Ent]
	var arn string
	switch {
	case x.res != nil:
		arn = x.res.ARN
	case typ.Type == "aws.iam.user" && x.user.Name != "":
		arn = userARN(x.account, x.user.Name)
	default:
		return nil
	}
	life, ok := g.entLives[eff.Ent]
	switch {
	case eff.Action == "create":
		g.creates[eff.Ent]++
		life = fmt.Sprintf("file-%s-%d", typ.Name, g.creates[eff.Ent])
		g.entLives[eff.Ent] = life
	case !ok:
		life, ok = g.lives[arn]
		if !ok {
			life = sdk.LifetimePreWindow
		}
	}
	// no cause: like a change story's rows, the row is the incident's own change, not a planned credential change
	ch := sdk.Change{Subject: arn, Entity: "aws:" + arn, Action: eff.Action, SourceAction: sourceAction, ActorRaw: actorRaw(a),
		Lifetime: life}
	if eff.Path != "" {
		ch.Paths = []sdk.ChangePath{{Path: eff.Path, Known: true, Op: eff.Op}}
	}
	// a person actor links to the person; the truth keeps the link only when the record carries the evidence
	if e.Actor >= 0 && g.cp.Entities[e.Actor].Type == "person" && g.ents[e.Actor].person.Handle != "" {
		ch.ActorEntity = sdk.PersonKey(g.ents[e.Actor].person.Email())
	}
	return []sdk.Change{ch}
}

// keyLifetime is the lifetime token of key entity k with id: a key the file created is named by its id, a
// planned key by the plan's window, and any other key began before the window.
func (g *fileGen) keyLifetime(k int, id string) string {
	if g.ents[k].hasKey {
		return keyLifetime(g.c.Lifecycle, g.c.Lifecycle.View.Key(g.ents[k].key))
	}
	if g.fileKeys[id] {
		return sdk.LifetimeByID + id
	}
	return sdk.LifetimePreWindow
}

func (g *fileGen) keyID(k int) string {
	if id, ok := g.keyIDs[k]; ok {
		return id
	}
	id := "AKIAEXAMPLE" + g.c.B32(9)
	if g.ents[k].hasKey {
		id = g.c.Lifecycle.View.Ext(g.c.Lifecycle.View.Key(g.ents[k].key))
	}
	g.keyIDs[k] = id
	return id
}

// account is the account an event runs in: its first resource's, else its actor's, else prod.
func (g *fileGen) account(e sdk.FileEvent) string {
	for _, f := range e.Fields {
		if f.Ent >= 0 && g.ents[f.Ent].account != "" {
			return g.ents[f.Ent].account
		}
	}
	if e.Actor >= 0 && g.ents[e.Actor].account != "" {
		return g.ents[e.Actor].account
	}
	return prod(g.c)
}

func (g *fileGen) ip(e sdk.FileEvent, fallback string) string {
	if e.Caller >= 0 && g.ents[e.Caller].ip != "" {
		return g.ents[e.Caller].ip
	}
	return fallback
}

// actor is who signs event e.
func (g *fileGen) actor(e sdk.FileEvent, acct string) *Actor {
	c := g.c
	if e.Actor < 0 {
		return platform(c, acct)
	}
	x := g.cp.Entities[e.Actor]
	switch x.Type {
	case "person":
		a, ok := g.actors[e.Actor]
		if !ok {
			a = SSO(c, g.ents[e.Actor].person, acct, "AdministratorAccess", true)
			g.actors[e.Actor] = a
		}
		if e.Caller >= 0 {
			cl := *a
			cl.IP = g.ip(e, a.IP)
			return &cl
		}
		return a
	case "aws.iam.root":
		a := root(c, cmpOr(g.ents[e.Actor].account, acct))
		a.IP = g.ip(e, a.IP)
		return a
	case "aws.iam.user":
		u := g.ents[e.Actor]
		ip, ok := g.ips[e.Caller]
		if !ok {
			ip = g.ip(e, c.IPIn(c.World.Net.Servers))
			g.ips[e.Caller] = ip
		}
		cred := e.Credential
		if cred < 0 {
			for j, k := range g.cp.Entities {
				if k.BindRefs["user"] == e.Actor && k.Type == "aws.iam.access_key" {
					cred = j
					break
				}
			}
		}
		id := ""
		if cred >= 0 {
			id = g.keyID(cred)
		}
		return iamUserActor(u.user, cmpOr(u.account, acct), id, ip, userID(c, u.user.Name))
	}
	// a session: the actor its minting event made
	if a, ok := g.actors[e.Actor]; ok {
		if e.Caller >= 0 {
			cl := *a
			cl.IP = g.ip(e, a.IP)
			return &cl
		}
		return a
	}
	return platform(c, acct)
}

// params are the request parameters of a generic call: each entity field as the parameter its type names, and
// each value field under its own key.
func (g *fileGen) params(e sdk.FileEvent) map[string]any {
	p := map[string]any{}
	for _, f := range e.Fields {
		if f.Ent >= 0 {
			x := g.cp.Entities[f.Ent]
			k, ok := fileParamKeys[x.Type]
			if !ok {
				continue
			}
			switch {
			case g.ents[f.Ent].res != nil:
				v := g.ents[f.Ent].res.Name
				if x.Type == "aws.cloudtrail.trail" || x.Type == "aws.iam.policy" || x.Type == "aws.states.state_machine" {
					v = g.ents[f.Ent].res.ARN
				}
				p[k] = v
			case x.Type == "aws.iam.user":
				p[k] = g.ents[f.Ent].user.Name
			}
			continue
		}
		switch f.Key {
		case "policy_arn":
			p["policyArn"] = "arn:aws:iam::aws:policy/" + f.Value
		case "region", "duration", "session_name":
		default:
			p[camel(f.Key)] = fileName(g.c, f.Value)
		}
	}
	return p
}

func camel(s string) string {
	parts := strings.Split(s, "_")
	for i := 1; i < len(parts); i++ {
		if parts[i] != "" {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "")
}

// created makes the subject of every entity e creates, before it is rendered.
func (g *fileGen) created(e sdk.FileEvent, acct string) {
	for _, f := range e.Fields {
		if f.Ent < 0 || !g.cp.Entities[f.Ent].Created || g.ents[f.Ent].res != nil {
			continue
		}
		x := g.cp.Entities[f.Ent]
		kind, ok := fileKinds[x.Type]
		if !ok {
			continue
		}
		name := fileName(g.c, cmpOr(x.NameT, strings.ReplaceAll(x.Name, "_", "-")+"-{hex:6}"))
		region := cmpOr(x.Bind["region"], fileDefaultRegion)
		g.ents[f.Ent].res = &sdk.Resource{Kind: kind, Name: name, ARN: fileARN(x.Type, acct, region, name), Region: region, Account: acct}
		g.ents[f.Ent].account = acct
	}
}

func (g *fileGen) res(e sdk.FileEvent) *sdk.Resource {
	for _, f := range e.Fields {
		if f.Ent >= 0 && g.ents[f.Ent].res != nil {
			return g.ents[f.Ent].res
		}
	}
	return nil
}

// render builds event e at ts.
func (g *fileGen) render(e sdk.FileEvent, ts float64) sdk.Ev {
	c, inc := g.c, g.sl.Incident
	acct := g.account(e)
	g.created(e, acct)
	a := g.actor(e, acct)
	source, name, _ := fileCall(e)
	k := Call{Source: source, Name: name, Region: fileDefaultRegion, Account: acct, Res: g.res(e), Params: g.params(e)}
	if res := k.Res; res != nil && res.Region != "" && !fileGlobalSource(source) {
		k.Region = res.Region
	}
	var changes []sdk.Change
	switch e.Action {
	case "aws.iam.CreateAccessKey":
		u, kk := fileEntOf(e, "user"), fileEntOf(e, "key")
		user := g.ents[u]
		g.ents[kk] = fileEnt{user: user.user, account: user.account}
		resp := createAccessKeyResponse(c, ts, user.user.Name)
		id, _ := resp["accessKey"].(map[string]any)["accessKeyId"].(string)
		g.keyIDs[kk] = id
		g.fileKeys[id] = true
		k = iamCall(user.account, "CreateAccessKey", map[string]any{"userName": user.user.Name})
		k.Response = resp
		changes = keyChange(a, user.account, user.user.Name, id, "CreateAccessKey", "", sdk.LifetimeByID+id, inc)
	case "aws.iam.UpdateAccessKey":
		kk := fileEntOf(e, "key")
		key, id, status := g.ents[kk], g.keyID(fileEntOf(e, "key")), fileValue(e, "status")
		k = UpdateAccessKeyCall(key.account, key.user.Name, id, status)
		changes = keyChange(a, key.account, key.user.Name, id, "UpdateAccessKey", status, g.keyLifetime(kk, id), inc)
	case "aws.iam.DeleteAccessKey":
		kk := fileEntOf(e, "key")
		key, id := g.ents[kk], g.keyID(kk)
		k = DeleteAccessKeyCall(key.account, key.user.Name, id)
		changes = keyChange(a, key.account, key.user.Name, id, "DeleteAccessKey", "", g.keyLifetime(kk, id), inc)
	case "aws.iam.CreateUser":
		u := fileEntOf(e, "user")
		name := fileName(c, cmpOr(g.cp.Entities[u].NameT, "temp-{hex:6}"))
		g.ents[u] = fileEnt{user: sdk.IamUser{Name: name}, account: acct}
		k.Params, k.Response = map[string]any{"userName": name}, createUserResponse(c, ts, acct, name, nil)
		// the user's lifetime starts here: a create row, and the user's later rows belong to it
		arn := userARN(acct, name)
		life := "file-user-" + name
		g.lives[arn] = life
		changes = []sdk.Change{{Subject: arn, Entity: "aws:" + arn, Action: "create", SourceAction: "CreateUser", ActorRaw: actorRaw(a),
			Lifetime: life, Cause: inc}}
	case "aws.sts.AssumeRoleWithWebIdentity":
		role := g.ents[fileEntOf(e, "role")].res
		repo := sdk.CIRepo{Repo: fileValue(e, "repo"), Ref: "refs/heads/main"}
		seconds := time.Hour.Seconds()
		if d, err := time.ParseDuration(fileValue(e, "duration")); err == nil && d > 0 {
			seconds = d.Seconds()
		}
		session := fileName(c, fileValue(e, "session_name"))
		rec, actor := webIdentitySession(c, ts, role.Account, role.Name, repo, seconds, session)
		if s := fileEntOf(e, "session"); s >= 0 {
			g.actors[s] = actor
			g.ents[s].account = role.Account
		}
		lab := sdk.NewLabel(rec["eventID"].(string), Kind, sdk.LabelOpts{
			Scenario: g.cp.Name, Incident: inc, Attribution: actor.Attribution, CI: true, Detections: e.Detections,
		})
		return sdk.Ev{TS: ts, Source: Kind, Record: rec, Label: lab, Account: role.Account, Region: "us-east-1"}
	case "aws.sts.AssumeRoleWithSAML":
		role := g.ents[fileEntOf(e, "role")].res
		email := a.Attribution.Value
		sess := cmpOr(fileName(c, fileValue(e, "session_name")), email)
		sess = cmpOr(sess, "session-"+c.Hex(6))
		seconds := time.Hour.Seconds()
		if d, err := time.ParseDuration(fileValue(e, "duration")); err == nil && d > 0 {
			seconds = d.Seconds()
		}
		rec, actor := samlSession(c, ts, role.Account, role.Name, email, sess, seconds, a.IP)
		if s := fileEntOf(e, "session"); s >= 0 {
			g.actors[s] = actor
			g.ents[s].account = role.Account
			// a later action by this session starts from the assumed role, not the person's sign-in
		}
		lab := sdk.NewLabel(rec["eventID"].(string), Kind, sdk.LabelOpts{
			Scenario: g.cp.Name, Incident: inc, Attribution: actor.Attribution, Detections: e.Detections,
		})
		return sdk.Ev{TS: ts, Source: Kind, Record: rec, Label: lab, Account: role.Account, Region: "us-east-1"}
	case "aws.sts.AssumeRole":
		role := g.ents[fileEntOf(e, "role")].res
		sess := cmpOr(fileName(c, fileValue(e, "session_name")), a.Attribution.Value)
		sess = cmpOr(sess, "session-"+c.Hex(6))
		ev, actor := assumeRole(c, ts, a, role.Account, role.Name, sess, a.Attribution, scn{g.cp.Name, inc})
		if s := fileEntOf(e, "session"); s >= 0 {
			g.actors[s] = actor
			g.ents[s].account = role.Account
		}
		ev.Label.Detections = append(ev.Label.Detections, e.Detections...)
		return ev
	case "aws.sts.GetSessionToken", "aws.sts.GetFederationToken", "aws.signin.ConsoleLogin":
		if s := fileEntOf(e, "session"); s >= 0 {
			g.actors[s] = a
			g.ents[s].account = acct
		}
		if e.Action == "aws.signin.ConsoleLogin" {
			return consoleLogin(c, ts, a, acct, g.cp.Name, inc, e.Detections...)
		}
		k.Response = map[string]any{"credentials": sessionCreds(c, ts, key(c, true))}
	case "aws.s3.PutBucketAcl":
		b := k.Res
		if fileValue(e, "acl") == "public_read" {
			k.Params = publicReadACL(acct, b.Name)
		} else {
			k.Params = map[string]any{"bucketName": b.Name, "Host": b.Name + ".s3.amazonaws.com", "acl": ""}
		}
	case "aws.s3.PutBucketPolicy":
		b := k.Res
		principal := any("*")
		if fileValue(e, "policy") != "public_read" {
			principal = map[string]any{"AWS": "arn:aws:iam::" + acct + ":root"}
		}
		policy := map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{
			"Effect": "Allow", "Principal": principal, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::" + b.Name + "/*"}}}
		k.Params = map[string]any{"bucketName": b.Name, "Host": b.Name + ".s3.amazonaws.com", "bucketPolicy": policy, "policy": ""}
	case "aws.s3.DeleteBucketPublicAccessBlock":
		b := k.Res
		k.Params = map[string]any{"bucketName": b.Name, "Host": b.Name + ".s3.amazonaws.com", "publicAccessBlock": ""}
	case "aws.s3.PutBucketPublicAccessBlock":
		b := k.Res
		k.Params = map[string]any{"bucketName": b.Name, "Host": b.Name + ".s3.amazonaws.com",
			"PublicAccessBlockConfiguration": map[string]any{"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}}
	case "aws.s3.PutBucketVersioning":
		b := k.Res
		k.Params = map[string]any{"bucketName": b.Name, "VersioningConfiguration": map[string]any{"Status": fileValue(e, "status")}}
	case "aws.s3.PutBucketLifecycle":
		b := k.Res
		days, _ := strconv.Atoi(cmpOr(fileValue(e, "expire_days"), "30"))
		if days < 1 {
			days = 30
		}
		k.Params = map[string]any{"bucketName": b.Name, "Host": b.Name + ".s3.amazonaws.com",
			"lifecycle": "", "LifecycleConfiguration": map[string]any{"xmlns": "http://s3.amazonaws.com/doc/2006-03-01/",
				"Rule": map[string]any{"ID": "archive-old-objects", "Status": "Enabled", "Filter": map[string]any{"Prefix": ""},
					"Transition": map[string]any{"StorageClass": "GLACIER", "Days": days}}}}
	case "aws.s3.PutBucketTagging":
		// CloudTrail logs the tag set as S3's Tagging document, the shape the Go stories write, never a flat string
		b := k.Res
		k.Params = map[string]any{"bucketName": b.Name, "Host": b.Name + ".s3.amazonaws.com", "tagging": "",
			"Tagging": map[string]any{"xmlns": "http://s3.amazonaws.com/doc/2006-03-01/", "TagSet": map[string]any{"Tag": fileTags(c, fileValue(e, "tags"))}}}
	case "aws.s3.CreateBucket", "aws.s3.DeleteBucket":
		b := k.Res
		k.Params = map[string]any{"bucketName": b.Name, "Host": b.Name + ".s3.amazonaws.com"}
	case "aws.ec2.AuthorizeSecurityGroupIngress", "aws.ec2.RevokeSecurityGroupIngress":
		sg := k.Res
		port, _ := strconv.Atoi(cmpOr(fileValue(e, "port"), "22"))
		cidr := cmpOr(fileValue(e, "cidr"), "0.0.0.0/0")
		k.Region = sg.Region
		perm := map[string]any{"items": []any{map[string]any{"ipProtocol": "tcp", "fromPort": port, "toPort": port,
			"ipRanges": map[string]any{"items": []any{map[string]any{"cidrIp": cidr}}}}}}
		k.Params = map[string]any{"groupId": sg.Name, "ipPermissions": perm}
		k.Response = map[string]any{"_return": true}
		if e.Action == "aws.ec2.AuthorizeSecurityGroupIngress" {
			k.Response = authorizeIngressResponse(c, acct, sg.Name, port, cidr, "")
		}
	case "aws.iam.PutRolePolicy":
		role := k.Res
		tmpl := cmpOr(fileValue(e, "policy"), "admin")
		name := cmpOr(fileValue(e, "policy_name"), "inline-"+tmpl)
		k.Params = map[string]any{"roleName": role.Name, "policyName": name, "policyDocument": fileIAMPolicyDoc(tmpl)}
	case "aws.iam.AttachRolePolicy", "aws.iam.DetachRolePolicy":
		if _, ok := k.Params["policyArn"]; !ok {
			if tmpl := fileValue(e, "policy"); tmpl != "" {
				k.Params["policyArn"] = fileIAMManagedPolicyARN(tmpl)
			}
		}
	case "aws.ec2.RunInstances":
		image := "ami-" + c.Hex(17)
		itype := cmpOr(fileValue(e, "instance_type"), "m7g.large")
		k.Params = map[string]any{"instancesSet": map[string]any{"items": []any{map[string]any{"imageId": image, "minCount": 1, "maxCount": 1}}},
			"instanceType": itype, "subnetId": "subnet-" + c.Hex(17)}
	case "aws.ec2.ModifyInstanceAttribute":
		inst := k.Res
		itype := cmpOr(fileValue(e, "instance_type"), "m7g.large")
		k.Params = map[string]any{"instanceId": inst.Name, "instanceType": map[string]any{"value": itype}}
	case "aws.ec2.CreateTags":
		var resources []any
		for _, key := range []string{"instance", "group"} {
			if i := fileEntOf(e, key); i >= 0 && g.ents[i].res != nil {
				resources = append(resources, map[string]any{"resourceId": g.ents[i].res.Name})
			}
		}
		var tags []any
		for _, t := range strings.Split(cmpOr(fileValue(e, "tags"), "owner=platform"), ",") {
			k, v, ok := strings.Cut(strings.TrimSpace(t), "=")
			if k = strings.TrimSpace(k); k == "" {
				continue
			}
			if !ok {
				v = "platform"
			}
			tags = append(tags, map[string]any{"key": k, "value": strings.TrimSpace(v)})
		}
		if len(tags) == 0 {
			tags = append(tags, map[string]any{"key": "owner", "value": "platform"})
		}
		k.Params = map[string]any{"resourcesSet": map[string]any{"items": resources}, "tagSet": map[string]any{"items": tags}}
		k.Response = map[string]any{"_return": true}
	case "aws.ssm.PutParameter":
		prm := k.Res
		k.Params = map[string]any{"name": prm.Name, "type": "SecureString", "overwrite": true}
		k.Response = map[string]any{"version": 2, "tier": "Standard"}
	case "aws.lambda.UpdateFunctionCode":
		fn := k.Res
		k.Params = map[string]any{"functionName": fn.Name, "s3Bucket": artifactBucket(c, acct), "s3Key": fn.Name + "/" + c.Hex(12) + ".zip", "publish": true}
	case "aws.cloudtrail.CreateTrail":
		tr := k.Res
		k.Params = map[string]any{"name": tr.Name, "s3BucketName": artifactBucket(c, acct), "isMultiRegionTrail": true, "includeGlobalServiceEvents": true}
		k.Response = map[string]any{"trailARN": tr.ARN}
	case "aws.states.StartExecution":
		if m := k.Res; m != nil {
			qname := cmpOr(fileName(c, fileValue(e, "name")), c.Hex(8))
			arn := m.ARN
			if fileValue(e, "qualifier") != "" {
				arn += ":" + fileValue(e, "qualifier")
			}
			k.Region = m.Region
			k.Params = map[string]any{"stateMachineArn": arn, "name": qname,
				"input": cmpOr(fileName(c, fileValue(e, "input")), fmt.Sprintf(`{"batch": "%s"}`, c.Hex(8)))}
			execArn := "arn:aws:states:" + m.Region + ":" + acct + ":execution:" + m.Name + ":" + qname
			k.Response = map[string]any{"executionArn": execArn, "startDate": sdk.ISO(ts, false)}
			// the truth row: the execution is an add of the machine's executions, its After the executionArn.
			// The row names the machine without the qualifier, as statesMachine does for routine executions.
			if changes == nil && e.Change != nil && e.Change.Ent >= 0 {
				changes = g.change(e, a, name)
			}
			if len(changes) == 1 {
				changes[0].Subject, changes[0].Entity = m.ARN, "aws:"+m.ARN
				for i := range changes[0].Paths {
					changes[0].Paths[i].After = execArn
				}
			}
		}
	default:
		if cs, ok := capturedAction(e.Action); ok {
			k, a = capturedFileCall(c, ts, cs, a, acct, k.Region)
			break
		}
		if r, ok := fileRead(e.Catalog); ok && len(k.Params) == 0 {
			k.Params = r.params(c, acct, k.Region)
			k.Source = r.source
			k.Extra = readExtra(r.source, r.name, k.Params)
		}
		k.ReadOnly = !g.write(e)
	}
	k.Scenario, k.Incident, k.Detections = g.cp.Name, inc, e.Detections
	if e.Result == "access_denied" {
		capturedFailed(&k, &ErrInfo{Code: cmpOr(e.Error, "AccessDenied"), Message: "User is not authorized to perform this operation"})
	}
	// the schema's change effect, unless the action's own case above already wrote the truth
	if changes == nil && k.Err == nil && e.Change != nil && e.Change.Ent >= 0 {
		changes = g.change(e, a, name)
	}
	ev := Event(c, ts, a, k)
	if changes != nil && k.Err == nil {
		ev.Changes = changes
	}
	return ev
}

// write reports whether the event's action changes something, from the schema's own list of reads.
func (g *fileGen) write(e sdk.FileEvent) bool {
	_, name, _ := fileCall(e)
	for _, p := range []string{"Get", "List", "Describe", "Filter", "Decrypt", "GenerateDataKey", "Lookup", "Head"} {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}

// hidden is the NoEvent label of a real event no trail delivered.
func (g *fileGen) hidden(e sdk.FileEvent, ts float64, ev sdk.Ev) sdk.Ev {
	_, name, _ := fileCall(e)
	var attr sdk.Attribution
	if ev.Label.Attribution != nil {
		attr = *ev.Label.Attribution
	}
	l := sdk.NewNoEventLabel(Kind, ts, sdk.NoEvent{Reason: sdk.ReasonDeliveryGap,
		Change:            name + " while the account's trail was not logging",
		Actor:             attr.Value,
		WouldBeVisibleVia: "nothing in CloudTrail: the trail delivered no records while it was stopped"},
		sdk.LabelOpts{Attribution: attr})
	inc := g.sl.Incident
	l.Incident = &inc
	return sdk.Ev{TS: ts, Source: Kind, Label: l, NoEvent: true, Account: ev.Account, Region: ev.Region}
}

// dead is the NoEvent label of a call signed by a dead credential.
func (g *fileGen) dead(e sdk.FileEvent, ts float64) sdk.Ev {
	acct := g.account(e)
	a := g.actor(e, acct)
	source, name, _ := fileCall(e)
	state := keyDisabled
	return rejected(g.c, ts, a, acct, source, hostPrefix(source)+":"+name, state, "is not active", g.sl.Incident, "")
}

func genFile(cp *sdk.ScenarioFile, c *sdk.Ctx, sl sdk.Slot, h *filePlan) []sdk.Ev {
	order := make([]int, len(cp.Events))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return h.times[cp.Events[order[a]].At] < h.times[cp.Events[order[b]].At] })
	g := &fileGen{cp: cp, c: c, sl: sl, ents: slices.Clone(h.ents), keyIDs: map[int]string{}, fileKeys: map[string]bool{}, lives: map[string]string{}, entLives: map[int]string{}, creates: map[int]int{}, actors: map[int]*Actor{},
		ips: map[int]string{}, stopped: map[string]bool{}}
	var out []sdk.Ev
	for _, i := range order {
		e := cp.Events[i]
		ts := h.times[e.At]
		if strings.HasPrefix(e.Action, "core.") {
			continue // a fact: it changes the plan and the truth, never the log
		}
		other := fileProvider(e.Action) != "aws"
		if e.Result == "auth_rejected" || e.Result == "expired" {
			if other {
				out = append(out, g.deadOther(e, ts))
			} else {
				out = append(out, g.dead(e, ts))
			}
			continue
		}
		if other {
			ev, err := g.renderOther(e, ts)
			if err != nil {
				panic("scenario file " + cp.Name + ": " + err.Error()) // FileScenario refused what no source renders
			}
			out = append(out, ev)
			continue
		}
		ev := g.render(e, ts)
		acct := ev.Account
		switch {
		case g.stopped[acct] && e.Action != "aws.cloudtrail.StartLogging":
			out = append(out, g.hidden(e, ts, ev))
		default:
			out = append(out, ev)
		}
		switch e.Action {
		case "aws.cloudtrail.StopLogging", "aws.cloudtrail.DeleteTrail":
			g.stopped[acct] = true
		case "aws.cloudtrail.StartLogging", "aws.cloudtrail.CreateTrail":
			g.stopped[acct] = false
		}
	}
	// one incident across sources: every record names the file as its story and carries the linked person
	if strings.Contains(fileSource(cp), "+") {
		person := storyPerson(g)
		for i := range out {
			if !out[i].NoEvent {
				out[i].Label.Story, out[i].Label.Person = &cp.Name, person
			}
		}
	}
	return out
}

// fileGlobalSource reports whether a service's CloudTrail records are logged in the global endpoint's region
// (us-east-1), whatever region the resource is in: IAM, STS and sign-in. Every other service is regional.
func fileGlobalSource(source string) bool {
	return source == "iam.amazonaws.com" || source == "sts.amazonaws.com" || source == "signin.amazonaws.com"
}

// fileIAMPolicyDoc is the policyDocument string of an inline policy template from the scenario schema's iam_policy
// named list. Each is a valid IAM policy document; the templates are synthetic and deterministic.
func fileIAMPolicyDoc(tmpl string) string {
	stmt := func(actions []string, resource string) map[string]any {
		return map[string]any{"Effect": "Allow", "Action": actions, "Resource": resource}
	}
	var st []any
	switch tmpl {
	case "read_one_bucket":
		st = []any{stmt([]string{"s3:GetObject"}, "arn:aws:s3:::example-bucket/*")}
	case "read_all_s3":
		st = []any{stmt([]string{"s3:GetObject", "s3:ListAllMyBuckets"}, "*")}
	case "read_write_s3":
		st = []any{stmt([]string{"s3:GetObject", "s3:PutObject", "s3:ListBucket"}, "*")}
	case "read_all":
		st = []any{stmt([]string{"ec2:Describe*", "s3:Get*", "s3:List*", "iam:Get*", "iam:List*"}, "*")}
	case "pass_role":
		st = []any{stmt([]string{"iam:PassRole"}, "*")}
	case "admin":
		st = []any{stmt([]string{"*"}, "*")}
	default:
		st = []any{stmt([]string{"s3:GetObject"}, "arn:aws:s3:::example-bucket/*")}
	}
	b, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": st})
	return string(b)
}

// fileIAMManagedPolicyARN maps an iam_policy template name used where AWS takes a managed policy ARN (Attach/
// DetachRolePolicy) to the closest AWS managed policy. The dedicated policy_arn field names one directly.
func fileIAMManagedPolicyARN(tmpl string) string {
	name := map[string]string{
		"read_one_bucket": "AmazonS3ReadOnlyAccess", "read_all_s3": "AmazonS3ReadOnlyAccess",
		"read_write_s3": "AmazonS3FullAccess", "read_all": "ReadOnlyAccess",
		"pass_role": "IAMFullAccess", "admin": "AdministratorAccess",
	}[tmpl]
	if name == "" {
		name = "ReadOnlyAccess"
	}
	return "arn:aws:iam::aws:policy/" + name
}

// fileTags turns a scenario's tags field (comma-separated key or key=value) into S3's TagSet list; a key alone gets
// a short value, as a tag a person sets by hand usually carries one.
func fileTags(c *sdk.Ctx, tags string) []any {
	var out []any
	for _, t := range strings.Split(tags, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(t), "=")
		if key = strings.TrimSpace(key); key == "" {
			continue
		}
		if !ok {
			value = key + "-" + c.Hex(4)
		}
		out = append(out, map[string]any{"Key": key, "Value": strings.TrimSpace(value)})
	}
	return out
}

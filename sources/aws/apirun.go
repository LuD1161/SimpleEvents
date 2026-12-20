package aws

import (
	"embed"
	"io/fs"
	"math/rand/v2"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/apispec"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
)

// The API runs replay the coverage runs captured from a test account (corpus/SOURCES.md): for every AWS API the
// captures called, something in the timeline calls it, and the run emits its CloudTrail record in the captured
// shape. A service's spec (sources/aws/apidata/<service>.json) is derived data that corpus-tools api-spec builds
// from the capture: the records in order with the pauses between them, the shape of each one, and no captured
// value. The replay is a CI job (aws.events.api_run): an OIDC session, then each record of the spec. The records
// a role without permissions made, to show what a denial logs, follow an AssumeRole into <service>-smoke-denied.
// Names are the same in every run of a seed (the job reuses its resource names); ids are new in each run.

//go:embed apidata/*.json
var apiSpecFiles embed.FS

// apiSpecSet is the embedded API run specs, loaded once.
var apiSpecSet = sync.OnceValue(func() map[string]*apispec.Spec {
	entries, err := fs.ReadDir(apiSpecFiles, "apidata")
	if err != nil {
		panic(err)
	}
	out := map[string]*apispec.Spec{}
	for _, e := range entries {
		raw, err := apiSpecFiles.ReadFile("apidata/" + e.Name())
		if err != nil {
			panic(err)
		}
		spec, err := apispec.Parse(raw)
		if err != nil {
			panic("aws: apidata/" + e.Name() + ": " + err.Error())
		}
		if _, dup := out[spec.Service]; dup {
			panic("aws: two API run specs for " + spec.Service)
		}
		out[spec.Service] = spec
	}
	return out
})

// apiServices lists the services whose API runs are replayed, sorted.
func apiServices() []string {
	out := make([]string, 0, len(apiSpecSet()))
	for svc := range apiSpecSet() {
		out = append(out, svc)
	}
	sort.Strings(out)
	return out
}

// apiSessionSeconds is how long the CI session of an API run lasts: the longest an OIDC role session may.
const apiSessionSeconds = 12 * 3600

const (
	// apiSweepStart is where the documentation sweep starts its runs: 2026-11-01T00:00:00Z.
	apiSweepStart = 1793491200
	// apiAlphabet is the alphabet of the random part of a name, apiDigits that of a master user name.
	apiAlphabet    = "abcdefghijklmnopqrstuvwxyz0123456789"
	apiDigits      = "0123456789"
	apiUserDigits  = 3
	apiNameChars   = 4
	apiSweepGapSec = 12
)

// apiDeniedRole is the role without permissions of a service's run: the CI job assumes it to record what a
// denial of the service's calls logs.
func apiDeniedRole(service string) string { return service + "-smoke-denied" }

// apiNames are the resource names of a service's run, by placeholder: the same in every run of a seed and
// drawn from the seed alone, so a run never moves the stream other traffic draws from. A name is
// <service>-smoke-<what>-<4 characters>, the what being what the review says it names, else the kind of resource
// the name has an ARN for, else what the member it was read from names (dBSubnetGroupName: subnetgroup); a
// master user name is dbadmin and three digits. A name that was a DNS name (the URL of an OIDC provider) stays
// one under the domain it had.
func apiNames(c *sdk.Ctx, spec *apispec.Spec) map[string]string {
	r := rand.New(rand.NewPCG(c.Stable("aws-api-run", spec.Service, "names"), 0))
	keys := make([]string, 0, len(spec.Names))
	for ph := range spec.Names {
		keys = append(keys, ph)
	}
	sort.Slice(keys, func(i, j int) bool { return apiPlaceholderNumber(keys[i]) < apiPlaceholderNumber(keys[j]) })
	out := make(map[string]string, len(keys))
	for _, ph := range keys {
		n := spec.Names[ph]
		if strings.EqualFold(n.Key, "masterUsername") {
			name := []byte("dbadmin")
			for range apiUserDigits {
				name = append(name, apiDigits[r.IntN(len(apiDigits))])
			}
			out[ph] = string(name)
			continue
		}
		switch n.What { // a caller's own role, named in a record: the run's roles, not a drawn name
		case "ci-role":
			out[ph] = c.World.CIRole
			continue
		case "denied-role":
			out[ph] = apiDeniedRole(spec.Service)
			continue
		}
		what := n.What
		if what == "" {
			what = n.Type
		}
		if what == "" {
			what = apiWhat(n.Key)
		}
		suffix := make([]byte, apiNameChars)
		for i := range suffix {
			suffix[i] = apiAlphabet[r.IntN(len(apiAlphabet))]
		}
		name := spec.Service + "-smoke-" + apiLower(what) + "-" + string(suffix)
		if n.Domain != "" {
			name += "." + n.Domain
		}
		out[ph] = name
	}
	return out
}

// apiIDs are the opaque ids of a service's run, by placeholder: new in every run, each the captured prefix and
// random characters of the captured kind and length.
func apiIDs(c *sdk.Ctx, spec *apispec.Spec) map[string]string {
	keys := make([]string, 0, len(spec.IDs))
	for ph := range spec.IDs {
		keys = append(keys, ph)
	}
	sort.Slice(keys, func(i, j int) bool { return apiPlaceholderNumber(keys[i]) < apiPlaceholderNumber(keys[j]) })
	out := make(map[string]string, len(keys))
	for _, ph := range keys {
		id := spec.IDs[ph]
		var s string
		switch id.Kind {
		case "hex":
			s = c.Hex(id.N)
		case "base32":
			s = c.B32(id.N)
			if apiMarked(id) {
				// An id of IAM (AKIA, AIDA, AROA, ANPA, ...) is visibly fake, as every key and role id of this
				// source is: the EXAMPLE marker after the type.
				s = "EXAMPLE" + c.B32(id.N-len("EXAMPLE"))
			}
		case "lower":
			s = strings.ToLower(c.B32(id.N))
		case "digits":
			for len(s) < id.N {
				s += string(apiDigits[c.Intn(len(apiDigits))])
			}
		case "uuid":
			s = c.UUID()
		}
		out[ph] = id.Prefix + s
	}
	return out
}

// iamIDTypes are the first four letters of IAM's unique ids: an access key (AKIA), a user (AIDA), a role
// (AROA), a managed policy (ANPA), a group (AGPA), an instance profile (AIPA), a server certificate (ASCA),
// a public key (APKA), a vault (ACCA), a virtual MFA device (ANVA), a SAML provider (ABPA) and a signing
// profile (VAHK). Other services' ids (RDS's db-...) stay random as they are drawn.
var iamIDTypes = map[string]bool{"AKIA": true, "AIDA": true, "AROA": true, "ANPA": true, "AGPA": true, "AIPA": true, "ASCA": true,
	"APKA": true, "ACCA": true, "ANVA": true, "ABPA": true, "VAHK": true}

// apiMarked says whether an id of the spec is one of IAM's: a base32 id whose first four letters name its
// type and that is long enough to carry the marker.
func apiMarked(id apispec.ID) bool {
	return id.Kind == "base32" && iamIDTypes[id.Prefix] && id.N > len("EXAMPLE")
}

// apiWhat is what a name names, from the member it was read from: the suffix Identifier, Name or Arn and the
// prefixes target, source, original and db dropped, in lower case (dBSubnetGroupName: subnetgroup,
// dBInstanceIdentifier: instance, targetDBSnapshotIdentifier: snapshot).
func apiWhat(key string) string {
	s := apiLower(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(key, "Identifier"), "Name"), "Arn"))
	for _, p := range []string{"target", "source", "original"} {
		s = strings.TrimPrefix(s, p)
	}
	if len(s) > 2 {
		s = strings.TrimPrefix(s, "db")
	}
	return s
}

// apiLower is s in lower case without what is not a letter or a digit, the first letter kept as it is.
func apiLower(s string) string {
	var b strings.Builder
	for _, ch := range s {
		if unicode.IsLetter(ch) || unicode.IsDigit(ch) {
			b.WriteRune(unicode.ToLower(ch))
		}
	}
	return b.String()
}

// apiPlaceholderNumber is N of rN or iN.
func apiPlaceholderNumber(ph string) int {
	n, _ := strconv.Atoi(strings.TrimLeft(ph, "ri"))
	return n
}

// apiFill holds what a placeholder of a shape or a message becomes in one record.
type apiFill struct {
	account, region string
	caller, action  string
	ts, began       float64
	names, ids      map[string]string
}

// otherAccounts are the accounts {accountN} becomes, for N from 1 on: the example accounts of the AWS
// documentation (a share with another account, a key of another account), never the company's own.
var otherAccounts = []string{"123456789012", "111122223333", "444455556666", "123456789012"}

// render is the text of a string with placeholders.
func (f *apiFill) render(parts apispec.Parts, c *sdk.Ctx, key string) string {
	var b strings.Builder
	for _, p := range parts {
		s, ok := p.(string)
		if ok {
			b.WriteString(s)
			continue
		}
		b.WriteString(f.ref(p.(apispec.Ref), c, key))
	}
	return b.String()
}

// ref is the value of one placeholder. A time is a moment of the run: under a member that says when something
// was created or could be restored, between the start of the run and the record; under one that says how long
// something is valid or when a restart is due, after the record.
func (f *apiFill) ref(r apispec.Ref, c *sdk.Ctx, key string) string {
	switch apispec.RefKind(r) {
	case "r":
		return f.names[string(r)]
	case "i":
		return f.ids[string(r)]
	case "account":
		if n := apispec.AccountIndex(r); n > 0 {
			return otherAccounts[(n-1)%len(otherAccounts)]
		}
		return f.account
	case "region":
		if n := apispec.RegionIndex(r); n > 0 {
			return otherRegion(c.World.AWSRegions, f.region, n)
		}
		return f.region
	case "caller":
		return f.caller
	case "action":
		return f.action
	case "time":
		lo, hi := f.ts, f.ts
		switch {
		case strings.Contains(key, "Till"), strings.Contains(key, "Restart"):
			hi += 7 * 86400
		case strings.Contains(key, "Create"), strings.Contains(key, "Restorable"), strings.Contains(key, "To"):
			lo = f.began
		}
		return sdk.ISO(c.Uniform(lo, max(lo, hi)), false)
	case "time-ms":
		return sdk.FromEpoch(f.ts).Format("2006-01-02 15:04:05")
	case "date":
		return sdk.FromEpoch(f.ts).Format("2006-01-02")
	}
	panic("aws: unknown placeholder " + string(r))
}

// apiValue deep-copies a compiled shape or message with its placeholders filled; key is the member the value
// sits under, for the time placeholders. The members are filled in a fixed order: a time placeholder draws
// from the stream, and the same seed must give the same record.
func apiValue(v any, f *apiFill, c *sdk.Ctx, key string) any {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(t))
		for _, k := range keys {
			out[f.mapKey(k, c)] = apiValue(t[k], f, c, k)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = apiValue(x, f, c, key)
		}
		return out
	case apispec.Parts:
		return f.render(t, c, key)
	}
	return v
}

// otherRegion is the Region {regionN} becomes, N from 2 on: the N-1th Region of the world after the run's own
// (a multi-region key's replica lives in another Region). Only Regions the world configured are named, so the
// sanity rule aws.region holds for such a record too.
func otherRegion(regions []string, own string, n int) string {
	if len(regions) == 0 {
		return own
	}
	i := slices.Index(regions, own)
	if i < 0 {
		i = 0
	}
	return regions[(i+n-1)%len(regions)]
}

// mapKey is the key an entry of a map comes under: a member name as it is, or what its placeholder becomes
// ({r3}, the label of an encryption context, is a name of the run).
func (f *apiFill) mapKey(k string, c *sdk.Ctx) string {
	if r, ok := apispec.KeyRef(k); ok {
		return f.ref(r, c, k)
	}
	return k
}

// apiObject is a shape as the map a record's requestParameters or responseElements holds; nil for a null.
func apiObject(v any, f *apiFill, c *sdk.Ctx) map[string]any {
	if v == nil {
		return nil
	}
	m, _ := apiValue(v, f, c, "").(map[string]any)
	return m
}

// apiMessage is the text of a record's errorMessage template.
func apiMessage(v any, f *apiFill, c *sdk.Ctx) string {
	s, _ := apiValue(v, f, c, "").(string)
	return s
}

// apiRecord is one record of a service's run.
func apiRecord(c *sdk.Ctx, ts float64, spec *apispec.Spec, st apispec.Step, a *Actor, region string, began float64, names, ids map[string]string) sdk.Ev {
	f := &apiFill{account: str(a.Identity, "accountId"), region: callRegion(spec.Source, region), caller: str(a.Identity, "arn"),
		action: hostPrefix(spec.Source) + ":" + st.Op, ts: ts, began: began, names: names, ids: ids}
	if r, ok := apispec.KeyRef(st.Region); ok { // logged in another Region of the run: a multi-region key's replica
		f.region = f.ref(r, c, "awsRegion")
	}
	k := Call{Source: spec.Source, Name: st.Op, Region: f.region, Account: f.account, ReadOnly: spec.Operations[st.Op].ReadOnly, EventType: st.Event}
	if st.Details != nil {
		k.Extra = map[string]any{"serviceEventDetails": apiObject(st.Details, f, c)}
	}
	if st.Additional != nil { // KMS names the key material a cryptographic call used
		if k.Extra == nil {
			k.Extra = map[string]any{}
		}
		k.Extra["additionalEventData"] = apiObject(st.Additional, f, c)
	}
	if st.Error != "" {
		k.Err = &ErrInfo{Code: st.Error, Message: apiMessage(st.Message, f, c)}
	}
	k.Response = apiObject(st.Response, f, c) // with an error too: KMS names the key in responseElements when a call fails
	k.Params = apiObject(st.Params, f, c)
	if st.Resources != nil {
		k.Resources, _ = apiValue(st.Resources, f, c, "resources").([]any)
	}
	return Event(c, ts, a, k)
}

// apiSteps lists the records of a spec in order, each call then the records logged after it. A record that
// repeated in a row in the capture (a waiter polling) is kept up to apispec.MaxRepeats times: the polling shows,
// without taking hundreds of slots. Each record's Pause is the seconds the capture had before it. A record after
// a call that names no caller is the call's caller's own (the spec leaves it out), and is replayed as that caller.
func apiSteps(spec *apispec.Spec) []apispec.Step {
	var out []apispec.Step
	for _, call := range spec.Calls {
		out = append(out, call.Step)
		for _, a := range call.After {
			if a.Caller == "" {
				a.Caller = call.Caller
			}
			for n := min(max(a.Count, 1), apispec.MaxRepeats); n > 0; n-- {
				out = append(out, a)
			}
		}
	}
	return out
}

// apiService is an AWS service acting in the account after a call through its service-linked role, in a
// session of its own for the record (the capture shows each such record with its own session start and key).
// The role is under aws-service-role/<path>, the service's DNS name unless the spec says otherwise (KMS's
// multi-region keys act through mrk.kms.amazonaws.com). The record's shape is the one AutoScaling documents:
// invokedBy, the service's host as source and user agent, no tlsDetails.
func apiService(c *sdk.Ctx, account, svc, path, role, session string) *Actor {
	if path == "" {
		path = svc
	}
	rid, k := "AROA"+"EXAMPLE"+c.StableB32(10, "role-id", account, role), key(c, true)
	return &Actor{Kind: "service", IP: svc, UA: svc, AccessKey: k,
		Attribution: sdk.Attribution{Kind: "aws_service", Value: svc, Confidence: "high"},
		Identity: map[string]any{
			"type": "AssumedRole", "principalId": rid + ":" + session,
			"arn":       "arn:aws:sts::" + account + ":assumed-role/" + role + "/" + session,
			"accountId": account, "accessKeyId": k,
			"sessionContext": map[string]any{
				"sessionIssuer": issuer("Role", rid, "arn:aws:iam::"+account+":role/aws-service-role/"+path+"/"+role, account, role),
				"attributes":    attrs("", "false")},
			"invokedBy": svc}}
}

// apiSession is the session name of a service's role as the spec says it: a name, or the id the run drew for
// its placeholder (a service-linked role whose session is named by a UUID).
func apiSession(session string, ids map[string]string) string {
	if r, ok := apispec.KeyRef(session); ok {
		return ids[string(r)]
	}
	return session
}

// internalCaller is what a service event logs as its source, its user agent and its invokedBy (userIdentity
// holds the account and it alone): KMS's RotateKey, as KMS documents it.
const internalCaller = "AWS Internal"

// apiInternal is a service event of an AWS service (KMS rotating a key on demand): a record under the service's
// name by no principal, with serviceEventDetails and no request id.
func apiInternal(account, svc string) *Actor {
	return &Actor{Kind: "service", IP: internalCaller, UA: internalCaller,
		Attribution: sdk.Attribution{Kind: "aws_service", Value: svc, Confidence: "high"},
		Identity:    map[string]any{"accountId": account, "invokedBy": internalCaller}}
}

// apiVia is the caller of a record the service logs as made through itself (userIdentity.invokedBy names the
// service, and sourceIPAddress and userAgent are its host, with no tlsDetails): the caller keeps its identity
// and attribution. RDS logs its proxy calls this way.
func apiVia(caller *Actor, via string) *Actor {
	a := *caller
	a.Kind = "service"
	a.IP, a.UA = via, via
	a.Identity = cloneMap(caller.Identity)
	a.Identity["invokedBy"] = via
	return &a
}

// apiUser is an IAM user among the callers of a run: the user the job created earlier in the run, with the key
// it made for the user (both the ids the run drew for the placeholders CreateUser and CreateAccessKey returned),
// calling from the job's address with the job's user agent. A long-lived key does not expire with a session.
func apiUser(ci *Actor, account string, u apispec.User, names, ids map[string]string) *Actor {
	id, k, name := ids[u.ID], ids[u.AccessKey], names[u.Name]
	return &Actor{Kind: "iam_user", IP: ci.IP, UA: ci.UA, ExecEnv: ci.ExecEnv, AccessKey: k, Attribution: ci.Attribution,
		Identity: map[string]any{"type": "IAMUser", "principalId": id, "arn": "arn:aws:iam::" + account + ":user/" + name,
			"accountId": account, "accessKeyId": k, "userName": name}}
}

// apiRun is one replay of the API run of service in account and region, a CI job of repository repo: an OIDC
// session, then each record of the spec in order, a record following the previous one after the capture's pause.
// The records the role without permissions made follow an AssumeRole into that role; the job goes back to its
// own session for the calls after them. The records an IAM user made (the one the run created) carry that user's
// identity and key. The cadence queue may hand a run slots hours apart, so a session can
// expire between two records: the calls the job still had would then be refused and leave no record, and the
// workflow's next attempt starts a new session and goes on from there (a new OIDC record, a new AssumeRole).
// Once it has, the next slot emits its record whatever the clock says: a slot that comes late again after a
// renewal meets a job that has just signed in, and a run whose every slot is late would otherwise renew its
// session forever and never move.
func apiRun(service string, repo int, account, region string) cadence.Next {
	spec := apiSpecSet()[service]
	steps := apiSteps(spec)
	var ci, denied *Actor
	var began, session float64 // the start of the run, and of its current session
	renewed := false           // the session was renewed since the last record
	users := map[string]*Actor{}
	var names, ids map[string]string
	pos := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		if ci != nil && !renewed && ts > session+apiSessionSeconds {
			// The session expired between two slots: the calls the job still had would be refused and leave no
			// record, so the workflow's next attempt starts a new session and goes on from there.
			session, renewed = ts, true
			rec, a := ciSession(c, ts, account, ciRepo(c, repo), apiSessionSeconds)
			a.UA = sdkUA
			ci, denied = a, nil
			return wrapAssume(rec, a, ts, account, scn{}), 0, false
		}
		if ci == nil {
			began, session = ts, ts
			rec, a := ciSession(c, ts, account, ciRepo(c, repo), apiSessionSeconds)
			a.UA = sdkUA
			ci = a
			names, ids = apiNames(c, spec), apiIDs(c, spec)
			return wrapAssume(rec, a, ts, account, scn{}), 0, false
		}
		if pos >= len(steps) {
			return sdk.Ev{}, 0, true
		}
		st := steps[pos]
		a := ci
		switch {
		case st.Event != "":
			a = apiInternal(account, st.Service)
		case st.Service != "":
			svc := spec.Services[st.Service]
			a = apiService(c, account, st.Service, svc.Path, svc.Role, apiSession(svc.Session, ids))
		case st.Caller == "restricted":
			if denied == nil {
				e, d := assumeRole(c, ts, ci, account, apiDeniedRole(service), "APICoverage", ci.Attribution, scn{})
				denied = d
				return e, 0, false
			}
			a = denied
		case st.Caller != "" && st.Caller != "ci":
			if users[st.Caller] == nil {
				users[st.Caller] = apiUser(ci, account, spec.Users[st.Caller], names, ids)
			}
			a = users[st.Caller]
		}
		if st.Via != "" {
			a = apiVia(a, st.Via)
		}
		pos++
		renewed = false
		var gap float64
		if pos < len(steps) {
			gap = float64(steps[pos].Pause)
		}
		return apiRecord(c, ts, spec, st, a, region, began, names, ids), gap, pos >= len(steps)
	}
}

// apiServiceNames are the console names of the services with a captured run.
var apiServiceNames = map[string]string{
	"iam": "IAM",
	"kms": "AWS KMS",
	"rds": "Amazon RDS",
}

// Sweep emits every record of every service's API run, for the documentation sweep (docs/events.md): the queue
// spreads a run over as many slots as it has records, more than the sweep can spare at the planned share, so the
// replay is driven directly, a slot every twelve seconds as in a default run.
func (source) Sweep(c *sdk.Ctx, emit func(sdk.Ev)) {
	ts := float64(apiSweepStart)
	for _, service := range apiServices() {
		next := apiRun(service, 0, c.World.AWSStaging, c.World.AWSRegions[0])
		for i := 0; i < 10000; i++ {
			e, gap, done := next(c, ts)
			if e.Record != nil {
				emit(e)
			}
			if done {
				break
			}
			ts += apiSweepGapSec + gap
		}
	}
}

package aws

import (
	"embed"
	"encoding/base64"
	"fmt"
	"io/fs"
	"maps"
	"math"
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
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

// The API runs replay the coverage runs captured from a test account (corpus/SOURCES.md): for every AWS API the
// captures called, something in the timeline calls it, and the run emits its CloudTrail record in the captured
// shape. A service's spec (sources/aws/apidata/<service>.json) is derived data that corpus-tools api-spec builds
// from the capture: the records in order with the pauses between them, the shape of each one, and no captured
// value. The replay is a CI job (aws.events.api_run): an OIDC session, then each record of the spec. The records
// a role without permissions made, to show what a denial logs, follow an AssumeRole into <service>-smoke-denied.
// The records a service's role made (an EC2 instance's agent under the instance profile's role, a
// service-linked role) come as the capture shows them, before the first call and after each. Names are the
// same in every run of a seed (the job reuses its resource names); ids are new in each run.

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
	// apiAlphabet is the alphabet of the random part of a name, apiDigits that of a master user name, and
	// apiSuffixAlphabet that of the suffix AWS puts on a secret's name in its ARN (six characters, mixed case).
	apiAlphabet       = "abcdefghijklmnopqrstuvwxyz0123456789"
	apiSuffixAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	apiDigits         = "0123456789"
	apiUserDigits     = 3
	apiNameChars      = 4
	apiNameMax        = 63
	apiSuffixChars    = 6
	apiSweepGapSec    = 12
)

// apiDeniedRole is the role without permissions of a service's run: the CI job assumes it to record what a
// denial of the service's calls logs.
func apiDeniedRole(service string) string { return service + "-smoke-denied" }

// apiNames are the resource names of a service's run, by placeholder: the same in every run of a seed and
// drawn from the seed alone, so a run never moves the stream other traffic draws from. A name is
// <service>-smoke-<what>-<4 characters>, the what being what the review says it names, else the kind of resource
// the name has an ARN for, else what the member it was read from names (dBSubnetGroupName: subnetgroup); a
// master user name is dbadmin and three digits. A name that was a DNS name (the URL of an OIDC provider) stays
// one under the domain it had. A name that extends another (a secret's name in its ARN: the name asked for, a
// hyphen and six characters) is that name and a suffix, the name it extends drawn first; one that extends
// another under a domain (EC2's DNS name of an instance's private address) is that name in a DNS name. A name
// that is a path (an SSM parameter's, which its ARN names without the leading slash) is drawn behind a slash.
func apiNames(c *sdk.Ctx, spec *apispec.Spec) map[string]string {
	r := rand.New(rand.NewPCG(c.Stable("aws-api-run", spec.Service, "names"), 0))
	keys := make([]string, 0, len(spec.Names))
	for ph := range spec.Names {
		keys = append(keys, ph)
	}
	sort.Slice(keys, func(i, j int) bool { return apiPlaceholderNumber(keys[i]) < apiPlaceholderNumber(keys[j]) })
	out := make(map[string]string, len(keys))
	var draw func(ph string) string
	draw = func(ph string) string {
		if name, drawn := out[ph]; drawn {
			return name
		}
		out[ph] = "" // a name that extends itself would loop: Parse rejects it, so this is only the recursion's floor
		n := spec.Names[ph]
		switch {
		case n.Of != "" && n.Domain != "":
			// EC2 names a private address in the DNS name it gives an instance: ip-a-b-c-d under the domain.
			out[ph] = "ip-" + strings.ReplaceAll(draw(n.Of), ".", "-") + "." + n.Domain
		case n.Of != "":
			suffix := make([]byte, apiSuffixChars)
			for i := range suffix {
				suffix[i] = apiSuffixAlphabet[r.IntN(len(apiSuffixAlphabet))]
			}
			out[ph] = draw(n.Of) + "-" + string(suffix)
		default:
			out[ph] = apiDrawName(c, spec, n, r)
		}
		return out[ph]
	}
	for _, ph := range keys {
		draw(ph)
	}
	return out
}

// apiDrawName is one drawn name of a service's run, from the stream r: not one that extends another.
func apiDrawName(c *sdk.Ctx, spec *apispec.Spec, n apispec.Name, r *rand.Rand) string {
	if strings.EqualFold(n.Key, "masterUsername") {
		name := []byte("dbadmin")
		for range apiUserDigits {
			name = append(name, apiDigits[r.IntN(len(apiDigits))])
		}
		return string(name)
	}
	switch n.What { // a caller's own role, named in a record: the run's roles, not a drawn name
	case "ci-role":
		return c.World.CIRole
	case "denied-role":
		return apiDeniedRole(spec.Service)
	case "private address":
		// An address of the default VPC of a Region (172.31.0.0/16), as the capture's instances had.
		return fmt.Sprintf("172.31.%d.%d", r.IntN(256), 1+r.IntN(254))
	case "private vpc cidr":
		return "172.31.0.0/16" // the default VPC's own block, whose addresses the run draws (above)
	case "private subnet cidr":
		return fmt.Sprintf("172.31.%d.0/20", 16*r.IntN(16)) // one of its subnets
	}
	what := n.What
	if what == "" {
		what = n.Type
	}
	if what == "" {
		what = apiWhat(n.Key)
	}
	// The name fits a 63-character identifier whatever it names (RDS, S3 and IAM role names are that long at
	// most): the part that says what it names is cut to what is left.
	what = apiLower(what)
	if room := apiNameMax - len(spec.Service) - len("-smoke-") - apiNameChars - len(n.Domain) - len("."); len(what) > room {
		what = what[:room]
	}
	suffix := make([]byte, apiNameChars)
	for i := range suffix {
		suffix[i] = apiAlphabet[r.IntN(len(apiAlphabet))]
	}
	name := spec.Service + "-smoke-" + what + "-" + string(suffix)
	if n.Domain != "" {
		name += "." + n.Domain
	}
	if n.Hierarchical { // a path, as a hierarchical name is asked for: an SSM parameter's, whose ARN drops the slash
		name = "/" + name
	}
	return name
}

// apiIDs are the opaque ids of a service's run, by placeholder: new in every run, each the captured prefix and
// random characters of the captured kind and length. A b64 id is the base64 of random bytes, as long with its
// padding as the captured one (a key pair's fingerprint); a b64url one a token of the base64url alphabet (an
// EC2 denial's encoded authorization failure message); a hexpairs one N hex pairs (a MAC after its 02:, an MD5
// fingerprint).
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
		case "b64":
			n := id.N / 4 * 3 // the bytes whose base64 has N characters before the padding
			switch id.N % 4 {
			case 3:
				n += 2
			case 2:
				n++
			}
			raw := make([]byte, n)
			for i := range raw {
				raw[i] = byte(c.RNG.IntN(256))
			}
			s = base64.StdEncoding.EncodeToString(raw)
		case "b64url":
			for len(s) < id.N {
				s += string(apiB64URL[c.RNG.IntN(len(apiB64URL))])
			}
		case "hexpairs":
			pairs := make([]string, id.N)
			for i := range pairs {
				pairs[i] = c.Hex(2)
			}
			s = strings.Join(pairs, ":")
		}
		out[ph] = id.Prefix + s
	}
	return out
}

// apiB64URL is the alphabet of a base64url token.
const apiB64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"

// iamIDTypes are the first four letters of IAM's unique ids: an access key (AKIA), the temporary one of a role's
// session (ASIA), a user (AIDA), a role (AROA), a managed policy (ANPA), a group (AGPA), an instance profile
// (AIPA), a server certificate (ASCA), a public key (APKA), a vault (ACCA), a virtual MFA device (ANVA), a SAML
// provider (ABPA) and a signing profile (VAHK). Other services' ids (RDS's db-...) stay random as they are drawn.
var iamIDTypes = map[string]bool{"AKIA": true, "ASIA": true, "AIDA": true, "AROA": true, "ANPA": true, "AGPA": true, "AIPA": true, "ASCA": true,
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
	call            string // the requestID of the call a record follows ({call}: the children of a batch call carry it)
	callerSession   string // the name of the caller's session ({caller-session}: SSM names a service role's session and a session's id after it)
	ts, began       float64
	names, ids      map[string]string
}

// otherAccount is the account {accountN} becomes, N from 2 on: the example accounts of the AWS documentation (a
// share with another account, a key of another account), never the company's own, in turn.
func otherAccount(n int) string {
	return sanity.DocumentationAccounts[(n-1)%len(sanity.DocumentationAccounts)]
}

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
			return otherAccount(n)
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
	case "call":
		return f.call
	case "caller-session":
		if f.callerSession == "" {
			panic("aws: {caller-session} in a record of a caller that has no session")
		}
		return f.callerSession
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
	case "epoch-ms":
		return strconv.FormatInt(f.epochMS(), 10) // inside a longer string; the builder writes it alone
	case "date":
		return sdk.FromEpoch(f.ts).Format("2006-01-02")
	}
	panic("aws: unknown placeholder " + string(r))
}

// epochMS is a time the service logs as a JSON number of milliseconds since the epoch (an instance's
// launchTime): the record's own moment, as the capture shows them within a second of each other.
func (f *apiFill) epochMS() int64 { return int64(math.Round(f.ts * 1000)) }

// apiValue deep-copies a compiled shape or message with its placeholders filled; key is the member the value
// sits under, for the time placeholders. The members are filled in a fixed order: a time placeholder draws
// from the stream, and the same seed must give the same record. A lone {epoch-ms} is the JSON number the
// service logged, not text.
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
		if len(t) == 1 {
			if r, ok := t[0].(apispec.Ref); ok && apispec.RefKind(r) == "epoch-ms" {
				return f.epochMS()
			}
		}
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

// apiRecord is one record of a service's run. The record's eventSource is the API it went to: another service's
// (a record in the caller's own session that went to KMS through Secrets Manager, api), the one a function the
// service invoked called (the service key of a role another service assumes is that record's eventSource), else
// the spec's own (a service-linked role calls this service). callID is the requestID the run drew for the call
// this record follows, which its children carry ({call}); it is the call's own when the record is the call's.
// callerSession is the name of the caller's session, which {caller-session} becomes; callerARN is the ARN
// {caller} names when the record's own identity carries none (a service principal's AssumeRole).
func apiRecord(c *sdk.Ctx, ts float64, spec *apispec.Spec, st apiStep, a *Actor, account, region string, began float64, names, ids map[string]string, callID, callerSession, callerARN string) sdk.Ev {
	src := apiStepSource(spec, st)
	// A service principal's identity names no account (the type and invokedBy alone): its records carry the run's.
	f := &apiFill{account: firstNonEmpty(str(a.Identity, "accountId"), account), region: callRegion(src, region), caller: firstNonEmpty(callerARN, str(a.Identity, "arn")),
		action: hostPrefix(src) + ":" + st.Op, call: callID, callerSession: callerSession, ts: ts, began: began, names: names, ids: ids}
	if st.Identity != "" {
		a = apiScoped(a, src) // the scope alone as userIdentity, the user agent naming the service, no tlsDetails
	}
	if st.Source != "" {
		a = apiFrom(a, st.Source) // AWS's network made the call: the source and the user agent say so
	}
	if st.Issuer != nil {
		a = apiIssued(a, f.account, apiMessage(st.Issuer, f, c)) // registered before the profile's credentials: under the issuer the spec names
	}
	recRegion := f.region
	if r, ok := apispec.KeyRef(st.Region); ok { // logged in another Region of the run: a multi-region key's replica
		// f.region stays the run's own Region: the body's {regionN} placeholders count from it, as awsRegion
		// does, so the replica's awsRegion and the key ARN in its body name the same Region.
		recRegion = f.ref(r, c, "awsRegion")
	}
	k := Call{Source: src, Name: st.Op, Region: recRegion, Account: f.account, ReadOnly: st.ReadOnly, EventType: st.Event, Keyset: spec.Keysets[st.Keys],
		Endpoint: st.Endpoint, Host: apiMessage(st.Host, f, c)} // the host the capture's tlsDetails named, when not the service's own
	switch {
	case st.RequestID != nil:
		k.RequestID = f.render(st.RequestID.(apispec.Parts), c, "requestID")
	case st.call && st.asked:
		k.RequestID = callID // the call's own record carries the requestID its children name
	}
	if st.Details != nil {
		k.Extra = map[string]any{"serviceEventDetails": apiObject(st.Details, f, c)}
	}
	if st.Additional != nil { // KMS names the key material a cryptographic call used
		if k.Extra == nil {
			k.Extra = map[string]any{}
		}
		k.Extra["additionalEventData"] = apiObject(st.Additional, f, c)
	}
	if st.Error != "" || st.Message != nil { // a service event may say why it failed with the message alone
		k.Err = &ErrInfo{Code: st.Error, Message: apiMessage(st.Message, f, c)}
	}
	k.Response = apiObject(st.Response, f, c) // with an error too: KMS names the key in responseElements when a call fails
	k.Params = apiObject(st.Params, f, c)
	if st.Resources != nil {
		k.Resources, _ = apiValue(st.Resources, f, c, "resources").([]any)
	}
	return Event(c, ts, a, k)
}

// apiStepSource is the eventSource of a step's record: another service's API when it went to one (api), the one
// a role another service assumes called, else the spec's own. The role's service names the service whose API
// the code calls (a Lambda function's calls go to the spec's own service), or, when the spec says so, another
// one (an EC2 instance's agent reads SSM: keyed by EC2, the records are SSM's).
func apiStepSource(spec *apispec.Spec, st apiStep) string {
	switch {
	case st.Api != "":
		return st.Api
	case st.Service != "" && spec.Services[st.Service].AssumedBy != "":
		if src := spec.Services[st.Service].Source; src != "" {
			return src
		}
		return st.Service
	}
	return spec.Source
}

// apiScoped is a record whose userIdentity is the scope alone (Step.Identity scope): the type, the account and
// an empty inScopeOf, without the session, as Systems Manager's agent logs its OpenDataChannel on a session's
// data channel; the user agent names the service and there is no tlsDetails.
func apiScoped(a *Actor, src string) *Actor {
	b := *a
	b.Kind = "service"
	b.UA = src
	b.Identity = map[string]any{"type": "AssumedRole", "accountId": str(a.Identity, "accountId"), "inScopeOf": map[string]any{}}
	return &b
}

// apiFrom is a record of a service's role that AWS's network made (Step.Source AWS Internal): the source and
// the user agent say so. The record keeps its tlsDetails, naming the host the spec gives (Step.Host), as the
// capture's does: the agent of an instance opens its control channel from AWS's network, on SSM's message gateway.
func apiFrom(a *Actor, source string) *Actor {
	b := *a
	b.IP, b.UA = source, source
	return &b
}

// apiIssued is an instance's agent registering the instance (Step.Issuer), before the instance profile's
// credentials reached it: the same session under the issuer the spec names (aws:ec2-instance, whose
// principalId is the account and its name), as Systems Manager logs RegisterManagedInstance.
func apiIssued(a *Actor, account, principal string) *Actor {
	b := *a
	name := strings.TrimPrefix(principal, account+":")
	_, session, _ := strings.Cut(str(a.Identity, "principalId"), ":")
	ctx := cloneMap(sub(a.Identity, "sessionContext"))
	ctx["sessionIssuer"] = issuer("Role", principal, "arn:aws:iam::"+account+":role/"+name, account, name)
	b.Identity = cloneMap(a.Identity)
	b.Identity["principalId"] = principal + ":" + session
	b.Identity["arn"] = "arn:aws:sts::" + account + ":assumed-role/" + name + "/" + session
	b.Identity["sessionContext"] = ctx
	return &b
}

// apiStep is one record of a spec's run as the replay lists it.
type apiStep struct {
	apispec.Step
	call  bool // the call's own record, else one logged after a call
	asked bool // a record after the call carries the call's requestID ({call}): the run draws it before the call's record
}

// apiSteps lists the records of a spec in order: those logged before the first call (the managed instance's
// registration and reports), then each call and the records logged after it. A record that repeated in a row
// in the capture (a waiter polling) is kept up to apispec.MaxRepeats times: the polling shows, without taking
// hundreds of slots. Each record's Pause is the seconds the capture had before it. A record after a call that
// names no caller is the call's caller's own (the spec leaves it out), and is replayed as that caller.
func apiSteps(spec *apispec.Spec) []apiStep {
	var out []apiStep
	for _, b := range spec.Before {
		out = append(out, apiRepeated(b)...)
	}
	for _, call := range spec.Calls {
		own := apiStep{Step: call.Step, call: true}
		var after []apiStep
		for _, a := range call.After {
			if a.Caller == "" {
				a.Caller = call.Caller
			}
			if parts, ok := a.RequestID.(apispec.Parts); ok && slices.Contains(parts, any(apispec.Ref("call"))) {
				own.asked = true
			}
			after = append(after, apiRepeated(a)...)
		}
		out = append(out, own)
		out = append(out, after...)
	}
	return out
}

// apiRepeated is a record of the spec as many times as the replay keeps it: once at least, and up to
// apispec.MaxRepeats when it repeated in a row in the capture.
func apiRepeated(st apispec.Step) []apiStep {
	out := make([]apiStep, min(max(st.Count, 1), apispec.MaxRepeats))
	for i := range out {
		out[i] = apiStep{Step: st}
	}
	return out
}

// apiRoleARN is the ARN of a role's identity in a session: what userIdentity.arn says of a service's role's
// records, and what a service principal's AssumeRole returns as the credentials' assumedRoleUser.arn.
func apiRoleARN(account, role, session string) string {
	return "arn:aws:sts::" + account + ":assumed-role/" + role + "/" + session
}

// apiAssumedRoles names the roles the service principals assume by the id their AssumeRole responses give them
// (the {iN} that starts assumedRoleId): a {rN} the run draws, or a constant such as a service-linked role's. A
// response that places the ARN as {caller} names the role by that id alone, which another response names.
func apiAssumedRoles(steps []apiStep) map[apispec.Ref]string {
	named := map[apispec.Ref]string{}
	for _, st := range steps {
		if user := apiAssumedUser(st); user != nil {
			if refs := apispec.Refs(user["assumedRoleId"]); len(refs) > 0 {
				if name := apiAssumedRoleName(user["arn"]); name != "" {
					named[refs[0]] = name
				}
			}
		}
	}
	return named
}

// apiAssumedKey is the {iN} of the access key a service principal's AssumeRole returned, "" when it names none.
func apiAssumedKey(st apiStep) string {
	resp, _ := st.Response.(map[string]any)
	creds, _ := resp["credentials"].(map[string]any)
	if keys := apispec.Refs(creds["accessKeyId"]); len(keys) > 0 {
		return string(keys[0])
	}
	return ""
}

// apiAssumedUser is the assumedRoleUser block of a service principal's AssumeRole response, which names the
// role assumed; nil for any other step.
func apiAssumedUser(st apiStep) map[string]any {
	resp, _ := st.Response.(map[string]any)
	user, _ := resp["assumedRoleUser"].(map[string]any)
	if st.Principal == "" || user == nil {
		return nil
	}
	return user
}

// apiAssumedRoleName is the role an AssumeRole response's assumedRoleUser.arn names: a {rN} the run draws, or a
// constant (a service-linked role's name); "" when the ARN is {caller}.
func apiAssumedRoleName(arn any) string {
	parts, ok := arn.(apispec.Parts)
	if !ok {
		return ""
	}
	for i, p := range parts {
		lit, ok := p.(string)
		if !ok || !strings.Contains(lit, "assumed-role/") {
			continue
		}
		name := lit[strings.LastIndex(lit, "assumed-role/")+len("assumed-role/"):]
		if name == "" && i+1 < len(parts) {
			if r, ok := parts[i+1].(apispec.Ref); ok {
				return "{" + string(r) + "}"
			}
		}
		if j := strings.IndexByte(name, '/'); j >= 0 {
			name = name[:j]
		}
		return name
	}
	return ""
}

// apiAssumedSession is the session an AssumeRole response's assumedRoleId names, after the role's id.
func apiAssumedSession(id any, names, ids map[string]string) string {
	parts, ok := id.(apispec.Parts)
	if !ok {
		return ""
	}
	var session strings.Builder
	started := false
	for _, p := range parts {
		switch x := p.(type) {
		case string:
			if !started {
				if j := strings.IndexByte(x, ':'); j >= 0 {
					started, x = true, x[j+1:]
				} else {
					continue
				}
			}
			session.WriteString(x)
		case apispec.Ref:
			if started {
				session.WriteString(apiRef("{"+string(x)+"}", names, ids, ""))
			}
		}
	}
	return session.String()
}

// apiHoldsCaller says whether a step's blocks place {caller}: the ARN of the identity its own records
// authenticate with or, for a service principal's AssumeRole, the one its credentials are for.
func apiHoldsCaller(st apiStep) bool {
	for _, block := range []any{st.Params, st.Response, st.Resources, st.Details, st.Additional} {
		if slices.Contains(apispec.Refs(block), apispec.Ref("caller")) {
			return true
		}
	}
	return false
}

// apiService is an AWS service acting in the account through its service-linked role, in a session: the role's
// id is rid and its credentials' key k (apiRun draws them for a record of its own, as the captures of RDS, KMS
// and SSM show each such record with its own session start and key, or takes them from the AssumeRole the
// service principal made for the role and session, as ECS's capture shows). The role is under
// aws-service-role/<path>, the service's DNS name unless the spec says otherwise (KMS's multi-region keys act
// through mrk.kms.amazonaws.com). The record's shape is the one AutoScaling documents: invokedBy, the service's
// host as source and user agent, no tlsDetails.
func apiService(account, svc, path, role, session, rid, k string) *Actor {
	if path == "" {
		path = svc
	}
	return &Actor{Kind: "service", IP: svc, UA: svc, AccessKey: k,
		Attribution: sdk.Attribution{Kind: "aws_service", Value: svc, Confidence: "high"},
		Identity: map[string]any{
			"type": "AssumedRole", "principalId": rid + ":" + session,
			"arn":       apiRoleARN(account, role, session),
			"accountId": account, "accessKeyId": k,
			"sessionContext": map[string]any{
				"sessionIssuer": issuer("Role", rid, "arn:aws:iam::"+account+":role/aws-service-role/"+path+"/"+role, account, role),
				"attributes":    attrs("", "false")},
			"invokedBy": svc}}
}

// internalCaller is what a service event logs as its source, its user agent and its invokedBy (userIdentity
// holds the account and it alone): KMS's RotateKey, as KMS documents it.
const internalCaller = "AWS Internal"

// apiInternal is a service event of an AWS service (KMS rotating a key on demand, Secrets Manager replicating
// or deleting a secret): a record by no principal, under the name the spec says the service acts in (KMS's AWS
// Internal, Secrets Manager's own DNS name), with serviceEventDetails or additionalEventData.
func apiInternal(account, svc, via string) *Actor {
	if via == "" {
		via = internalCaller
	}
	return &Actor{Kind: "service", IP: via, UA: via,
		Attribution: sdk.Attribution{Kind: "aws_service", Value: svc, Confidence: "high"},
		Identity:    map[string]any{"accountId": account, "invokedBy": via}}
}

// apiPrincipal is a call a service principal makes in its own name (Step.Principal: ECS and ECS Tasks assuming
// a role before they act, once from AWS Internal): userIdentity is the type AWSService and invokedBy names the
// service, which is also the source address and the user agent; there is no session, no tlsDetails. The label
// attributes the record to the service whose run it is in (source, the spec's eventSource).
func apiPrincipal(principal, source string) *Actor {
	return &Actor{Kind: "service", IP: principal, UA: principal,
		Attribution: sdk.Attribution{Kind: "aws_service", Value: source, Confidence: "high"},
		Identity:    map[string]any{"type": "AWSService", "invokedBy": principal}}
}

// apiAssumed is code a service runs in the account with a role it assumes for it (a Service with AssumedBy):
// the rotation Lambda function Secrets Manager invokes, in a session named after the function, an EC2
// instance's agent, in a session named after the instance, or the roles ECS assumes for a task, in a session
// named after the task (the id the run drew for the service's session), as workload in actors.go (AssumedRole,
// no invokedBy: the code made the call). session is the record's own, rid the role's id, k the key of the
// session's credentials and ip the address the code calls from (apiRun chooses them). The credentials are issued
// to the instance or the task (userIdentity.inScopeOf, the shape the spec names, which says the record's own
// session where the entry's names the first) and reach an instance as sessionContext.ec2RoleDelivery says
// (2.0). The user agent is the SDK's.
func apiAssumed(c *sdk.Ctx, account, region string, spec *apispec.Spec, s apispec.Service, names, ids map[string]string, session, rid, k, ip string) *Actor {
	role := apiRef(s.Role, names, ids, "")
	ctx := map[string]any{
		"sessionIssuer": issuer("Role", rid, "arn:aws:iam::"+account+":role/"+role, account, role),
		"attributes":    attrs("", "false")}
	if s.RoleDelivery != "" {
		ctx["ec2RoleDelivery"] = s.RoleDelivery
	}
	ident := map[string]any{
		"type": "AssumedRole", "principalId": rid + ":" + session,
		"arn":       apiRoleARN(account, role, session),
		"accountId": account, "accessKeyId": k,
		"sessionContext": ctx}
	if s.InScopeOf != "" {
		scopeIDs := ids
		if ph := strings.Trim(s.Session, "{}"); strings.HasPrefix(s.Session, "{i") { // the scope names the session's instance or task: this record's own
			scopeIDs = maps.Clone(ids)
			scopeIDs[ph] = session
		}
		ident["inScopeOf"] = apiObject(spec.Shapes[s.InScopeOf], &apiFill{account: account, region: region, names: names, ids: scopeIDs}, c)
	}
	return &Actor{Kind: "workload", IP: ip, UA: sdkUA, AccessKey: k,
		Attribution: sdk.Attribution{Kind: "aws_service", Value: s.AssumedBy, Confidence: "high"},
		Identity:    ident}
}

// apiRef is the value of a service's role or session as the spec says it: a name of the run, the id drawn for
// its placeholder, or the caller's session name ({caller-session}).
func apiRef(v string, names, ids map[string]string, callerSession string) string {
	switch {
	case v == "{caller-session}":
		if callerSession == "" {
			panic("aws: {caller-session} for a role whose caller has no session")
		}
		return callerSession
	case strings.HasPrefix(v, "{i"):
		return ids[strings.Trim(v, "{}")]
	case strings.HasPrefix(v, "{r"):
		return names[strings.Trim(v, "{}")]
	}
	return v
}

// apiSessionName is the session name in a caller's assumed-role ARN
// (arn:aws:sts::<account>:assumed-role/<role>/<session>): what {caller-session} becomes in the records of the
// call it made; "" for a caller without a session (an IAM user).
func apiSessionName(a *Actor) string {
	_, rest, ok := strings.Cut(str(a.Identity, "arn"), ":assumed-role/")
	if !ok {
		return ""
	}
	return rest[strings.LastIndexByte(rest, '/')+1:]
}

// apiVia is the caller of a record the service logs as made through itself (userIdentity.invokedBy names the
// service, and sourceIPAddress and userAgent are its host, with no tlsDetails): the caller keeps its identity
// and attribution. RDS logs its proxy calls this way, and IAM the service-linked role ECS asked for it (the
// host then is aws-called-via-override.ecs.amazonaws.com).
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
	assumed := map[string]*Actor{}       // a service's role in a session, by entry and session: the actor its records use now
	var roleNames map[apispec.Ref]string // the roles the service principals assume, by the id their AssumeRole responses name
	var names, ids map[string]string
	var callID string // the requestID drawn for the last call whose records name it ({call})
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
			roleNames = apiAssumedRoles(steps)
			return wrapAssume(rec, a, ts, account, scn{}), 0, false
		}
		if pos >= len(steps) {
			return sdk.Ev{}, 0, true
		}
		st := steps[pos]
		a := ci
		if st.call && st.asked {
			callID = c.UUID() // the call's own requestID, which the records after it carry
		}
		// callerOf is whose call's records a step holds: its session is {caller-session}, its ARN {caller}.
		callerOf := func(s apiStep) *Actor {
			switch {
			case s.Caller == "restricted" && denied != nil:
				return denied
			case s.Caller != "" && s.Caller != "ci" && users[s.Caller] != nil:
				return users[s.Caller]
			}
			return ci
		}
		callerSession := apiSessionName(callerOf(st))
		// roleSession is the session a service's role acts in for a step: the step's, else the service's.
		roleSession := func(s apiStep) string {
			return apiRef(firstNonEmpty(s.Session, spec.Services[s.Service].Session), names, ids, apiSessionName(callerOf(s)))
		}
		var assumedARN string // the ARN of the identity a service principal's AssumeRole returns credentials for ({caller} in its response)
		switch {
		case st.Event != "":
			a = apiInternal(account, st.Service, st.Via)
		case st.Principal != "":
			a = apiPrincipal(st.Principal, spec.Source)
			user := apiAssumedUser(st)
			refs := apispec.Refs(user["assumedRoleId"])
			if len(refs) == 0 || roleNames[refs[0]] == "" {
				break
			}
			role, session := roleNames[refs[0]], apiAssumedSession(user["assumedRoleId"], names, ids)
			if apiHoldsCaller(st) {
				assumedARN = apiRoleARN(account, apiRef(role, names, ids, ""), session)
			}
			// From here on, the records of every entry of this role in this session carry the role's id and the key
			// this AssumeRole returned, and their session began with it: the role's next AssumeRole for the session
			// replaces them, as the capture's do (no look-ahead: a record before the first keeps its own draw).
			rid, k := ids[string(refs[0])], ids[apiAssumedKey(st)]
			if rid == "" || k == "" {
				break
			}
			for _, entry := range slices.Sorted(maps.Keys(spec.Services)) {
				svc := spec.Services[entry]
				if svc.Role != role {
					continue
				}
				var r *Actor
				if svc.AssumedBy != "" {
					// the address is the instance's or the task's the session is named after: both roles of a task call from it
					r = apiAssumed(c, account, region, spec, svc, names, ids, session, rid, k, c.StableIPIn(c.World.Net.Servers, "api-session-ip", account, session))
				} else {
					r = apiService(account, entry, svc.Path, apiRef(svc.Role, names, ids, ""), session, rid, k)
				}
				r.started = sdk.ISO(ts, false)
				assumed[entry+"\x00"+session] = r
			}
		case st.Service != "":
			svc, session := spec.Services[st.Service], roleSession(st)
			id := st.Service + "\x00" + session
			if assumed[id] == nil && svc.AssumedBy == "" {
				// A service-linked role no AssumeRole has named yet: a session of its own for each record.
				a = apiService(account, st.Service, svc.Path, svc.Role, session, "AROA"+"EXAMPLE"+c.StableB32(10, "role-id", account, svc.Role), key(c, true))
				break
			}
			if assumed[id] == nil {
				// A role no AssumeRole has named yet: one actor for the role in the session, its id, key and address
				// drawn per role (and per session past the entry's own), so its session lasts the run.
				seed := []string{account, apiRef(svc.Role, names, ids, "")}
				if session != apiRef(svc.Session, names, ids, "") {
					seed = append(seed, session)
				}
				rid := "AROA" + "EXAMPLE" + c.StableB32(10, append([]string{"api-function-role-id"}, seed...)...)
				k := "ASIA" + "EXAMPLE" + c.StableB32(9, append([]string{"api-function-key"}, seed...)...)
				assumed[id] = apiAssumed(c, account, region, spec, svc, names, ids, session, rid, k,
					c.StableIPIn(c.World.Net.Servers, append([]string{"api-function-ip"}, seed...)...))
			}
			a = assumed[id]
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
		if st.Via != "" && st.Event == "" {
			a = apiVia(a, st.Via)
		}
		pos++
		renewed = false
		var gap float64
		if pos < len(steps) {
			gap = float64(steps[pos].Pause)
		}
		return apiRecord(c, ts, spec, st, a, account, region, began, names, ids, callID, callerSession, assumedARN), gap, pos >= len(steps)
	}
}

// apiServiceNames are the console names of the services with a captured run, and of STS, whose API a service
// principal's own calls (AssumeRole) go to.
var apiServiceNames = map[string]string{
	"iam":            "IAM",
	"kms":            "AWS KMS",
	"ec2":            "Amazon EC2",
	"rds":            "Amazon RDS",
	"secretsmanager": "AWS Secrets Manager",
	"ssm":            "AWS Systems Manager",
	"ecs":            "Amazon ECS",
	"sts":            "AWS Security Token Service",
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

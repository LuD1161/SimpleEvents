package aws

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/apispec"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// An IAM user's id and an access key id carry their type in the first four letters.
var (
	apiUserID = regexp.MustCompile(`^AIDA[A-Z2-7]{17}$`)
	apiKeyID  = regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`)
)

// apiDrive runs one API run of service to its end from start, a slot every twelve seconds plus the pause each
// record asks for, and returns its events in order.
func apiDrive(service string, seed int64, repo int, account, region string, start float64) ([]sdk.Ev, error) {
	return apiDriveEvery(service, seed, repo, account, region, start, 12)
}

// apiDriveEvery is apiDrive with the seconds between two slots: twelve as in a default run, or hours when -n
// leaves the source few slots.
func apiDriveEvery(service string, seed int64, repo int, account, region string, start, every float64) ([]sdk.Ev, error) {
	c := sdktest.Ctx(seed)
	next := apiRun(service, repo, account, region)
	var out []sdk.Ev
	for ts, i := start, 0; i < 100000; i++ {
		e, gap, done := next(c, ts)
		if e.Record != nil {
			out = append(out, e)
		}
		if done {
			return out, nil
		}
		ts += every + gap
	}
	return out, fmt.Errorf("%s: the run did not end", service)
}

func mustDrive(t *testing.T, service string, seed int64, repo int, account, region string) []sdk.Ev {
	t.Helper()
	evs, err := apiDrive(service, seed, repo, account, region, apiSweepStart)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

// apiShapeError says how a built block differs from the shape it was built from: the same keys, indexes and
// literals, and a string where the shape has placeholders, holding every literal part in order and something
// for every placeholder.
func apiShapeError(shape, got any, path string) string {
	switch s := shape.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return fmt.Sprintf("%s: not an object", path)
		}
		if len(s) != len(g) {
			return fmt.Sprintf("%s: %d keys, want %d", path, len(g), len(s))
		}
		keys := make([]string, 0, len(s))
		for k := range s {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		// The key of a map's entry can be a placeholder ({r3}, the label of an encryption context is a name of
		// the run): it stands for a key of the record the shape does not name itself. A placeholder key the shape
		// gives a literal takes the entry holding that value ({"{r6}": "{r1}", "{r7}": "1"}); the others take what
		// is left, in order.
		var free []string
		for k := range g {
			if _, named := s[k]; !named {
				free = append(free, k)
			}
		}
		sort.Strings(free)
		used, claimed := make([]bool, len(free)), map[string]int{}
		for _, k := range keys {
			if _, named := g[k]; named {
				continue
			}
			if lit, ok := scalar(s[k]); ok {
				for i, f := range free {
					if v, ok := scalar(g[f]); !used[i] && ok && v == lit {
						used[i], claimed[k] = true, i
						break
					}
				}
			}
		}
		for _, k := range keys {
			x, ok := g[k]
			if !ok {
				if _, ph := apispec.KeyRef(k); !ph || len(free) == 0 {
					return fmt.Sprintf("%s: no %s", path, k)
				}
				i, ok := claimed[k]
				for !ok && i < len(free) && used[i] {
					i++
				}
				if i == len(free) {
					return fmt.Sprintf("%s: no key left for %s", path, k)
				}
				x, used[i] = g[free[i]], true
			}
			if e := apiShapeError(s[k], x, path+"."+k); e != "" {
				return e
			}
		}
	case []any:
		g, ok := got.([]any)
		if !ok {
			return fmt.Sprintf("%s: not a list", path)
		}
		if len(s) != len(g) {
			return fmt.Sprintf("%s: %d items, want %d", path, len(g), len(s))
		}
		for i := range s {
			if e := apiShapeError(s[i], g[i], path+"["+strconv.Itoa(i)+"]"); e != "" {
				return e
			}
		}
	case nil:
		if got != nil {
			return fmt.Sprintf("%s: want null, got %v", path, got)
		}
	case apispec.Parts:
		if len(s) == 1 {
			if r, isRef := s[0].(apispec.Ref); isRef && apispec.RefKind(r) == "epoch-ms" { // a JSON number of milliseconds
				if n, isNum := got.(int64); isNum && n > 1e12 {
					return ""
				}
				return fmt.Sprintf("%s: want a time in milliseconds, got %v", path, got)
			}
		}
		g, ok := got.(string)
		if !ok {
			return fmt.Sprintf("%s: want a string, got %v", path, got)
		}
		// Every literal in order, each after a placeholder at least one character further on.
		at, need := 0, 0
		for _, p := range s {
			lit, isText := p.(string)
			if !isText {
				need = 1
				continue
			}
			j := strings.Index(g[at+need:], lit)
			if j < 0 {
				return fmt.Sprintf("%s: %q lacks %q", path, g, lit)
			}
			at, need = at+need+j+len(lit), 0
		}
		if need == 1 && at >= len(g) {
			return fmt.Sprintf("%s: %q has nothing for a placeholder", path, g)
		}
	default:
		if !reflect.DeepEqual(shape, got) {
			return fmt.Sprintf("%s: got %v, want %v", path, got, shape)
		}
	}
	return ""
}

var (
	uuidRe      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digits12Re  = regexp.MustCompile(`\b[0-9]{12}\b`)
	captureRe   = regexp.MustCompile(`ctcov`)
	ipLiteralRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

// apiLeaks are strings of a value that look captured: an account id that is not one of the run's or the
// documentation's, a capture name, or (in a shape) a UUID.
func apiLeaks(v any, accounts map[string]bool, path string, out *[]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			apiLeaks(x, accounts, path+"."+k, out)
		}
	case []any:
		for i, x := range t {
			apiLeaks(x, accounts, path+"["+strconv.Itoa(i)+"]", out)
		}
	case string:
		if captureRe.MatchString(t) {
			*out = append(*out, path+": capture name")
		}
		for _, m := range digits12Re.FindAllString(t, -1) {
			if !accounts[m] {
				*out = append(*out, path+": account id "+m)
			}
		}
		if uuidRe.MatchString(t) {
			*out = append(*out, path+": UUID "+t)
		}
		if ipLiteralRe.MatchString(t) {
			*out = append(*out, path+": address "+t)
		}
	}
}

// apiLeaksShape applies apiLeaks to the literal leaves of a record block: a leaf the shape draws (a Parts of
// placeholders and reviewed text) is the run's own, and the literals are the spec's.
func apiLeaksShape(shape, v any, accounts map[string]bool, path string, out *[]string) {
	switch s := shape.(type) {
	case nil, apispec.Parts:
	case map[string]any:
		m, _ := v.(map[string]any)
		for k, x := range s {
			apiLeaksShape(x, m[k], accounts, path+"."+k, out)
		}
		for k := range m { // a key the shape holds as a placeholder
			if _, named := s[k]; !named {
				apiLeaks(k, accounts, path, out)
			}
		}
	case []any:
		l, _ := v.([]any)
		for i, x := range s {
			if i < len(l) {
				apiLeaksShape(x, l[i], accounts, path+"["+strconv.Itoa(i)+"]", out)
			}
		}
	default:
		apiLeaks(v, accounts, path, out)
	}
}

// scalar is a string, number or bool as text that equals its own kind only (a shape's numbers are float64, a
// record's can be an int), for pairing the entries of a map with the shape's keys.
func scalar(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return "s" + t, true
	case float64:
		return "n" + strconv.FormatFloat(t, 'g', -1, 64), true
	case int:
		return "n" + strconv.Itoa(t), true
	case bool:
		return strconv.FormatBool(t), true
	}
	return "", false
}

func apiKeys(rec map[string]any) []string {
	keys := make([]string, 0, len(rec))
	for k := range rec {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// apiIDShape says whether s is an id of the spec's kind: the captured prefix and N characters of the captured
// kind (hex, a UUID, base32, lowercase, digits).
func apiIDShape(id apispec.ID, s string) bool {
	if !strings.HasPrefix(s, id.Prefix) {
		return false
	}
	s = s[len(id.Prefix):]
	switch id.Kind {
	case "hex":
		return len(s) == id.N && strings.Trim(s, "0123456789abcdef") == ""
	case "uuid":
		return uuidRe.MatchString(s)
	case "base32":
		return len(s) == id.N && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == ""
	case "lower":
		return len(s) == id.N && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789") == ""
	case "digits":
		return len(s) == id.N && strings.Trim(s, "0123456789") == ""
	}
	return len(s) == id.N || id.N == 0
}

// apiWantHost is the clientProvidedHostHeader of a step's record: the host the spec names (Step.Host, the Region
// filled), else the eventSource's own endpoint.
func apiWantHost(st apiStep, source, region string) string {
	if st.Host != nil {
		return apiMessage(st.Host, &apiFill{region: region}, sdktest.Ctx(11))
	}
	return apiHost(source, region)
}

// apiRunRecords checks each record of a run against the step of the spec it replays: the top-level keys, the
// error code, the shape of both blocks, the message template and the host tlsDetails names.
func apiRunRecords(t *testing.T, service string, spec *apispec.Spec, evs []sdk.Ev, account string) map[string]int {
	t.Helper()
	w := sdktest.World()
	accounts := map[string]bool{account: true, w.AWSProd: true}
	for _, a := range sanity.DocumentationAccounts {
		accounts[a] = true
	}
	steps := apiSteps(spec)
	emitted := map[string]int{}
	users := map[string]map[string]any{} // the identity of each IAM user among the callers, as first met
	lastCallID := ""                     // the requestID of the last call's own record, which its children carry
	callerARN := map[string]string{}     // each caller's ARN as its latest own record shows it
	if len(evs) == 0 || str0(rec(evs[0]), "eventName") != "AssumeRoleWithWebIdentity" {
		t.Fatalf("%s: the run does not start with the OIDC session", service)
	}
	k := 0
	for i := 1; i < len(evs); i++ {
		rec := rec(evs[i])
		// The job's own STS records are no step: a new session (AssumeRoleWithWebIdentity, whatever step comes next) and
		// the AssumeRole into the role without permissions; a service principal's own AssumeRole is a step, checked below.
		if str(rec, "eventSource") == "sts.amazonaws.com" && (str(rec, "eventName") == "AssumeRoleWithWebIdentity" || k >= len(steps) || steps[k].Principal == "") {
			next := "the end of the spec"
			if k < len(steps) {
				next = "the step " + steps[k].Op
			}
			switch {
			case str(rec, "eventName") == "AssumeRoleWithWebIdentity":
				emitted["AssumeRoleWithWebIdentity"]++ // the session expired between two slots: a new one
			case str(rec, "eventName") == "AssumeRole" && k < len(steps) && steps[k].Caller == "restricted":
				emitted["AssumeRole"]++
			default:
				t.Fatalf("%s: record %d is %s, want %s", service, i, str(rec, "eventName"), next)
			}
			continue
		}
		if k >= len(steps) {
			t.Fatalf("%s: record %d (%s) is beyond the spec", service, i, str(rec, "eventName"))
		}
		st := steps[k]
		k++
		emitted[st.Op]++
		where := fmt.Sprintf("%s record %d (%s)", service, i, st.Op)
		if str(rec, "eventSource") != apiStepSource(spec, st) || str(rec, "eventName") != st.Op {
			t.Fatalf("%s: is %s %s", where, str(rec, "eventSource"), str(rec, "eventName"))
		}
		if want := spec.Keysets[st.Keys]; !reflect.DeepEqual(apiKeys(rec), want) {
			t.Errorf("%s: keys %v, want %v", where, apiKeys(rec), want)
		}
		if got := str(rec, "errorCode"); got != st.Error {
			t.Errorf("%s: errorCode %q, want %q", where, got, st.Error)
		}
		if e := apiShapeError(st.Params, rec["requestParameters"], where+".requestParameters"); e != "" {
			t.Errorf("%s: %s", service, e)
		}
		if e := apiShapeError(st.Response, rec["responseElements"], where+".responseElements"); e != "" {
			t.Errorf("%s: %s", service, e)
		}
		if e := apiShapeError(st.Resources, rec["resources"], where+".resources"); e != "" {
			t.Errorf("%s: %s", service, e)
		}
		if e := apiShapeError(st.Details, rec["serviceEventDetails"], where+".serviceEventDetails"); e != "" {
			t.Errorf("%s: %s", service, e)
		}
		if e := apiShapeError(st.Additional, rec["additionalEventData"], where+".additionalEventData"); e != "" {
			t.Errorf("%s: %s", service, e)
		}
		if st.Region != "" { // logged in another Region of the run: one the world configured
			reg := str(rec, "awsRegion")
			if !slices.Contains(w.AWSRegions, reg) {
				t.Errorf("%s: awsRegion %q", where, reg)
			}
			if len(w.AWSRegions) < 2 {
				t.Errorf("%s: the world has one Region, so a replica's Region is not tested", where)
			}
			// The resources the record names live in its own Region: the key ARN of a replica names the
			// Region the record says it was logged in.
			for _, arn := range apiRegionalARNs(rec["resources"]) {
				if got := strings.Split(arn, ":")[3]; got != reg {
					t.Errorf("%s: resource %s is in %s, the record in %s", where, arn, got, reg)
				}
			}
		}
		if st.Event != "" { // a service event: the account alone as principal, under the name the spec says, no tlsDetails, and a requestID only when the record has one (the call's own, one the service composed, or a UUID of its own)
			ident := sub(rec, "userIdentity")
			via := st.Via
			if via == "" {
				via = internalCaller
			}
			if str(rec, "eventType") != st.Event || (rec["requestID"] != nil) != slices.Contains(spec.Keysets[st.Keys], "requestID") || rec["tlsDetails"] != nil ||
				str(rec, "sourceIPAddress") != via || str(rec, "userAgent") != via ||
				len(ident) != 2 || str(ident, "accountId") != account || str(ident, "invokedBy") != via {
				t.Errorf("%s: service event %v", where, rec)
			}
		}
		if st.Principal != "" { // a service principal's own call: the type and invokedBy, which is also the source address and the user agent; no session, no tlsDetails
			ident := sub(rec, "userIdentity")
			if str(rec, "eventType") != "AwsApiCall" || len(ident) != 2 || str(ident, "type") != "AWSService" || str(ident, "invokedBy") != st.Principal ||
				str(rec, "sourceIPAddress") != st.Principal || str(rec, "userAgent") != st.Principal || rec["tlsDetails"] != nil {
				t.Errorf("%s: a service principal's record: %v", where, rec)
			}
		}
		if st.Message != nil {
			if e := apiShapeError(st.Message, rec["errorMessage"], where+".errorMessage"); e != "" {
				t.Errorf("%s: %s", service, e)
			}
		}
		// A record whose requestID the service did not compose carries a UUID of its own (a service event that
		// logs none is checked above), except a child of the call or a record the service logs under the call's
		// requestID, which carries it: alone, or before what the service composed.
		rid := str(rec, "requestID")
		if parts, ok := st.RequestID.(apispec.Parts); ok && slices.Contains(parts, any(apispec.Ref("call"))) {
			if lastCallID == "" || rid != lastCallID && !strings.HasPrefix(rid, lastCallID+":") {
				t.Errorf("%s: requestID %q does not carry the call's %q", where, rid, lastCallID)
			}
		} else if st.RequestID == nil && (st.Event == "" || rec["requestID"] != nil) && (rec["requestID"] == nil || !uuidRe.MatchString(rid) || rid == lastCallID) {
			t.Errorf("%s: requestID %q is not a UUID of its own", where, rid)
		}
		if st.call {
			lastCallID = rid
		}
		if ident := sub(rec, "userIdentity"); st.Event == "" && st.Service == "" && st.Principal == "" { // a record of a caller's own session
			if st.Via != "" {
				// Through a name (the role is the caller's own, the session may have been renewed since its last
				// record): another service's API through this one (invokedBy is the service), this service's own API
				// under AWS Internal or a service of its own (EC2's image service deleting a snapshot for the caller):
				// invokedBy, the source and the user agent name it, and there is no tlsDetails.
				if str(rec, "eventType") != "AwsApiCall" || str(ident, "invokedBy") != st.Via || str(ident, "arn") != callerARN[st.Caller] ||
					str(rec, "sourceIPAddress") != st.Via || str(rec, "userAgent") != st.Via || rec["tlsDetails"] != nil {
					t.Errorf("%s: a call through %s under %v", where, st.Via, ident)
				}
			} else if str(ident, "invokedBy") == "" && str(ident, "type") == "AssumedRole" {
				callerARN[st.Caller] = str(ident, "arn")
			}
		}
		if ident := sub(rec, "userIdentity"); st.Identity != "" {
			// The scope alone as the identity: the type, the account and an empty inScopeOf, without a session; the
			// service as the user agent, from the role's address, no tlsDetails (SSM's OpenDataChannel).
			scope := sub(ident, "inScopeOf")
			if len(ident) != 3 || str(ident, "type") != "AssumedRole" || str(ident, "accountId") != account || scope == nil || len(scope) != 0 ||
				str(rec, "userAgent") != str(rec, "eventSource") || rec["tlsDetails"] != nil {
				t.Errorf("%s: the scope alone is not the identity: %v", where, rec)
			}
		}
		if st.Source != "" && (str(rec, "sourceIPAddress") != st.Source || str(rec, "userAgent") != st.Source) {
			t.Errorf("%s: not made from %s: source %q, agent %q", where, st.Source, str(rec, "sourceIPAddress"), str(rec, "userAgent"))
		}
		if host := str(sub(rec, "tlsDetails"), "clientProvidedHostHeader"); host != "" && host != apiWantHost(st, str(rec, "eventSource"), str(rec, "awsRegion")) {
			t.Errorf("%s: tlsDetails names %s", where, host)
		}
		if st.Issuer != nil { // the issuer the spec names, and the session under it
			ident := sub(rec, "userIdentity")
			is := sub(sub(ident, "sessionContext"), "sessionIssuer")
			principal, name := str(is, "principalId"), str(is, "userName")
			_, session, _ := strings.Cut(str(ident, "principalId"), principal+":") // the session follows the issuer's principalId, colons and all
			if str(is, "type") != "Role" || principal != account+":"+name || str(is, "arn") != "arn:aws:iam::"+account+":role/"+name ||
				str(ident, "principalId") != principal+":"+session || str(ident, "arn") != "arn:aws:sts::"+account+":assumed-role/"+name+"/"+session {
				t.Errorf("%s: the issuer of the registration: %v", where, ident)
			}
		}
		if rec["vpcEndpointId"] != nil { // KMS names the endpoint a call came through: the service, or AWS Internal
			want := st.Endpoint
			if want == "" {
				want = str(sub(rec, "userIdentity"), "invokedBy")
			}
			if str(rec, "vpcEndpointId") != want || str(rec, "vpcEndpointAccountId") != want || !uuidRe.MatchString(str0(rec, "sharedEventID")) ||
				str0(rec, "sharedEventID") == str(rec, "eventID") {
				t.Errorf("%s: endpoint %v / %v, sharedEventID %v", where, rec["vpcEndpointId"], rec["vpcEndpointAccountId"], rec["sharedEventID"])
			}
		}
		if rec["sharedEventID"] != nil && (!uuidRe.MatchString(str0(rec, "sharedEventID")) || str0(rec, "sharedEventID") == str(rec, "eventID")) {
			t.Errorf("%s: sharedEventID %v is not a UUID of its own", where, rec["sharedEventID"])
		}
		var leaks []string
		apiLeaksShape(st.Params, rec["requestParameters"], accounts, where, &leaks)
		apiLeaksShape(st.Response, rec["responseElements"], accounts, where, &leaks)
		apiLeaksShape(st.Resources, rec["resources"], accounts, where, &leaks)
		apiLeaksShape(st.Details, rec["serviceEventDetails"], accounts, where, &leaks)
		apiLeaksShape(st.Additional, rec["additionalEventData"], accounts, where, &leaks)
		if len(leaks) > 0 {
			t.Errorf("%s: %s", service, strings.Join(leaks, "; "))
		}
		ident := sub(rec, "userIdentity")
		if spec.Users[st.Caller].Name != "" { // the user the run created: one identity for all of its records
			if first, seen := users[st.Caller]; seen {
				if !reflect.DeepEqual(ident, first) {
					t.Errorf("%s: the user's identity changed from %v", where, first)
				}
			} else {
				users[st.Caller] = ident
				if name := str(ident, "userName"); str(ident, "type") != "IAMUser" || str(ident, "accountId") != account ||
					str(ident, "arn") != "arn:aws:iam::"+account+":user/"+name ||
					!apiUserID.MatchString(str(ident, "principalId")) || !apiKeyID.MatchString(str(ident, "accessKeyId")) ||
					!strings.Contains(str(ident, "principalId"), "EXAMPLE") || !strings.Contains(str(ident, "accessKeyId"), "EXAMPLE") {
					t.Errorf("%s: userIdentity %v", where, ident)
				}
			}
		}
		if st.Via != "" && (str(ident, "invokedBy") != st.Via || str(rec, "sourceIPAddress") != st.Via ||
			str(rec, "userAgent") != st.Via || rec["tlsDetails"] != nil) {
			t.Errorf("%s: not logged through %s: invokedBy %q, source %q, agent %q", where, st.Via, str(ident, "invokedBy"), str(rec, "sourceIPAddress"), str(rec, "userAgent"))
		}
	}
	if k != len(steps) {
		t.Errorf("%s: %d of %d records replayed", service, k, len(steps))
	}
	return emitted
}

// Every service's run replays its spec: each record has exactly the captured shape and keys, the records of
// the role without permissions follow an AssumeRole, and every logged operation is emitted.
func TestAPIRunReplaysSpec(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	for _, service := range apiServices() {
		spec := apiSpecSet()[service]
		account, region := w.AWSStaging, w.AWSRegions[0]
		evs := mustDrive(t, service, 11, 0, account, region)
		emitted := apiRunRecords(t, service, spec, evs, account)
		for op, o := range spec.Operations {
			if o.Logged == "yes" && emitted[op] == 0 {
				t.Errorf("%s: %s is logged but never emitted", service, op)
			}
		}
		names := apiNames(sdktest.Ctx(11), spec)
		sessions := map[string]map[string]bool{} // a service's role: the sessions its steps name, its own included
		for _, st := range apiSteps(spec) {
			if st.Service != "" && st.Session != "" {
				if sessions[st.Service] == nil {
					sessions[st.Service] = map[string]bool{}
				}
				sessions[st.Service][st.Session] = true
			}
		}
		ci, denied, user, scoped, issued := 0, 0, 0, 0, 0
		for _, e := range evs[1:] {
			rec := rec(e)
			if str(rec, "eventSource") != spec.Source {
				continue
			}
			ident := sub(rec, "userIdentity")
			issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
			switch {
			case str(issuer, "userName") == w.CIRole:
				ci++
			case str(issuer, "userName") == apiDeniedRole(service):
				denied++
			case str(ident, "type") == "IAMUser":
				user++
			case str(ident, "type") == "AWSService":
				// a service principal's own call to the service's own API: checked record by record in apiRunRecords
			case str(rec, "eventType") == "AwsServiceEvent":
				// the service's own event, by no caller: checked record by record in apiRunRecords
			case str(ident, "arn") == "" && str(ident, "type") == "AssumedRole":
				scoped++ // the scope alone as the identity (identity: scope): checked record by record in apiRunRecords
			default:
				svc := str(ident, "invokedBy")
				s, ok := spec.Services[svc]
				if !ok && svc == "" {
					// A role another service assumes calls directly: under the service the spec keys it by, by its
					// role, which is a name of the run (the same role stands under each service it called).
					for name, cand := range spec.Services {
						if cand.AssumedBy != "" && names[strings.Trim(cand.Role, "{}")] == str(issuer, "userName") {
							svc, s, ok = name, cand, true
							break
						}
					}
					if !ok {
						// An instance's agent registering the instance under the issuer the spec names rather than a
						// role of the run: checked in the service's own test.
						for _, st := range apiSteps(spec) {
							if st.Issuer != nil && st.Op == str(rec, "eventName") {
								issued++
								break
							}
						}
						if issued > 0 {
							break
						}
					}
				}
				if !ok {
					t.Errorf("%s: caller %v", service, issuer)
					break
				}
				// The role's session is the name the spec gives, a name of the run (a function's), or the id the
				// run drew for its placeholder (a UUID, an instance's id); a service-linked role is under
				// aws-service-role/<path>, the service's DNS name unless the spec says otherwise, and a role another
				// service assumes under role/.
				_, session, _ := strings.Cut(str(ident, "principalId"), ":")
				switch {
				case strings.HasPrefix(s.Session, "{i"):
					if !apiIDShape(spec.IDs[strings.Trim(s.Session, "{}")], session) {
						t.Errorf("%s: service session %q, want an id of the shape of %s", service, session, s.Session)
					}
				case strings.HasPrefix(s.Session, "{r"):
					if session != names[strings.Trim(s.Session, "{}")] {
						t.Errorf("%s: function session %q, want %q", service, session, names[strings.Trim(s.Session, "{}")])
					}
				case session != s.Session && !sessions[svc][session]:
					t.Errorf("%s: service session %q, want %q or a step's", service, session, s.Session)
				}
				path := svc
				if s.Path != "" {
					path = s.Path
				}
				role, want := s.Role, "arn:aws:iam::"+account+":role/aws-service-role/"+path+"/"+s.Role
				if s.AssumedBy != "" {
					role, want = names[strings.Trim(s.Role, "{}")], "arn:aws:iam::"+account+":role/"+names[strings.Trim(s.Role, "{}")]
				}
				if s.Role != str(issuer, "userName") && role != str(issuer, "userName") {
					t.Errorf("%s: caller %v", service, issuer)
				}
				if str(issuer, "arn") != want {
					t.Errorf("%s: issuer %q, want %q", service, str(issuer, "arn"), want)
				}
			}
		}
		if denied != countCaller(spec, "restricted") || ci != countCaller(spec, "ci") || user != countCaller(spec, "user") {
			t.Errorf("%s: %d records from the denied role, %d from the CI role and %d from the user, want %d, %d and %d", service, denied, ci, user,
				countCaller(spec, "restricted"), countCaller(spec, "ci"), countCaller(spec, "user"))
		}
		wantScoped := 0
		for _, st := range apiSteps(spec) {
			if st.Identity != "" && apiStepSource(spec, st) == spec.Source { // logged by the service's own API: a task role's records are SSM's (TestAPIRunECSTasks)
				wantScoped++
			}
		}
		if scoped != wantScoped {
			t.Errorf("%s: %d records with the scope alone as the identity, want %d", service, scoped, wantScoped)
		}

		// The records pass the source's own sanity rules and are plain JSON.
		x := sanity.NewEnv(w, apiSweepStart-86400, apiSweepStart+86400, false)
		rs := decode(t, evs)
		if msgs := checkAll(t, x, rs); len(msgs) > 0 {
			t.Errorf("%s: sanity violations: %s", service, strings.Join(msgs[:min(5, len(msgs))], "\n"))
		}
		for _, e := range evs {
			sdktest.AssertPlainJSON(t, e)
		}
	}
}

// countCaller is how many records of the spec the ci or the restricted caller makes: a record after a call is
// its caller's own unless the spec says otherwise.
// countCaller is how many records of the run a caller makes to the service's own API: a record that went to
// another service's API (api) is not counted, as the test reads the records by eventSource.
func countCaller(spec *apispec.Spec, caller string) int {
	n := 0
	for _, st := range apiSteps(spec) {
		if st.Service == "" && st.Api == "" && st.Principal == "" && apiStepCaller(st) == caller {
			n++
		}
	}
	return n
}

func apiStepCaller(st apiStep) string {
	if st.Caller != "" {
		return st.Caller
	}
	return "ci"
}

// A function the service invoked (Secrets Manager's rotation Lambda) calls with its execution role for the whole
// run: one identity in every record (the principal, the key and the address), AssumedRole under the role with the
// session the function's name and no invokedBy on its direct calls; its calls that go through the service carry
// invokedBy, the service as the endpoint and a sharedEventID, as the capture shows. The label attributes them
// to the service that assumes the role.
func TestAPIRunFunctionActor(t *testing.T) {
	t.Parallel()
	spec := apiSpecSet()["secretsmanager"]
	if svc := spec.Services["secretsmanager.amazonaws.com"]; svc.AssumedBy == "" || svc.Role == "" || svc.Session == "" {
		t.Fatalf("the spec's function service: %+v", svc)
	}
	w := sdktest.World()
	account, region := w.AWSStaging, w.AWSRegions[0]
	evs := mustDrive(t, "secretsmanager", 11, 0, account, region)
	names := apiNames(sdktest.Ctx(11), spec)
	svc := spec.Services["secretsmanager.amazonaws.com"]
	role, session := names[strings.Trim(svc.Role, "{}")], names[strings.Trim(svc.Session, "{}")]
	direct, through := 0, 0
	var first map[string]any
	for _, e := range evs {
		rec := rec(e)
		ident := sub(rec, "userIdentity")
		issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
		if str(issuer, "userName") != role {
			continue
		}
		if e.Label.Attribution == nil || e.Label.Attribution.Kind != "aws_service" || e.Label.Attribution.Value != svc.AssumedBy {
			t.Errorf("%s: attribution %v, want the service that assumes the role", str(rec, "eventName"), e.Label.Attribution)
		}
		same := map[string]any{"principalId": ident["principalId"], "accessKeyId": ident["accessKeyId"], "arn": ident["arn"]}
		if first == nil {
			first = same
		} else if !reflect.DeepEqual(same, first) {
			t.Fatalf("%s: the function's identity changed from %v to %v", str(rec, "eventName"), first, same)
		}
		if str(ident, "type") != "AssumedRole" || str(ident, "principalId") != str(issuer, "principalId")+":"+session ||
			str(ident, "arn") != "arn:aws:sts::"+account+":assumed-role/"+role+"/"+session || str(issuer, "type") != "Role" ||
			str(issuer, "arn") != "arn:aws:iam::"+account+":role/"+role || !strings.Contains(str(issuer, "principalId"), "EXAMPLE") ||
			!strings.HasPrefix(str(ident, "accessKeyId"), "ASIA") || !strings.Contains(str(ident, "accessKeyId"), "EXAMPLE") ||
			str(ident, "invokedBy") == "" && rec["tlsDetails"] == nil {
			t.Errorf("function identity %v", ident)
		}
		switch {
		case str(ident, "invokedBy") == "":
			direct++
			if rec["vpcEndpointId"] != nil || rec["sharedEventID"] != nil {
				t.Errorf("%s: a direct call of the function carries endpoint keys: %v", str(rec, "eventName"), rec)
			}
		case str(ident, "invokedBy") == "secretsmanager.amazonaws.com":
			through++
			if str(rec, "eventSource") != "kms.amazonaws.com" || str(rec, "vpcEndpointId") != "secretsmanager.amazonaws.com" ||
				str(rec, "vpcEndpointAccountId") != "secretsmanager.amazonaws.com" || !uuidRe.MatchString(str0(rec, "sharedEventID")) {
				t.Errorf("a call of the function through the service: %v", rec)
			}
		default:
			t.Errorf("%s: invokedBy %q", str(rec, "eventName"), str(ident, "invokedBy"))
		}
	}
	wantDirect, wantThrough := 0, 0
	for _, call := range spec.Calls {
		for _, a := range call.After { // the function's records, the service events apart
			if a.Event == "" && a.Service == "secretsmanager.amazonaws.com" {
				wantDirect++
			} else if a.Event == "" && a.Service == "kms.amazonaws.com" {
				wantThrough++
			}
		}
	}
	if direct != wantDirect || through != wantThrough {
		t.Errorf("%d direct and %d through the service, want %d and %d", direct, through, wantDirect, wantThrough)
	}
}

// The planner lists the API coverage run as a background sequence, and every record of it carries the name of
// the sequence (Label.Lookalike), as the lookalikes do.
func TestAPIRunIsPlannedAsBackground(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	if w.AWS.Events.APIRun == nil {
		t.Fatal("the default configuration plans no API run")
	}
	var planned *cadence.Spec
	for _, sp := range plan(w) {
		if sp.Kind == "events.api_run" {
			copied := sp
			planned = &copied
		}
	}
	if planned == nil || !planned.Background {
		t.Fatalf("events.api_run is not planned as a background sequence: %+v", planned)
	}
	seq := planned.Make(rand.New(rand.NewPCG(1, 2)), apiSweepStart, 0)
	if seq == nil {
		t.Fatal("the planner planned no run")
	}
	for i := 0; i < 3; i++ {
		e, _, _ := seq.Next(sdktest.Ctx(1), apiSweepStart+float64(i)*12)
		if e.Record == nil || e.Label.Lookalike != "api_run" || e.Label.Scenario != "baseline" || len(e.Label.Detections) != 0 {
			t.Fatalf("record %d: %+v", i, e.Label)
		}
	}
}

// A run that gets its slots hours apart outlives its twelve-hour session: where the old one expired the
// workflow's next attempt starts a new one (a new AssumeRoleWithWebIdentity, then a new AssumeRole before the
// next call of the role without permissions), and the run goes on from the record it stopped at. Every record
// is still emitted once, in order, in the captured shape. The records carry the name of the sequence.
func TestAPIRunRenewsSession(t *testing.T) {
	t.Parallel()
	for _, service := range apiServices() {
		spec := apiSpecSet()[service]
		evs, err := apiDriveEvery(service, 8, 0, "100000000001", "us-east-1", apiSweepStart, 2*3600)
		if err != nil {
			t.Fatal(err)
		}
		emitted := apiRunRecords(t, service, spec, evs, "100000000001")
		if sessions := emitted["AssumeRoleWithWebIdentity"]; sessions < len(apiSteps(spec))/7 {
			t.Errorf("%s: %d sessions over %d records two hours apart", service, sessions, len(apiSteps(spec)))
		}
	}
}

// Slots can come so rarely that every one of them is past the session: a run would then renew its session at
// every slot and never emit a record. After a renewal the next slot emits its record whatever the clock says (the
// job has just signed in). Every record is still emitted once, in order, in the captured shape.
func TestAPIRunMovesWhenEverySlotIsLate(t *testing.T) {
	t.Parallel()
	for _, service := range apiServices() {
		spec := apiSpecSet()[service]
		steps := apiSteps(spec)
		evs, err := apiDriveEvery(service, 9, 0, "100000000001", "us-east-1", apiSweepStart, 13*3600)
		if err != nil {
			t.Fatal(err)
		}
		emitted := apiRunRecords(t, service, spec, evs, "100000000001")
		if s := emitted["AssumeRoleWithWebIdentity"]; s < 2 || s > len(steps)+1 {
			t.Errorf("%s: %d sessions for %d records thirteen hours apart", service, s, len(steps))
		}
	}
}

// A call IAM refuses logs the documented form, with the caller, the action and no request parameters; KMS's texts
// end with a console link, and EC2's (Client.UnauthorizedOperation) keep the request's parameters and end with
// an authorization id or an encoded authorization failure message. The role without permissions gets what the
// capture shows it got: IAM's denial for most of its calls, the service's own refusal for some, and what its
// policy allowed.
func TestAPIRunDenials(t *testing.T) {
	t.Parallel()
	for _, service := range apiServices() {
		spec := apiSpecSet()[service]
		evs := mustDrive(t, service, 5, 1, "100000000001", "us-east-1")
		refused := 0
		for _, st := range apiSteps(spec) {
			if st.Caller == "restricted" && authzError(st.Error) {
				refused++
			}
		}
		seen := 0
		for _, e := range evs {
			rec := rec(e)
			if !authzError(str(rec, "errorCode")) || str(rec, "eventSource") != spec.Source {
				continue
			}
			issuer := sub(sub(sub(rec, "userIdentity"), "sessionContext"), "sessionIssuer")
			if str0(issuer, "userName") != apiDeniedRole(service) {
				continue // a denial by the service itself, which does not log the IAM form
			}
			seen++
			op := str(rec, "eventName")
			msg := str(rec, "errorMessage")
			action := hostPrefix(spec.Source) + ":" + op
			if service == "ec2" {
				if e := ec2DenialError(msg, action, "arn:aws:sts::100000000001:assumed-role/"+apiDeniedRole(service)+"/APICoverage"); e != "" {
					t.Errorf("ec2 %s: %s", op, e)
				}
				if rec["requestParameters"] == nil {
					t.Errorf("ec2 %s: an EC2 denial keeps the request parameters, and logs none", op)
				}
				continue
			}
			// IAM's denial says why: no identity-based policy allows the action, or a resource-based policy denies it
			// explicitly (a secret whose policy denies the role). A call that passes a role is refused iam:PassRole
			// (SSM's CreateAssociation with the instance profile's role): the message names that action instead.
			head := "User: arn:aws:sts::100000000001:assumed-role/" + apiDeniedRole(service) + "/APICoverage is not authorized to perform: "
			refused := action
			if strings.HasPrefix(msg, head+"iam:PassRole ") {
				refused = "iam:PassRole"
			}
			if !strings.HasPrefix(msg, head+refused+" ") ||
				!strings.Contains(msg, " because no identity-based policy allows the "+refused+" action") &&
					!strings.HasSuffix(msg, " with an explicit deny in a resource-based policy") {
				t.Errorf("%s %s: message %q", service, op, msg)
			}
			if rec["requestParameters"] != nil {
				t.Errorf("%s %s: a denied call has request parameters", service, op)
			}
		}
		if seen != refused {
			t.Errorf("%s: %d denials of the %d the spec lists for the role without permissions", service, seen, refused)
		}
	}
}

// EC2's run logs what the capture shows after its calls: KMS describes the EBS key for the caller in the caller's
// own session (through EC2's frontend, AWS Internal as the endpoint, under the call's requestID), the service
// reads the instance back under AWS Internal, its image service deletes a snapshot it deregistered, and it deletes
// the instance's network interface as its own event, under the TerminateInstances call's requestID.
func TestAPIRunEC2RecordsAfterCalls(t *testing.T) {
	t.Parallel()
	const account = "100000000001"
	apiSpecSet()
	evs := mustDrive(t, "ec2", 11, 0, account, "us-east-1")
	var calls []map[string]any // the run's own calls in order (the caller's records with no invokedBy)
	// latest is the place in calls of the latest of the operations named, or -1.
	latest := func(ops ...string) int {
		for i := len(calls) - 1; i >= 0; i-- {
			if slices.Contains(ops, str(calls[i], "eventName")) {
				return i
			}
		}
		return -1
	}
	kms, events, internal, images := 0, 0, 0, 0
	for _, e := range evs {
		rec := rec(e)
		ident := sub(rec, "userIdentity")
		name, arn := str(rec, "eventName"), str(ident, "arn")
		own := str(ident, "invokedBy") == "" && str(ident, "type") == "AssumedRole" && strings.HasPrefix(arn, "arn:aws:sts::"+account+":assumed-role/")
		const callerSession = "arn:aws:sts::" + account + ":assumed-role/"
		switch {
		case str(rec, "eventSource") == "kms.amazonaws.com":
			kms++
			at := latest("ResetEbsDefaultKmsKeyId", "ModifyEbsDefaultKmsKeyId")
			if name != "DescribeKey" || rec["readOnly"] != true || rec["tlsDetails"] != nil || str(ident, "type") != "AssumedRole" ||
				!strings.HasPrefix(arn, callerSession) || str(ident, "invokedBy") != "ec2-frontend-api.amazonaws.com" ||
				str(rec, "sourceIPAddress") != "ec2-frontend-api.amazonaws.com" ||
				rec["vpcEndpointId"] != "AWS Internal" || rec["vpcEndpointAccountId"] != "AWS Internal" ||
				!reflect.DeepEqual(rec["requestParameters"], map[string]any{"keyId": "alias/aws/ebs"}) ||
				str(firstResource(rec), "type") != "AWS::KMS::Key" ||
				at != len(calls)-1 || str(rec, "requestID") != str(calls[at], "requestID") {
				t.Errorf("the KMS record after the call %v: %v", at, rec)
			}
		case str(rec, "eventType") == "AwsServiceEvent":
			events++
			eni, at := str(sub(rec, "serviceEventDetails"), "networkInterfaceId"), latest("TerminateInstances")
			if name != "DeleteNetworkInterface" || len(ident) != 2 || str(ident, "invokedBy") != "ec2.amazonaws.com" || rec["readOnly"] != false ||
				rec["requestParameters"] != nil || rec["responseElements"] != nil || !eniIDRe.MatchString(eni) ||
				str(firstResource(rec), "type") != "AWS::EC2::NetworkInterface" ||
				str(firstResource(rec), "ARN") != "arn:aws:ec2:us-east-1:"+account+":network-interface/"+eni ||
				at < 0 || str(rec, "requestID") != str(calls[at], "requestID") { // twenty seconds later, after the caller's own reads of the call
				t.Errorf("the service event after TerminateInstances %v: %v", at, rec)
			}
		case str(ident, "invokedBy") == "AWS Internal":
			internal++
			at := latest("GetPasswordData", "GetLaunchTemplateData")
			if rec["readOnly"] != true || rec["responseElements"] != nil || rec["tlsDetails"] != nil || str(ident, "type") != "AssumedRole" ||
				str(rec, "sourceIPAddress") != "AWS Internal" || str(rec, "userAgent") != "AWS Internal" ||
				!map[string]bool{"DescribeVolumes": true, "DescribeInstances": true, "DescribeInstanceAttribute": true, "DescribeInstanceCreditSpecifications": true}[name] ||
				at != len(calls)-1 || arn != str(sub(calls[at], "userIdentity"), "arn") {
				t.Errorf("a read under AWS Internal after %v: %v", at, rec)
			}
		case str(ident, "invokedBy") == "ec2-images.amazonaws.com":
			images++
			at := latest("DeregisterImage")
			if name != "DeleteSnapshot" || rec["readOnly"] != false || rec["tlsDetails"] != nil || rec["vpcEndpointId"] != "AWS Internal" ||
				sub(rec, "responseElements")["_return"] != true || str(rec, "sourceIPAddress") != "ec2-images.amazonaws.com" ||
				!strings.HasPrefix(arn, callerSession) || at != len(calls)-1 {
				t.Errorf("the image service's record after DeregisterImage %v: %v", at, rec)
			}
		}
		if own {
			calls = append(calls, rec)
		}
	}
	if kms != 2 || events != 2 || internal != 7 || images != 1 {
		t.Errorf("KMS %d, service events %d, reads under AWS Internal %d, image service %d: want 2, 2, 7, 1", kms, events, internal, images)
	}
}

// firstResource is the first entry of a record's resources array.
func firstResource(rec map[string]any) map[string]any {
	list, _ := rec["resources"].([]any)
	if len(list) == 0 {
		return nil
	}
	first, _ := list[0].(map[string]any)
	return first
}

// eniIDRe is an EC2 network interface id.
var eniIDRe = regexp.MustCompile(`^eni-[0-9a-f]{17}$`)

// ec2DenialError says what is off in an EC2 denial's errorMessage (the service's own text, as the coverage
// capture shows it): "You are not authorized to perform this operation. User: <caller> is not authorized to
// perform: <action>[ on resource: <ARN>] because no identity-based policy allows the <action> action." and then
// a console link with an authorization id (followed or not by the encoded authorization failure message) or the
// encoded message alone. The id in the link and after "authorization id:" is the same.
func ec2DenialError(msg, action, caller string) string {
	const because = " because no identity-based policy allows the "
	head := "You are not authorized to perform this operation. User: " + caller + " is not authorized to perform: " + action
	if !strings.HasPrefix(msg, head) {
		return "the message does not start with the caller and the action"
	}
	rest := msg[len(head):]
	if strings.HasPrefix(rest, " on resource: ") {
		arn, after, ok := strings.Cut(rest[len(" on resource: "):], because)
		if !ok || !strings.HasPrefix(arn, "arn:aws:ec2:us-east-1:") || strings.Contains(arn, " ") {
			return "the resource is not an EC2 ARN of the Region"
		}
		rest = after
	} else if !strings.HasPrefix(rest, because) {
		return "the message names neither a resource nor the reason"
	}
	rest = strings.TrimPrefix(rest, because)
	if tail, ok := strings.CutPrefix(rest, action+" action."); !ok {
		return "the reason does not name the action"
	} else {
		rest = tail
	}
	encoded := " Encoded authorization failure message: "
	const link = " Go to https://us-east-1.console.aws.amazon.com/iam/home?region=us-east-1#/authorization-details/"
	const details = " for complete details, or call the GetRequestAuthorizationDetails API with the following authorization id: "
	switch {
	case rest == "":
	case strings.HasPrefix(rest, link):
		id, after, ok := strings.Cut(rest[len(link):], details)
		if !ok || !ec2AuthIDRe.MatchString(id) || !strings.HasPrefix(after, id) {
			return "the console link's authorization id is not repeated after the call to GetRequestAuthorizationDetails"
		}
		after = after[len(id):]
		switch {
		case after == "":
		case strings.HasPrefix(after, "."+encoded):
			if e := ec2EncodedError(after[1:]); e != "" {
				return e
			}
		default:
			return "text after the authorization id that the capture does not show: " + strconv.Quote(after)
		}
	case strings.HasPrefix(rest, encoded):
		if e := ec2EncodedError(rest); e != "" {
			return e
		}
	default:
		return "text after the reason that the capture does not show: " + strconv.Quote(rest)
	}
	return ""
}

// ec2EncodedError says what is off in " Encoded authorization failure message: <token>...": the token is a long
// base64url one.
func ec2EncodedError(s string) string {
	token, ok := strings.CutPrefix(s, " Encoded authorization failure message: ")
	token = strings.TrimSuffix(token, "...")
	if !ok || !strings.HasSuffix(s, "...") || len(token) > 4096 || !ec2EncodedRe.MatchString(token) {
		return "the encoded authorization failure message is not a long base64url token"
	}
	return ""
}

// ec2AuthIDRe is an EC2 authorization id in a denial's console link; ec2EncodedRe the encoded authorization
// failure message the denial ends with.
var (
	ec2AuthIDRe  = regexp.MustCompile(`^[a-z2-7]{25}$`)
	ec2EncodedRe = regexp.MustCompile(`^[A-Za-z0-9_-]{64,}$`)
)

// The same seed replays the same run, names and ids included; another seed gives other names and ids.
func TestAPIRunDeterministic(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	for _, service := range apiServices() {
		spec := apiSpecSet()[service]
		a := mustDrive(t, service, 3, 0, w.AWSStaging, "us-east-1")
		b := mustDrive(t, service, 3, 0, w.AWSStaging, "us-east-1")
		if len(a) != len(b) {
			t.Fatalf("%s: %d and %d records", service, len(a), len(b))
		}
		for i := range a {
			ja, _ := json.Marshal(a[i].Record)
			jb, _ := json.Marshal(b[i].Record)
			if string(ja) != string(jb) {
				t.Fatalf("%s: record %d differs: %s vs %s", service, i, ja, jb)
			}
		}
		c1, c2 := sdktest.Ctx(3), sdktest.Ctx(4)
		if n1, n2 := apiNames(c1, spec), apiNames(c2, spec); reflect.DeepEqual(n1, n2) {
			t.Errorf("%s: names do not depend on the seed", service)
		}
		if n1, n2 := apiNames(c1, spec), apiNames(sdktest.Ctx(3), spec); !reflect.DeepEqual(n1, n2) {
			t.Errorf("%s: names differ between runs of a seed", service)
		}
		if i1, i2 := apiIDs(c1, spec), apiIDs(c1, spec); reflect.DeepEqual(i1, i2) {
			t.Errorf("%s: ids repeat between runs", service)
		}
		drawn := apiNames(c1, spec)
		for ph, n := range drawn {
			// A name is short enough for any service's identifier (63), but a secret's name in its ARN, which
			// AWS lengthens by the suffix: the name it extends is within the limit, and Secrets Manager allows 512.
			if captureRe.MatchString(n) || len(n) > 63 && (spec.Names[ph].Of == "" || len(n) > 512) {
				t.Errorf("%s: name %s of %s", service, n, ph)
			}
			if base := spec.Names[ph].Of; base != "" {
				switch d := spec.Names[ph].Domain; {
				case d != "": // EC2's DNS name of an instance's private address: the address with hyphens, under the domain
					if want := "ip-" + strings.ReplaceAll(drawn[base], ".", "-") + "." + d; n != want {
						t.Errorf("%s: name %s of %s is not the DNS name of %s", service, n, ph, drawn[base])
					}
				case !strings.HasPrefix(n, drawn[base]+"-") || len(n) != len(drawn[base])+7:
					t.Errorf("%s: name %s of %s does not extend %s (%s)", service, n, ph, base, drawn[base])
				}
			}
		}
		for ph, id := range apiIDs(c1, spec) {
			if !apiIDForm(spec.IDs[ph], id) {
				t.Errorf("%s: id %s of %s is not of the captured form", service, id, ph)
			}
		}
	}
}

// apiIDForm says whether v is an id of the captured form: the prefix and N characters of its kind (hex, base32,
// lower, digits), the base64 of a digest (N characters and the padding to a multiple of four), a base64url token
// of N characters, or N colon-separated hex pairs.
func apiIDForm(id apispec.ID, v string) bool {
	if id.Kind == "uuid" {
		return true
	}
	v = strings.TrimPrefix(v, id.Prefix)
	switch id.Kind {
	case "b64":
		_, err := base64.StdEncoding.DecodeString(v)
		return err == nil && len(v)%4 == 0 && len(strings.TrimRight(v, "=")) == id.N
	case "b64url":
		return len(v) == id.N && strings.Trim(v, apiB64URL) == ""
	case "hexpairs":
		pairs := strings.Split(v, ":")
		if len(pairs) != id.N {
			return false
		}
		for _, p := range pairs {
			if len(p) != 2 || strings.Trim(p, "0123456789abcdef") != "" {
				return false
			}
		}
		return true
	}
	return len(v) == id.N
}

// The embedded specs hold no captured value: no account id, UUID, address or capture name anywhere in the file,
// and every record of a run names one of the accounts a placeholder may become.
func TestAPISpecsSynthetic(t *testing.T) {
	t.Parallel()
	for _, service := range apiServices() {
		raw, err := apiSpecFiles.ReadFile("apidata/" + service + ".json")
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range []*regexp.Regexp{digits12Re, uuidRe, captureRe, ipLiteralRe} {
			if m := re.Find(raw); m != nil {
				t.Errorf("%s: %q in the spec", service, m)
			}
		}
		spec := apiSpecSet()[service]
		if spec.Source != service+".amazonaws.com" {
			t.Errorf("%s: eventSource %s", service, spec.Source)
		}
		if _, ok := apiServiceNames[service]; !ok {
			t.Errorf("%s: no console name in apiServiceNames", service)
		}
		var leaks []string
		apiLeaks(spec.Shapes, nil, "shapes", &leaks)
		var calls any // the calls as the file holds them: typed slices are not walked
		if raw, err := json.Marshal(spec.Calls); err != nil {
			t.Fatal(err)
		} else if err := json.Unmarshal(raw, &calls); err != nil {
			t.Fatal(err)
		}
		apiLeaks(calls, nil, "calls", &leaks)
		if len(leaks) > 0 {
			t.Errorf("%s: %s", service, strings.Join(leaks, "; "))
		}
		rows := map[string]bool{}
		for _, row := range awsEventRows {
			rows[row.ID] = true
		}
		for op, o := range spec.Operations {
			if o.Logged == "yes" && !rows["AwsApiCall/"+op] {
				t.Errorf("%s: no catalog row for %s", service, op)
			}
		}
	}
}

// The names of a run follow the spec: what a name is comes from what the review says it names, else the kind of
// resource its ARN shows, else the member it was read from; a DNS name stays one under its domain; a master
// user name is dbadmin and three digits; a name that is a path (an SSM parameter's) starts with a slash. They are
// drawn from the seed alone, so two draws of one seed agree.
func TestAPINamesFollowTheSpec(t *testing.T) {
	t.Parallel()
	spec := &apispec.Spec{Service: "widget", Names: map[string]apispec.Name{
		"r1": {Key: "dBSubnetGroupName", Type: "subnet"}, "r2": {Key: "url", What: "oidc", Domain: "example.com"},
		"r3": {Key: "masterUsername"}, "r4": {Key: "userName", Type: "user"}, "r5": {Key: "arn", Type: "user", What: "denied"},
		"r6": {Key: "name", Type: "parameter", Hierarchical: true},
	}}
	names := apiNames(sdktest.Ctx(3), spec)
	for ph, re := range map[string]*regexp.Regexp{
		"r1": regexp.MustCompile(`^widget-smoke-subnet-[a-z0-9]{4}$`), "r2": regexp.MustCompile(`^widget-smoke-oidc-[a-z0-9]{4}\.example\.com$`),
		"r3": regexp.MustCompile(`^dbadmin[0-9]{3}$`), "r4": regexp.MustCompile(`^widget-smoke-user-[a-z0-9]{4}$`), "r5": regexp.MustCompile(`^widget-smoke-denied-[a-z0-9]{4}$`),
		"r6": regexp.MustCompile(`^/widget-smoke-parameter-[a-z0-9]{4}$`),
	} {
		if !re.MatchString(names[ph]) {
			t.Errorf("%s: %q", ph, names[ph])
		}
	}
	if again := apiNames(sdktest.Ctx(3), spec); !reflect.DeepEqual(again, names) {
		t.Errorf("two draws of one seed differ: %v vs %v", names, again)
	}
	if other := apiNames(sdktest.Ctx(4), spec); reflect.DeepEqual(other, names) {
		t.Errorf("two seeds drew the same names: %v", names)
	}
}

// A caller that is an IAM user is the user the run created earlier: its name and its two ids are the ones the
// run drew for the placeholders CreateUser and CreateAccessKey returned, and it calls from the job's address
// with the job's user agent. The record carries the user's identity and key, and the job's attribution.
func TestAPIUserIsTheUserTheRunMade(t *testing.T) {
	t.Parallel()
	ci := &Actor{Kind: "ci", IP: "192.0.2.10", UA: sdkUA, ExecEnv: "exec-env/github-actions", AccessKey: "ASIAEXAMPLEKEY",
		Attribution: sdk.Attribution{Kind: "repo", Value: "example/widgets@refs/heads/main", Confidence: "high"}}
	u := apiUser(ci, "100000000001", apispec.User{Name: "r2", ID: "i3", AccessKey: "i4"},
		map[string]string{"r2": "widget-smoke-user-abcd"}, map[string]string{"i3": "AIDAEXAMPLE2222222222", "i4": "AKIAEXAMPLE222222222"})
	if u.Kind != "iam_user" || u.IP != ci.IP || u.UA != ci.UA || u.ExecEnv != ci.ExecEnv || !reflect.DeepEqual(u.Attribution, ci.Attribution) || u.AccessKey != "AKIAEXAMPLE222222222" {
		t.Fatalf("%+v", u)
	}
	e := Event(sdktest.Ctx(1), apiSweepStart+60, u, Call{Source: "widget.amazonaws.com", Name: "DescribeWidgets", Region: "us-east-1", Account: "100000000001",
		ReadOnly: true, Params: map[string]any{"widgetName": "widget-smoke-user-abcd"}})
	ident := sub(rec(e), "userIdentity")
	if !reflect.DeepEqual(ident, map[string]any{"type": "IAMUser", "principalId": "AIDAEXAMPLE2222222222", "arn": "arn:aws:iam::100000000001:user/widget-smoke-user-abcd",
		"accountId": "100000000001", "accessKeyId": "AKIAEXAMPLE222222222", "userName": "widget-smoke-user-abcd"}) {
		t.Fatalf("userIdentity: %#v", ident)
	}
	if e.Label.Attribution == nil || !reflect.DeepEqual(*e.Label.Attribution, ci.Attribution) {
		t.Fatalf("label: %+v", e.Label)
	}
}

// {regionN} is the N-1th Region of the world after the run's own, so a replica's record names a Region the world
// configured; without Regions it names the run's own.
func TestOtherRegion(t *testing.T) {
	regions := []string{"us-east-1", "eu-west-1", "ap-south-1"}
	for _, tc := range []struct {
		own  string
		n    int
		want string
	}{
		{"us-east-1", 2, "eu-west-1"}, {"us-east-1", 3, "ap-south-1"}, {"eu-west-1", 2, "ap-south-1"},
		{"ap-south-1", 2, "us-east-1"}, {"us-west-2", 2, "eu-west-1"},
	} {
		if got := otherRegion(regions, tc.own, tc.n); got != tc.want {
			t.Errorf("otherRegion(%s, %d) = %s, want %s", tc.own, tc.n, got, tc.want)
		}
	}
	if otherRegion(nil, "us-east-1", 2) != "us-east-1" {
		t.Error("a world without Regions should keep the run's own")
	}
}

// A failed call keeps the response its spec shows: KMS names the key in responseElements with an error
// (CreateAlias: AlreadyExistsException). Most services log null then, and a spec's null stays null.
func TestAPIRecordKeepsAResponseWithError(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(1)
	spec, err := apispec.Parse([]byte(`{"about":"a","service":"kms","source":"kms.amazonaws.com",
	 "operations":{"CreateAlias":{"logged":"yes"},"DeleteAlias":{"logged":"yes"}},
	 "names":{"{r1}":{"key":"aliasName","what":"alias"}},"ids":{"{i1}":{"kind":"uuid"}},
	 "shapes":{"s1":{"keyId":"arn:aws:kms:{region}:{account}:key/{i1}"},"s2":{"aliasName":"{r1}"}},
	 "keysets":[["awsRegion","errorCode","errorMessage","eventID","eventName","eventSource","eventTime","eventType","readOnly",
	             "requestID","requestParameters","responseElements","userIdentity"]],
	 "calls":[{"op":"CreateAlias","caller":"ci","params":"s2","error":"AlreadyExistsException","message":"The alias {r1} already exists.","response":"s1","keys":0},
	          {"op":"DeleteAlias","caller":"ci","params":"s2","error":"NotFoundException","message":"Alias {r1} is not found.","keys":0}]}`))
	if err != nil {
		t.Fatal(err)
	}
	a := &Actor{Kind: "ci", IP: "192.0.2.10", UA: sdkUA, AccessKey: "ASIAEXAMPLEKEY", ExecEnv: "exec-env/github-actions",
		Attribution: sdk.Attribution{Kind: "repo", Value: "example/widgets@refs/heads/main", Confidence: "high"},
		Identity:    map[string]any{"type": "AssumedRole", "accountId": "100000000001", "arn": "arn:aws:sts::100000000001:assumed-role/ci/api-coverage"}}
	names, ids := apiNames(c, spec), apiIDs(c, spec)
	failed := rec(apiRecord(c, apiSweepStart+60, spec, apiStep{Step: spec.Calls[0].Step, call: true}, a, "100000000001", "us-east-1", apiSweepStart, names, ids, "", "", ""))
	if resp, _ := failed["responseElements"].(map[string]any); failed["errorCode"] != "AlreadyExistsException" ||
		resp["keyId"] != "arn:aws:kms:us-east-1:100000000001:key/"+ids["i1"] || failed["readOnly"] != false {
		t.Fatalf("failed call: %v", failed)
	}
	null := rec(apiRecord(c, apiSweepStart+70, spec, apiStep{Step: spec.Calls[1].Step, call: true}, a, "100000000001", "us-east-1", apiSweepStart, names, ids, "", "", ""))
	if response, set := null["responseElements"]; !set || response != nil || null["errorCode"] != "NotFoundException" {
		t.Fatalf("a failed call the capture shows with no response: %v", null)
	}
}

// An EC2 instance's agent acts in SSM's run as the capture shows it. It registers the instance before the
// run's first call, under the issuer aws:ec2-instance (the pseudo-role the agent uses before the instance
// profile's credentials reach it), then reports the instance under the profile's role, a role of the account (a
// name of the run) that EC2 assumes for it, in a session named after the instance (the id the run drew):
// userIdentity is AssumedRole with inScopeOf naming the instance and ec2RoleDelivery 2.0, no invokedBy;
// one actor for the run (one key, one address), labelled as EC2's. The records are SSM's: the profile is keyed
// by the service that assumes it, and the spec names SSM as the records' eventSource. On a session's data
// channel the identity is the scope alone, with the service as the user agent and no tlsDetails
// (OpenDataChannel); CreateControlChannel comes from AWS Internal, and the records that open the agent's
// channels name SSM's message gateway (ssmmessages) in tlsDetails. SSM names a session's id after the caller's
// own session ({caller-session}), in StartSession's response and in the agent's OpenDataChannel. SSM's
// service-linked role acts in two sessions: StateManagerService, and OrchestrationService for one SendCommand.
func TestAPIRunSSMInstanceAgent(t *testing.T) {
	t.Parallel()
	const account = "100000000001"
	w := sdktest.World()
	spec := apiSpecSet()["ssm"]
	profile, slr := spec.Services["ec2.amazonaws.com"], spec.Services["ssm.amazonaws.com"]
	if profile.AssumedBy != "ec2.amazonaws.com" || profile.Source != spec.Source || profile.InScopeOf == "" || profile.RoleDelivery == "" || len(spec.Before) == 0 {
		t.Fatalf("the spec's instance profile %+v, %d records before the first call", profile, len(spec.Before))
	}
	c := sdktest.Ctx(11)
	names := apiNames(c, spec)
	role := names[strings.Trim(profile.Role, "{}")]
	evs := mustDrive(t, "ssm", 11, 0, account, "us-east-1")
	instance := "" // the instance's id as the run drew it: the agent's session
	for _, e := range evs {
		ident := sub(rec(e), "userIdentity")
		if str(sub(sub(ident, "sessionContext"), "sessionIssuer"), "userName") == role {
			_, instance, _ = strings.Cut(str(ident, "principalId"), ":")
		}
	}
	if !apiIDShape(spec.IDs[strings.Trim(profile.Session, "{}")], instance) {
		t.Fatalf("the agent's session %q is not an id of the shape of %s", instance, profile.Session)
	}
	want := map[string]int{}
	for _, st := range apiSteps(spec) {
		switch st.Service {
		case "ec2.amazonaws.com":
			switch {
			case st.Issuer != nil:
				want["registered"]++
			case st.Identity != "":
				want["scoped"]++
			case st.Source != "":
				want["from AWS Internal"]++
			default:
				want["agent"]++
			}
		case "ssm.amazonaws.com":
			want["service-linked role as "+firstNonEmpty(st.Session, slr.Session)]++
		}
	}
	if len(want) == 0 {
		t.Fatal("the spec has the agent in no form")
	}
	got := map[string]int{}
	var ciSession, sessionID string
	var agent map[string]any // the agent's key, address, principal and session start as first met
	for i, e := range evs {
		rec := rec(e)
		ident := sub(rec, "userIdentity")
		issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
		name := str(rec, "eventName")
		if ciSession == "" && str(issuer, "userName") == w.CIRole { // the caller's session name, as its first record's ARN says it
			if _, s, ok := strings.Cut(str(ident, "arn"), ":assumed-role/"); ok {
				ciSession = s[strings.LastIndexByte(s, '/')+1:]
			}
		}
		if name == "StartSession" && str(issuer, "userName") == w.CIRole && rec["responseElements"] != nil { // the session the caller started: its id is its session name and an id
			sessionID = str(sub(rec, "responseElements"), "sessionId")
			id, ok := strings.CutPrefix(sessionID, ciSession+"-")
			if !ok || !apiIDShape(spec.IDs["i34"], id) {
				t.Errorf("StartSession's session id %q, want the caller's session and an id of the shape of {i34}", sessionID)
			}
		}
		switch {
		case str(issuer, "userName") == role, str(issuer, "userName") == "aws:ec2-instance", str(ident, "arn") == "" && str(ident, "type") == "AssumedRole":
			if e.Label.Attribution == nil || e.Label.Attribution.Kind != "aws_service" || e.Label.Attribution.Value != "ec2.amazonaws.com" {
				t.Errorf("%s: attribution %v, want the service that assumes the profile", name, e.Label.Attribution)
			}
			if str(rec, "eventSource") != spec.Source {
				t.Errorf("%s: eventSource %q, want %q", name, str(rec, "eventSource"), spec.Source)
			}
		}
		switch {
		case str(issuer, "userName") == "aws:ec2-instance":
			got["registered"]++
			if i != 1 || name != spec.Before[0].Op || str(issuer, "type") != "Role" || str(issuer, "principalId") != account+":aws:ec2-instance" ||
				str(issuer, "arn") != "arn:aws:iam::"+account+":role/aws:ec2-instance" || str(ident, "principalId") != account+":aws:ec2-instance:"+instance ||
				str(ident, "arn") != "arn:aws:sts::"+account+":assumed-role/aws:ec2-instance/"+instance || str(ident, "invokedBy") != "" || rec["tlsDetails"] == nil ||
				str(sub(ident, "sessionContext"), "ec2RoleDelivery") != profile.RoleDelivery {
				t.Errorf("the registration, record %d: %v", i, rec)
			}
		case str(ident, "arn") == "" && str(ident, "type") == "AssumedRole":
			got["scoped"]++
			scope := sub(ident, "inScopeOf")
			if len(ident) != 3 || scope == nil || len(scope) != 0 || str(ident, "accountId") != account || str(rec, "userAgent") != spec.Source ||
				rec["tlsDetails"] != nil || !uuidRe.MatchString(str(rec, "requestID")) || agent == nil || str(rec, "sourceIPAddress") != agent["address"] ||
				str(sub(rec, "requestParameters"), "sessionId") != sessionID || name != "OpenDataChannel" {
				t.Errorf("the record with the scope alone, %d (%s): %v", i, name, rec)
			}
		case str(issuer, "userName") == role:
			wantHost := apiHost(spec.Source, "us-east-1")
			if name == "CreateDataChannel" || name == "CreateControlChannel" { // the agent's channels open on SSM's message gateway
				wantHost = "ssmmessages.us-east-1.amazonaws.com"
			}
			internal := str(rec, "sourceIPAddress") == internalCaller // from AWS's network: the address says so, no invokedBy
			if internal {
				got["from AWS Internal"]++
			} else {
				got["agent"]++
			}
			scope := sub(ident, "inScopeOf")
			if str(issuer, "type") != "Role" || str(issuer, "arn") != "arn:aws:iam::"+account+":role/"+role || !strings.Contains(str(issuer, "principalId"), "EXAMPLE") ||
				str(ident, "principalId") != str(issuer, "principalId")+":"+instance || str(ident, "arn") != "arn:aws:sts::"+account+":assumed-role/"+role+"/"+instance ||
				!strings.HasPrefix(str(ident, "accessKeyId"), "ASIA") || !strings.Contains(str(ident, "accessKeyId"), "EXAMPLE") ||
				str(sub(ident, "sessionContext"), "ec2RoleDelivery") != profile.RoleDelivery ||
				!reflect.DeepEqual(scope, map[string]any{"credentialsIssuedTo": "arn:aws:ec2:us-east-1:" + account + ":instance/" + instance, "issuerType": "AWS::EC2::Instance"}) ||
				str(ident, "invokedBy") != "" || internal != (name == "CreateControlChannel") || rec["tlsDetails"] == nil ||
				str(sub(rec, "tlsDetails"), "clientProvidedHostHeader") != wantHost {
				t.Errorf("the agent's %s: %v", name, rec)
			}
			same := map[string]any{"key": ident["accessKeyId"], "principalId": str(ident, "principalId"),
				"created": str(sub(sub(ident, "sessionContext"), "attributes"), "creationDate")}
			same["address"] = rec["sourceIPAddress"]
			if internal && agent != nil {
				same["address"] = agent["address"] // from AWS's network the record does not name the instance's address
			}
			if agent == nil {
				agent = same
			} else if !reflect.DeepEqual(same, agent) {
				t.Errorf("%s: the agent's session changed from %v to %v", name, agent, same)
			}
		case str(issuer, "userName") == slr.Role:
			_, session, _ := strings.Cut(str(ident, "principalId"), ":")
			got["service-linked role as "+session]++
			if str(issuer, "arn") != "arn:aws:iam::"+account+":role/aws-service-role/ssm.amazonaws.com/"+slr.Role || name != "SendCommand" ||
				str(ident, "invokedBy") != "ssm.amazonaws.com" || str(rec, "sourceIPAddress") != "ssm.amazonaws.com" || str(rec, "userAgent") != "ssm.amazonaws.com" || rec["tlsDetails"] != nil {
				t.Errorf("the service-linked role's %s: %v", name, rec)
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the agent's records %v, want %v", got, want)
	}
}

// apiRegionalARNs lists the ARNs with a Region in a record's resources.
func apiRegionalARNs(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, r := range list {
		m, _ := r.(map[string]any)
		arn, _ := m["ARN"].(string)
		if parts := strings.Split(arn, ":"); len(parts) > 3 && parts[3] != "" {
			out = append(out, arn)
		}
	}
	return out
}

// ECS assumes two roles for a task, the task's and its execution role's: both read SSM from the task's own
// address, in a session named after the task (the id the run drew for the role's session), with the task as the
// scope of the credentials (userIdentity.inScopeOf, issuerType AWS::ECS::Task); on a session's data channel the
// identity is the scope alone, from the same address. One actor per role and session: the execution role on a
// second task is another session, with another key and another address. ECS and ECS Tasks assume these roles in
// their own name first (userIdentity of the type AWSService, invokedBy naming the principal, which is also the
// source address and the user agent; no session, no tlsDetails), once from AWS Internal; IAM logs the
// service-linked role ECS asked for as made through aws-called-via-override.ecs.amazonaws.com, in the caller's
// own session; the service-linked roles read EC2, SSM and IAM from the service's host; EC2's and ECS's own
// events are logged by no caller, under the service's name. The run begins with the harness's own calls, to EC2,
// IAM and SSM, in the caller's session, and an event of EC2's own. The user agent of a task's roles is the Go
// SDK's here; the capture's is the JS SDK's.
func TestAPIRunECSTasks(t *testing.T) {
	t.Parallel()
	const account, region = "100000000001", "us-east-1"
	w := sdktest.World()
	spec := apiSpecSet()["ecs"]
	exec, task, slr := spec.Services["ecs.amazonaws.com/task-execution-role"], spec.Services["ecs.amazonaws.com/task-role"], spec.Services["ecs.amazonaws.com"]
	if exec.AssumedBy != "ecs.amazonaws.com" || task.AssumedBy != "ecs.amazonaws.com" || exec.Source != "ssm.amazonaws.com" || exec.InScopeOf == "" ||
		task.InScopeOf != exec.InScopeOf || slr.AssumedBy != "" || len(spec.Before) == 0 {
		t.Fatalf("the spec's task roles %+v and %+v, its service-linked role %+v, %d records before the first call", exec, task, slr, len(spec.Before))
	}
	names := apiNames(sdktest.Ctx(11), spec)
	execRole, taskRole := names[strings.Trim(exec.Role, "{}")], names[strings.Trim(task.Role, "{}")]
	var cluster string // the cluster the task's scope names, as the run drew it
	if parts, ok := spec.Shapes[exec.InScopeOf].(map[string]any)["credentialsIssuedTo"].(apispec.Parts); ok {
		for _, p := range parts {
			if r, ok := p.(apispec.Ref); ok && strings.HasPrefix(string(r), "r") {
				cluster = names[string(r)]
			}
		}
	}
	if cluster == "" || execRole == "" || taskRole == "" || !strings.HasPrefix(exec.Session, "{i") {
		t.Fatalf("the task's scope names no cluster, the roles have no names, or the role's session is not the task's id: %+v, %q", spec.Shapes[exec.InScopeOf], exec.Session)
	}
	want, sessions, hosts := map[string]int{}, map[string]map[string]bool{}, map[string]string{} // a task role: the sessions its steps name; the host tlsDetails names, by operation
	for _, st := range apiSteps(spec) {
		entry := spec.Services[st.Service]
		role := ""
		switch st.Service {
		case "ecs.amazonaws.com/task-execution-role":
			role = execRole
		case "ecs.amazonaws.com/task-role":
			role = taskRole
		}
		switch {
		case st.Event != "":
			want["event "+st.Service]++
		case st.Principal != "":
			want["principal "+st.Principal]++
		case role != "":
			if _, seen := hosts[st.Op]; !seen {
				hosts[st.Op] = apiWantHost(st, exec.Source, region)
			}
			if st.Identity != "" {
				want["scope alone"]++
			} else {
				want[role]++
				if sessions[role] == nil {
					sessions[role] = map[string]bool{}
				}
				sessions[role][firstNonEmpty(st.Session, entry.Session)] = true
			}
		case st.Service != "" && entry.AssumedBy == "":
			want["service-linked role "+st.Service+" to "+apiStepSource(spec, st)]++
		case st.Via != "":
			want["through "+st.Via]++
		}
	}
	evs := mustDrive(t, "ecs", 11, 0, account, region)
	// Before the first call, the harness's own records, in the caller's session with tlsDetails, and EC2's own event.
	off := 1
	for _, b := range apiSteps(spec) {
		if b.call {
			break
		}
		rec, ident := rec(evs[off]), sub(rec(evs[off]), "userIdentity")
		if b.Event != "" {
			if str(ident, "invokedBy") != b.Service || sub(ident, "sessionContext") != nil {
				t.Errorf("before the first call, %s is not %s's own event: %v", b.Op, b.Service, rec)
			}
		} else if str(sub(sub(ident, "sessionContext"), "sessionIssuer"), "userName") != w.CIRole || str(ident, "invokedBy") != "" ||
			str(sub(rec, "tlsDetails"), "clientProvidedHostHeader") != apiHost(str(rec, "eventSource"), region) {
			t.Errorf("before the first call, %s is not the caller's own record, with tlsDetails: %v", b.Op, rec)
		}
		off++
	}
	actors := map[string]map[string]any{} // a task role in a session: its key, principal and address as first met
	creds := map[string][3]string{}       // the id, the key and the time of the principals' last AssumeRole so far, by role and session
	identityARNs := map[string]bool{}     // the ARNs of the identities the run's records authenticate with
	var principalSteps []apiStep          // the service principals' own calls, in the order the records come
	for _, st := range apiSteps(spec) {
		if st.Principal != "" {
			principalSteps = append(principalSteps, st)
		}
	}
	var sessionID string // the session the caller's ExecuteCommand started, which the data channel opens on
	for _, e := range evs {
		rec, ident := rec(e), sub(rec(e), "userIdentity")
		issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
		if str(rec, "eventName") == "ExecuteCommand" && str(issuer, "userName") == w.CIRole && rec["responseElements"] != nil {
			sessionID = str(sub(sub(rec, "responseElements"), "session"), "sessionId")
		}
		role := ""
		switch str(issuer, "userName") {
		case execRole:
			role = execRole
		case taskRole:
			role = taskRole
		}
		if strings.HasPrefix(str(ident, "arn"), "arn:aws:sts::") {
			identityARNs[str(ident, "arn")] = true
		}
		if role == "" {
			continue
		}
		_, session, _ := strings.Cut(str(ident, "principalId"), ":")
		same := map[string]any{"key": ident["accessKeyId"], "principal": str(ident, "principalId"), "address": rec["sourceIPAddress"]}
		if first, seen := actors[role+"/"+session]; !seen {
			actors[role+"/"+session] = same
		} else if !reflect.DeepEqual(same, first) {
			t.Errorf("%s: the role's session changed from %v to %v", str(rec, "eventName"), first, same)
		}
	}
	got, met, principals := map[string]int{}, map[string]map[string]bool{}, 0
	callIDs := map[string]bool{} // the requestIDs of the records a call made, an event's own among none of them
	slrKeys := map[string]bool{} // the keys the service-linked roles' records carried so far
	for i, e := range evs {
		rec, ident := rec(e), sub(rec(e), "userIdentity")
		issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
		name, svc := str(rec, "eventName"), str(ident, "invokedBy")
		_, session, _ := strings.Cut(str(ident, "principalId"), ":")
		role := ""
		switch str(issuer, "userName") {
		case execRole:
			role = execRole
		case taskRole:
			role = taskRole
		}
		attributed := e.Label.Attribution != nil && e.Label.Attribution.Kind == "aws_service"
		if str(rec, "eventType") != "AwsServiceEvent" {
			callIDs[str(rec, "requestID")] = true
		}
		switch {
		case str(rec, "eventType") == "AwsServiceEvent":
			got["event "+svc]++
			if len(ident) != 2 || str(ident, "accountId") != account || str(rec, "sourceIPAddress") != svc || str(rec, "userAgent") != svc ||
				rec["tlsDetails"] != nil || !attributed || e.Label.Attribution.Value != svc {
				t.Errorf("record %d, %s's own event %s: %v (%v)", i, svc, name, rec, e.Label.Attribution)
			}
			if rid := str(rec, "requestID"); rid != "" && (len(rid) != 36 || callIDs[rid]) {
				t.Errorf("record %d, %s's own event %s: requestID %q is a call's, want one of the event's own", i, svc, name, rid)
			}
		case str(ident, "type") == "AWSService":
			got["principal "+svc]++
			// the credentials, for the role the ARN names in the session: the records after it carry them
			user, credentials := sub(sub(rec, "responseElements"), "assumedRoleUser"), sub(sub(rec, "responseElements"), "credentials")
			if arn := str(user, "arn"); strings.Contains(arn, ":assumed-role/") {
				role, session, _ := strings.Cut(strings.TrimPrefix(arn, "arn:aws:sts::"+account+":assumed-role/"), "/")
				id, _, _ := strings.Cut(str(user, "assumedRoleId"), ":")
				creds[role+"/"+session] = [3]string{id, str(credentials, "accessKeyId"), str(rec, "eventTime")}
			}
			if str(rec, "eventSource") != "sts.amazonaws.com" || name != "AssumeRole" || len(ident) != 2 || str(rec, "sourceIPAddress") != svc ||
				str(rec, "userAgent") != svc || rec["tlsDetails"] != nil || !attributed || e.Label.Attribution.Value != spec.Source {
				t.Errorf("record %d, a service principal's own call: %v (%v)", i, rec, e.Label.Attribution)
			}
			// When the response places the ARN as {caller}, the credentials are for the identity the run's records
			// authenticate with: the role the id names (a service-linked role's, or a task role's), in the session.
			if arn := str(sub(sub(rec, "responseElements"), "assumedRoleUser"), "arn"); arn != "" && principals < len(principalSteps) && apiHoldsCaller(principalSteps[principals]) && !identityARNs[arn] {
				t.Errorf("record %d, the credentials AssumeRole returns are for %s, which no record of the run authenticates with", i, arn)
			}
			principals++
		case role != "":
			got[role]++
			if met[role] == nil {
				met[role] = map[string]bool{}
			}
			met[role][session] = true
			scope := sub(ident, "inScopeOf")
			if c, ok := creds[role+"/"+session]; ok && (str(issuer, "principalId") != c[0] || str(ident, "accessKeyId") != c[1] ||
				str(sub(sub(ident, "sessionContext"), "attributes"), "creationDate") != c[2]) {
				t.Errorf("record %d, the task role's %s carries the id %s and the key %s, want the %s and %s its AssumeRole at %s returned", i, name, str(issuer, "principalId"), str(ident, "accessKeyId"), c[0], c[1], c[2])
			}
			if str(issuer, "type") != "Role" || str(issuer, "arn") != "arn:aws:iam::"+account+":role/"+role || !strings.Contains(str(issuer, "principalId"), "EXAMPLE") ||
				str(ident, "principalId") != str(issuer, "principalId")+":"+session || str(ident, "arn") != "arn:aws:sts::"+account+":assumed-role/"+role+"/"+session ||
				!strings.HasPrefix(str(ident, "accessKeyId"), "ASIA") || !strings.Contains(str(ident, "accessKeyId"), "EXAMPLE") ||
				!reflect.DeepEqual(scope, map[string]any{"credentialsIssuedTo": "arn:aws:ecs:" + region + ":" + account + ":task/" + cluster + "/" + session, "issuerType": "AWS::ECS::Task"}) ||
				str(ident, "invokedBy") != "" || rec["tlsDetails"] == nil || str(sub(rec, "tlsDetails"), "clientProvidedHostHeader") != hosts[name] ||
				!strings.HasPrefix(str(rec, "userAgent"), w.AWS.UserAgents.SDKGo) || !attributed || e.Label.Attribution.Value != exec.AssumedBy {
				t.Errorf("record %d, the task role's %s: %v", i, name, rec)
			}
		case str(ident, "arn") == "" && str(ident, "type") == "AssumedRole":
			got["scope alone"]++
			scope := sub(ident, "inScopeOf")
			fields := strings.Split(str(sub(rec, "requestParameters"), "clientInstanceId"), "_") // ecs:<cluster>_<task>_<task>-<n>: the task is the session
			var agent map[string]any
			if len(fields) > 1 {
				agent = actors[execRole+"/"+fields[1]]
			}
			if len(ident) != 3 || scope == nil || len(scope) != 0 || str(ident, "accountId") != account || str(rec, "userAgent") != exec.Source ||
				rec["tlsDetails"] != nil || sessionID == "" || str(sub(rec, "requestParameters"), "sessionId") != sessionID || name != "OpenDataChannel" ||
				agent == nil || rec["sourceIPAddress"] != agent["address"] || !attributed {
				t.Errorf("record %d, the scope alone on the data channel: %v", i, rec)
			}
		case svc != "" && spec.Services[svc].Role == str(issuer, "userName"):
			got["service-linked role "+svc+" to "+str(rec, "eventSource")]++
			_, slrSession, _ := strings.Cut(str(ident, "principalId"), ":")
			c, assumed := creds[spec.Services[svc].Role+"/"+slrSession]
			switch {
			case assumed && (str(issuer, "principalId") != c[0] || str(ident, "accessKeyId") != c[1] ||
				str(sub(sub(ident, "sessionContext"), "attributes"), "creationDate") != c[2]):
				t.Errorf("record %d, the service-linked role's %s carries the id %s and the key %s, want the %s and %s its last AssumeRole at %s returned", i, name, str(issuer, "principalId"), str(ident, "accessKeyId"), c[0], c[1], c[2])
			case !assumed && slrKeys[str(ident, "accessKeyId")]: // before its session's first AssumeRole: a session of its own
				t.Errorf("record %d, the service-linked role's %s before its session's first AssumeRole reuses a key: %v", i, name, rec)
			}
			slrKeys[str(ident, "accessKeyId")] = true
			if !strings.HasPrefix(str(issuer, "arn"), "arn:aws:iam::"+account+":role/aws-service-role/") || !strings.HasSuffix(str(issuer, "arn"), "/"+str(issuer, "userName")) ||
				str(rec, "sourceIPAddress") != svc || str(rec, "userAgent") != svc || rec["tlsDetails"] != nil || sub(ident, "sessionContext") == nil ||
				!attributed || e.Label.Attribution.Value != svc {
				t.Errorf("record %d, the service-linked role's %s: %v", i, name, rec)
			}
		case svc != "":
			got["through "+svc]++
			if str(issuer, "userName") != w.CIRole || str(rec, "sourceIPAddress") != svc || str(rec, "userAgent") != svc || rec["tlsDetails"] != nil ||
				sub(ident, "sessionContext") == nil {
				t.Errorf("record %d, %s logged through %s: %v", i, name, svc, rec)
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the records %v, want %v", got, want)
	}
	for role, ss := range sessions { // a role's sessions are as many as the spec names, each its own actor: a key and an address
		keys, addresses := map[string]bool{}, map[string]bool{}
		for s := range met[role] {
			if a := actors[role+"/"+s]; a != nil {
				keys[fmt.Sprint(a["key"])] = true
				addresses[fmt.Sprint(a["address"])] = true
			}
		}
		if len(met[role]) != len(ss) || len(keys) != len(ss) || len(addresses) != len(ss) {
			t.Errorf("%s: %d sessions met, %d keys and %d addresses, want the %d the spec names", role, len(met[role]), len(keys), len(addresses), len(ss))
		}
	}
	for s := range met[execRole] { // both roles of a task call from the task's address
		if e, t2 := actors[execRole+"/"+s], actors[taskRole+"/"+s]; e != nil && t2 != nil && e["address"] != t2["address"] {
			t.Errorf("task %s: the execution role calls from %v, the task role from %v", s, e["address"], t2["address"])
		}
	}
	if len(met[execRole]) < 2 {
		t.Errorf("the execution role has %d sessions, want a task's at least two", len(met[execRole]))
	}
}

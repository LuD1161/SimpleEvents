package aws

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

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
	// apiTempKeyID is a key of temporary credentials (a user's GetSessionToken, a role's session); apiRoleID a
	// role's unique id.
	apiTempKeyID = regexp.MustCompile(`^ASIA[A-Z2-7]{16}$`)
	apiRoleID    = regexp.MustCompile(`^AROA[A-Z2-7]{17}$`)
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
			if r, isRef := s[0].(apispec.Ref); isRef && apispec.RefKind(r) == "epoch-s" { // a JSON number of seconds
				if n, isNum := got.(int64); isNum && n > 1e9 && n < 1e11 {
					return ""
				}
				return fmt.Sprintf("%s: want a time in seconds, got %v", path, got)
			}
			if r, isRef := s[0].(apispec.Ref); isRef && apispec.RefKind(r) == "epoch-s-exp" { // EKS: a JSON number of seconds, exponent form
				if n, isNum := got.(json.Number); isNum && epochSExpRe.MatchString(n.String()) {
					return ""
				}
				return fmt.Sprintf("%s: want a time in seconds in exponent form, got %v", path, got)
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
	epochSExpRe = regexp.MustCompile(`^-?[0-9]\.[0-9]{1,18}E-?[0-9]+$`)
	ipLiteralRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	isoRe       = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
)

// capturedAddress is the first IPv4 address in s that could be a capture's own: not a private (RFC 1918),
// loopback, link-local, unspecified or documentation address. A spec writes the addresses a service's settings
// hold as constants of those blocks (an EKS cluster's service CIDR 172.20.0.0/16, a public endpoint open to
// 0.0.0.0/0 or to a documentation address); a caller's public address is never one of them.
func capturedAddress(s string) string {
	for _, m := range ipLiteralRe.FindAllString(s, -1) {
		ip := net.ParseIP(m)
		if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || docAddress(m) {
			continue
		}
		return m
	}
	return ""
}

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
		if capturedAddress(t) != "" {
			*out = append(*out, path+": address "+t)
		}
		// Nor an IPv6 one a network routes (an Amazon-provided block): private, unspecified, documentation (RFC
		// 3849) and benchmarking ones stay (a VPC run's own blocks).
		if a := apispec.RoutableAddress(t); a != "" {
			*out = append(*out, path+": address "+a)
		}
	}
}

// docAddress says whether an IPv4 address is in a range RFC 5737 reserves for documentation (192.0.2.0/24,
// 198.51.100.0/24, 203.0.113.0/24): the coverage run's own example data (a Logs lookup table), never a real host.
func docAddress(ip string) bool {
	for _, p := range []string{"192.0.2.", "198.51.100.", "203.0.113."} {
		if strings.HasPrefix(ip, p) {
			return true
		}
	}
	return false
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
// kind (hex, a UUID, base32, uppercase, lowercase, digits).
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
	case "upper":
		return len(s) == id.N && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == ""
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

// apiHostError says how the clientProvidedHostHeader of a step's record differs from the host the spec names
// (Step.Host: a template that may name the Region, the account or a name of the run, S3's virtual-hosted bucket,
// DynamoDB's account endpoint),
// else from the eventSource's own endpoint.
func apiHostError(st apiStep, host, source, region, where string) string {
	if st.Host != nil {
		return apiShapeError(st.Host, host, where)
	}
	if want := apiHost(source, region); host != want {
		return fmt.Sprintf("%s: %s, want %s", where, host, want)
	}
	return ""
}

// s3RequestID is the requestID S3 returns (x-amz-request-id): 16 uppercase hexadecimal characters.
var s3RequestID = regexp.MustCompile(`^[0-9A-F]{16}$`)

// ddbAccountHost is DynamoDB's account endpoint after the account: its data, streams or vector search plane in a
// Region.
var ddbAccountHost = regexp.MustCompile(`^\.(?:ddb|streams-ddb|search-ddb)\.[a-z]{2}(?:-[a-z]+)+-[0-9]\.amazonaws\.com$`)

// ddbRequestID is the requestID DynamoDB logs: 52 base32hex characters (0-9A-V).
var ddbRequestID = regexp.MustCompile(`^[0-9A-V]{52}$`)

// apiOwnRequestID says whether rid is a requestID the service draws for a record of its own: S3's form for S3,
// DynamoDB's for DynamoDB, a UUID for every other service.
func apiOwnRequestID(rid, source string) bool {
	switch source {
	case "s3.amazonaws.com":
		return s3RequestID.MatchString(rid)
	case "dynamodb.amazonaws.com":
		return ddbRequestID.MatchString(rid)
	}
	return uuidRe.MatchString(rid)
}

// apiRunRecords checks each record of a run against the step of the spec it replays: the top-level keys, the
// error code, the shape of both blocks, the message template and the host tlsDetails names.
// apiSessionKey prefixes the count apiRunRecords keeps of the job's own session records.
const apiSessionKey = "session "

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
		// The job's own session records (a new OIDC session when the last one expired between two slots, the
		// AssumeRole into the role without permissions before its first record) are not the spec's: told apart by
		// what they are, not by their eventSource, as every record of STS's own run is STS's too.
		if apiSessionRecord(rec, service) {
			if str(rec, "eventName") == "AssumeRole" && (k >= len(steps) || steps[k].Caller != "restricted") {
				t.Fatalf("%s: record %d assumes the role without permissions before %d, a step of another caller", service, i, k)
			}
			emitted[apiSessionKey+str(rec, "eventName")]++ // keyed apart from STS's own steps of the same name
			continue
		}
		if k >= len(steps) {
			t.Fatalf("%s: record %d (%s) is beyond the spec", service, i, str(rec, "eventName"))
		}
		st := steps[k]
		k++
		emitted[st.Op]++
		where := fmt.Sprintf("%s record %d (%s)", service, i, st.Op)
		if str(rec, "eventSource") != apiStepSource(spec, st) || str(rec, "eventName") != firstNonEmpty(st.Name, st.Op) {
			t.Fatalf("%s: is %s %s (step %d)", where, str(rec, "eventSource"), str(rec, "eventName"), k-1)
		}
		if data := str(rec, "eventCategory") == "Data"; data != st.Data || rec["managementEvent"] != !st.Data {
			t.Errorf("%s: eventCategory %v and managementEvent %v, want a data event %v", where, rec["eventCategory"], rec["managementEvent"], st.Data)
		}
		if want := spec.Keysets[st.Keys]; !reflect.DeepEqual(apiKeys(rec), want) {
			t.Errorf("%s: keys %v, want %v", where, apiKeys(rec), want)
		}
		if got := str(rec, "errorCode"); got != st.Error {
			t.Errorf("%s: errorCode %q, want %q", where, got, st.Error)
		}
		// A data event (CloudWatch's metric APIs, SSM's control channel) is logged as one, the rest as management events.
		if want := map[bool]string{true: "Data", false: "Management"}[st.Data]; str(rec, "eventCategory") != want || rec["managementEvent"] != !st.Data {
			t.Errorf("%s: eventCategory %v, managementEvent %v, want %s", where, rec["eventCategory"], rec["managementEvent"], want)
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
		if st.Event != "" && st.Service == "" {
			// The service's own event in the caller's session (the key of an S3 batch delete): the caller as
			// principal, with tlsDetails, no requestID of its own, and the call's as its parentRequestID.
			ident := sub(rec, "userIdentity")
			if str(rec, "eventType") != st.Event || rec["requestID"] != nil || rec["tlsDetails"] == nil || str(ident, "type") != "AssumedRole" ||
				str(ident, "invokedBy") != "" || str(sub(rec, "additionalEventData"), "parentRequestID") != lastCallID {
				t.Errorf("%s: a service event in the caller's session %v", where, rec)
			}
		} else if st.Event != "" { // a service event: the account alone as principal, under the name the spec says, no tlsDetails, and a requestID when the capture's had one (composed, the call's, or one of its own)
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
		} else if st.RequestID == nil && (st.Event == "" || rec["requestID"] != nil) && (rec["requestID"] == nil || !apiOwnRequestID(rid, str(rec, "eventSource")) || rid == lastCallID) {
			t.Errorf("%s: requestID %q is not a UUID of its own", where, rid)
		}
		if st.call {
			lastCallID = rid
		}
		if ident := sub(rec, "userIdentity"); st.Event == "" && st.Service == "" && st.Identity != apispec.IdentityService { // a record of a caller's own session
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
		if ident := sub(rec, "userIdentity"); st.Identity == apispec.IdentityService {
			// A service acting as itself: the type AWSService and invokedBy alone, its name as the source and the
			// user agent, no tlsDetails, in the run's account (Logs creating the log stream that validates a
			// delivery, SNS delivering a message to a subscribed SQS queue).
			if len(ident) != 2 || str(ident, "type") != "AWSService" || str(ident, "invokedBy") != st.Via || str(rec, "recipientAccountId") != account ||
				str(rec, "sourceIPAddress") != st.Via || str(rec, "userAgent") != st.Via || rec["tlsDetails"] != nil ||
				evs[i].Label.Attribution == nil || evs[i].Label.Attribution.Kind != "aws_service" || evs[i].Label.Attribution.Value != st.Via {
				t.Errorf("%s: the service is not acting as itself: %v", where, rec)
			}
		} else if st.Identity != "" {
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
		if host := str(sub(rec, "tlsDetails"), "clientProvidedHostHeader"); host != "" {
			if e := apiHostError(st, host, str(rec, "eventSource"), str(rec, "awsRegion"), where+".tlsDetails"); e != "" {
				t.Errorf("%s: %s", service, e)
			}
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
		if u := spec.Users[st.Caller]; u.Name != "" { // another caller of the run: one identity for all of its records
			if first, seen := users[st.Caller]; seen {
				if !reflect.DeepEqual(ident, first) {
					t.Errorf("%s: the identity of %s changed from %v", where, st.Caller, first)
				}
			} else {
				users[st.Caller] = ident
				if e := apiUserIdentityError(u, ident, account); e != "" {
					t.Errorf("%s: %s: userIdentity %v", where, e, ident)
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
		ci, denied, user, scoped, issued, anonymous, itself := 0, 0, 0, 0, 0, 0, 0
		for _, e := range evs[1:] {
			rec := rec(e)
			if str(rec, "eventSource") != spec.Source || apiSessionRecord(rec, service) {
				continue // another service's API, or the job's own session (STS's run logs both to STS)
			}
			ident := sub(rec, "userIdentity")
			issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
			switch {
			case str(issuer, "userName") == w.CIRole:
				ci++
			case str(issuer, "userName") == apiDeniedRole(service):
				denied++
			case str(ident, "type") == "AWSAccount" && str(ident, "accountId") == apispec.Anonymous:
				anonymous++ // a request with no credentials, as S3 logs it: no principal
				if len(ident) != 3 || str(ident, "principalId") != "" {
					t.Errorf("%s: the anonymous requester %v", service, ident)
				}
			case apiSpecUser(spec, names, ident) != "":
				user++ // a caller of the spec's users (an IAM user, a role's session the run assumed, a SAML user)
			case str(rec, "eventType") == "AwsServiceEvent":
				// the service's own event, by no caller: checked record by record in apiRunRecords
			case str(ident, "type") == "AWSService":
				itself++ // the service acting as itself (identity: service): checked record by record in apiRunRecords
			case str(ident, "arn") == "" && str(ident, "type") == "AssumedRole":
				scoped++ // the scope alone as the identity (identity: scope): checked record by record in apiRunRecords
			default:
				svc := str(ident, "invokedBy")
				s, ok := spec.Services[svc]
				if !ok && svc == "" {
					// A role another service assumes calls directly: under the service the spec keys it by, by its
					// role, which is a name of the run (the same role stands under each service it called). A
					// service-linked role's own code calls directly too (EC2 Instance Connect), by the role's name.
					for name, cand := range spec.Services {
						if (cand.AssumedBy != "" && names[strings.Trim(cand.Role, "{}")] == str(issuer, "userName")) ||
							(cand.AssumedBy == "" && cand.Role == str(issuer, "userName")) {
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
					// or a step's constant session (DynamoDB's replication role acts in ProdReplDynamoSession too)
					if !apiIDShape(spec.IDs[strings.Trim(s.Session, "{}")], session) && !sessions[svc][session] {
						t.Errorf("%s: service session %q, want an id of the shape of %s", service, session, s.Session)
					}
				case strings.HasPrefix(s.Session, "{r"):
					if session != names[strings.Trim(s.Session, "{}")] {
						t.Errorf("%s: function session %q, want %q", service, session, names[strings.Trim(s.Session, "{}")])
					}
				case strings.Contains(s.Session, "{") && s.Session != "{caller-session}":
					// A placeholder within constant text: the constant around the account, a name or an id the run drew.
					if !apiSessionTemplate(s.Session, account, names).MatchString(session) {
						t.Errorf("%s: service session %q, want %s", service, session, s.Session)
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
		wantUser := 0
		for label := range spec.Users {
			wantUser += countCaller(spec, label)
		}
		if denied != countCaller(spec, "restricted") || ci != countCaller(spec, "ci") || user != wantUser {
			t.Errorf("%s: %d records from the denied role, %d from the CI role and %d from the other callers, want %d, %d and %d", service, denied, ci, user,
				countCaller(spec, "restricted"), countCaller(spec, "ci"), wantUser)
		}
		if anonymous != countCaller(spec, apispec.Anonymous) {
			t.Errorf("%s: %d anonymous records, want %d", service, anonymous, countCaller(spec, apispec.Anonymous))
		}
		wantScoped, wantItself := 0, 0
		for _, st := range apiSteps(spec) {
			switch st.Identity {
			case apispec.IdentityScope:
				if apiStepSource(spec, st) != spec.Source {
					continue // logged by another service's API: a task role's records are SSM's (TestAPIRunECSTasks)
				}
				wantScoped++
			case apispec.IdentityService:
				if st.Api == "" { // the count above reads the spec's own eventSource: AWS Config's AssumeRole is STS's
					wantItself++
				}
			}
		}
		if scoped != wantScoped || itself != wantItself {
			t.Errorf("%s: %d records with the scope alone as the identity and %d by the service itself, want %d and %d", service, scoped, itself, wantScoped, wantItself)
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

func TestAPIRunLambda(t *testing.T) {
	t.Parallel()
	spec := apiSpecSet()["lambda"]
	w := sdktest.World()
	evs := mustDrive(t, "lambda", 11, 0, w.AWSStaging, w.AWSRegions[0])
	names := map[string]int{}
	var last map[string]any
	executions, afterInvoke, data, deniedInvoke := 0, 0, 0, 0
	for _, e := range evs {
		r := rec(e)
		if str(r, "eventSource") != spec.Source {
			continue
		}
		name := str(r, "eventName")
		names[name]++
		ident := sub(r, "userIdentity")
		if str(r, "eventCategory") == "Data" {
			data++
			if r["managementEvent"] != false {
				t.Errorf("%s: a data event with managementEvent %v", name, r["managementEvent"])
			}
		} else if str(r, "eventCategory") != "Management" || r["managementEvent"] != true {
			t.Errorf("%s: eventCategory %v, managementEvent %v", name, r["eventCategory"], r["managementEvent"])
		}
		switch name {
		case "Invoke":
			if str(ident, "type") == "AssumedRole" {
				last = r
			}
		case "Invoke20150331":
			deniedInvoke++
			if str(r, "errorCode") != "AccessDenied" || r["requestParameters"] != nil ||
				str(sub(sub(ident, "sessionContext"), "sessionIssuer"), "userName") != apiDeniedRole("lambda") {
				t.Errorf("the denied Invoke: %v", r)
			}
		case "InvokeExecution":
			executions++
			if len(ident) != 2 || str(ident, "type") != "AWSService" || str(ident, "invokedBy") != spec.Source ||
				str(r, "sourceIPAddress") != spec.Source || str(r, "userAgent") != spec.Source || r["tlsDetails"] != nil ||
				str(r, "eventCategory") != "Data" || !uuidRe.MatchString(str0(r, "sharedEventID")) {
				t.Errorf("InvokeExecution is not Lambda's own data event: %v", r)
			}
			if last != nil && str(r, "requestID") == str(last, "requestID") {
				afterInvoke++
			}
		}
	}
	for _, want := range []string{"CreateFunction20150331", "UpdateFunctionCode20150331v2", "AddPermission20150331v2", "GetAccountSettings20160819",
		"PutFunctionConcurrency20171031", "PublishLayerVersion20181031", "CreateFunctionUrlConfig", "PutResourcePolicy"} {
		if names[want] == 0 {
			t.Errorf("the run logs no %s: %v", want, names)
		}
	}
	for _, unsuffixed := range []string{"CreateFunction", "UpdateFunctionCode", "AddPermission"} {
		if names[unsuffixed] != 0 {
			t.Errorf("the run logs %s under the operation's name, not Lambda's", unsuffixed)
		}
	}
	wantData := 0
	for _, st := range apiSteps(spec) {
		if st.Data {
			wantData++
		}
	}
	if data != wantData || wantData == 0 || deniedInvoke == 0 || executions != 2 || afterInvoke != 1 {
		t.Errorf("%d data events (want %d), %d denied Invoke, %d InvokeExecution (want 2: one of InvokeAsync, one after an asynchronous Invoke, %d of them under its requestID)",
			data, wantData, deniedInvoke, executions, afterInvoke)
	}
}

// apiUserIdentityError says what is wrong with the userIdentity of a record a caller of the spec's users made,
// by its kind: an IAM user with its own key, the same with GetSessionToken's credentials, a session of a role the
// run assumed itself, a SAML user. Every id is visibly fake (EXAMPLE).
func apiUserIdentityError(u apispec.User, ident map[string]any, account string) string {
	ctx := sub(ident, "sessionContext")
	at := sub(ctx, "attributes")
	session := func() string {
		if len(at) != 2 || !isoRe.MatchString(str(at, "creationDate")) || str(at, "mfaAuthenticated") != "false" {
			return "a session's attributes say when it began and that it was made without MFA"
		}
		return ""
	}
	switch u.Kind {
	case "", "token":
		name := str(ident, "userName")
		if str(ident, "type") != "IAMUser" || str(ident, "accountId") != account || str(ident, "arn") != "arn:aws:iam::"+account+":user/"+name ||
			!apiUserID.MatchString(str(ident, "principalId")) || !strings.Contains(str(ident, "principalId"), "EXAMPLE") {
			return "an IAM user"
		}
		// The user's own key is visibly fake; a temporary key is the one GetSessionToken returned earlier in the
		// run, drawn as every returned key is.
		if u.Kind == "" && (!apiKeyID.MatchString(str(ident, "accessKeyId")) || !strings.Contains(str(ident, "accessKeyId"), "EXAMPLE") || ctx != nil) {
			return "a user's own key, no session"
		}
		if u.Kind == "token" {
			if !apiTempKeyID.MatchString(str(ident, "accessKeyId")) || len(ctx) != 1 {
				return "a user's temporary key and a session"
			}
			return session()
		}
	case "role":
		is := sub(ctx, "sessionIssuer")
		role, rid := str(is, "userName"), str(is, "principalId")
		_, sess, _ := strings.Cut(str(ident, "principalId"), ":")
		if str(ident, "type") != "AssumedRole" || str(ident, "accountId") != account || !apiRoleID.MatchString(rid) || !strings.Contains(rid, "EXAMPLE") ||
			str(ident, "principalId") != rid+":"+sess || str(ident, "arn") != "arn:aws:sts::"+account+":assumed-role/"+role+"/"+sess ||
			str(is, "arn") != "arn:aws:iam::"+account+":role/"+role || !apiTempKeyID.MatchString(str(ident, "accessKeyId")) ||
			(ctx["sourceIdentity"] != nil) != (u.SourceIdentity != "") {
			return "a role's session"
		}
		return session()
	case "saml":
		provider, name := str(ident, "identityProvider"), str(ident, "userName")
		if len(ident) != 4 || str(ident, "type") != "SAMLUser" || str(ident, "principalId") != provider+":"+name || !strings.Contains(name, "@") {
			return "a SAML user"
		}
	}
	return ""
}

// apiSpecUser is the label of the caller among the spec's users a record's identity is, "" for none: an IAM user
// by its name, a role's session by the role and the session, a SAML user by its NameID.
func apiSpecUser(spec *apispec.Spec, names map[string]string, ident map[string]any) string {
	for label, u := range spec.Users {
		name := names[u.Name]
		switch u.Kind {
		case "", "token":
			if str(ident, "type") == "IAMUser" && str(ident, "userName") == name && (u.Kind == "token") == (ident["sessionContext"] != nil) {
				return label
			}
		case "role":
			if str(ident, "type") == "AssumedRole" && strings.HasSuffix(str(ident, "arn"), ":assumed-role/"+name+"/"+names[u.Session]) {
				return label
			}
		case "saml":
			if str(ident, "type") == "SAMLUser" && str(ident, "userName") == name {
				return label
			}
		}
	}
	return ""
}

// apiSessionTemplate matches a session a spec writes as a placeholder within constant text: the account and the
// names of the run as they are, an id or the caller's session as any text.
func apiSessionTemplate(tmpl, account string, names map[string]string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	last := 0
	for _, m := range apispec.SessionRefs.FindAllStringIndex(tmpl, -1) {
		b.WriteString(regexp.QuoteMeta(tmpl[last:m[0]]))
		switch ref := strings.Trim(tmpl[m[0]:m[1]], "{}"); {
		case ref == "account":
			b.WriteString(regexp.QuoteMeta(account))
		case strings.HasPrefix(ref, "r"):
			b.WriteString(regexp.QuoteMeta(names[ref]))
		default:
			b.WriteString(".+")
		}
		last = m[1]
	}
	b.WriteString(regexp.QuoteMeta(tmpl[last:]) + "$")
	return regexp.MustCompile(b.String())
}

// countCaller is how many records of the run a caller makes to the service's own API: a record that went to
// another service's API (api) is not counted, as the test reads the records by eventSource.
func countCaller(spec *apispec.Spec, caller string) int {
	n := 0
	for _, st := range apiSteps(spec) {
		// The caller's own records of the spec's API: its operations, and those of the API it does not list (VPC's
		// caller reading EC2's subnets).
		if st.Service == "" && (st.Api == "" || st.Api == spec.Source) && st.Identity != apispec.IdentityService && apiStepCaller(st) == caller {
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
		if sessions := emitted[apiSessionKey+"AssumeRoleWithWebIdentity"]; sessions < len(apiSteps(spec))/7 {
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
		if s := emitted[apiSessionKey+"AssumeRoleWithWebIdentity"]; s < 2 || s > len(steps)+1 {
			t.Errorf("%s: %d sessions for %d records thirteen hours apart", service, s, len(steps))
		}
	}
}

// apiVersionRe is the API version Lambda's event names carry (CreateFunction20150331, UpdateFunctionCode20150331v2),
// which IAM's action names do not.
var apiVersionRe = regexp.MustCompile(`20[0-9]{6}(v[0-9]+)?$`)

// The three Route 53 APIs have distinct endpoint and CloudTrail behavior.
func TestAPIRunRoute53Endpoints(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	const runRegion = "us-west-2"
	for _, tc := range []struct {
		service string
		region  string
		host    string
		version string
	}{
		{"route53", "us-east-1", "route53.amazonaws.com", "2013-04-01"},
		{"route53domains", "us-east-1", "route53domains.us-east-1.amazonaws.com", ""},
		{"route53resolver", runRegion, "route53resolver.us-west-2.amazonaws.com", ""},
	} {
		t.Run(tc.service, func(t *testing.T) {
			spec := apiSpecSet()[tc.service]
			steps := apiSteps(spec)
			n := 0
			for _, e := range mustDrive(t, tc.service, 11, 0, w.AWSStaging, runRegion) {
				r := rec(e)
				if str(r, "eventSource") != spec.Source {
					continue
				}
				if n >= len(steps) {
					t.Fatal("more records than steps")
				}
				st := steps[n]
				n++
				if r["awsRegion"] != tc.region || sub(r, "tlsDetails")["clientProvidedHostHeader"] != tc.host {
					t.Errorf("%s: region %v and TLS details %v", st.Op, r["awsRegion"], r["tlsDetails"])
				}
				version, hasVersion := r["apiVersion"]
				wantVersion := slices.Contains(spec.Keysets[st.Keys], "apiVersion")
				if hasVersion != wantVersion || hasVersion && version != tc.version {
					t.Errorf("%s: apiVersion = %v, present = %t", st.Op, version, hasVersion)
				}
			}
			if n != len(steps) {
				t.Errorf("replayed %d records for %d steps", n, len(steps))
			}
		})
	}
}

func TestAPIRunRoute53IDPrefixes(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	events := mustDrive(t, "route53", 11, 0, w.AWSStaging, "us-east-1")
	for _, target := range []struct {
		object string
		prefix string
	}{
		{"hostedZone", "/hostedzone/Z"},
		{"changeInfo", "/change/C"},
		{"delegationSet", "/delegationset/N"},
	} {
		var count int
		for _, e := range events {
			id := str0(sub(sub(rec(e), "responseElements"), target.object), "id")
			if id == "" {
				continue
			}
			count++
			if !strings.HasPrefix(id, target.prefix) {
				t.Errorf("%s ID %q should start with %q", target.object, id, target.prefix)
			}
		}
		if count == 0 {
			t.Errorf("no %s ID replayed", target.object)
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
	const account = "100000000001"
	for _, service := range apiServices() {
		spec := apiSpecSet()[service]
		evs := mustDrive(t, service, 5, 1, account, "us-east-1")
		// The role without permissions is refused by the service's own API and by the APIs of the other services
		// the run calls (EC2's, beside EC2 Instance Connect): each logs its own form.
		refused, sources := 0, map[string]bool{spec.Source: true}
		bare := map[string]bool{} // the denied calls the capture shows with no parameters (VPC's CreateInternetGateway)
		for _, st := range apiSteps(spec) {
			if st.Caller == "restricted" && authzError(st.Error) && st.Params == nil {
				bare[st.Op] = true
			}
			if service != "securityhub" && st.Caller == "restricted" && authzError(st.Error) && (st.Api == "" || st.Api == spec.Source) { // the spec's own API: the records counted below
				refused++
				sources[apiStepSource(spec, st)] = true
			}
		}
		seen := 0
		for _, e := range evs {
			rec := rec(e)
			src := str(rec, "eventSource")
			if !authzError(str(rec, "errorCode")) || !sources[src] {
				continue
			}
			issuer := sub(sub(sub(rec, "userIdentity"), "sessionContext"), "sessionIssuer")
			if str0(issuer, "userName") != apiDeniedRole(service) {
				continue // a denial by the service itself, which does not log the IAM form
			}
			if service == "securityhub" {
				continue // Security Hub logs its own failures with the code alone, not the IAM denial form
			}
			seen++
			op := str(rec, "eventName")
			msg := str(rec, "errorMessage")
			// IAM's action uses the service name (IAM Identity Center's admin API, the spec's own, is authorized as
			// sso; VPC's operations, EC2's API, as ec2), or the other service's whose API the call went to.
			prefix := firstNonEmpty(map[string]string{"identitycenter": "sso", "vpc": "ec2"}[service], spec.Service)
			if src != spec.Source {
				prefix = hostPrefix(src)
			}
			// Without Lambda's API version suffix, and the operation's own name when the record is logged again under
			// a lower-case one (Route 53 Domains' pushDomain).
			action := prefix + ":" + apiDeniedAction(service, apiVersionRe.ReplaceAllString(op, ""))
			if iam, ok := apiIAMActions[action]; ok {
				action = iam
			} else if iam, ok := apiDenialActions[action]; ok {
				action = iam
			}
			if service == "guardduty" {
				message := str(sub(rec, "responseElements"), "message")
				if message != "" && !strings.Contains(message, action) && !strings.Contains(message, "iam:PassRole") {
					t.Errorf("guardduty %s: response message %q", op, message)
				}
				continue
			}
			if service == "route53" && op == "ListHostedZonesByVPC" { // Route 53 checks the VPC with EC2 and returns EC2's denial
				if e := ec2DenialError(msg, "ec2:DescribeVpcs", "arn:aws:sts::100000000001:assumed-role/"+apiDeniedRole(service)+"/APICoverage"); e != "" {
					t.Errorf("%s %s: %s", service, op, e)
				}
				continue
			}
			if service == "signin" { // the Sign-In API's own text, naming the logged action, and the request kept
				if msg != "Authorization denied for action: "+action || rec["requestParameters"] == nil {
					t.Errorf("signin %s: message %q, request %v", op, msg, rec["requestParameters"])
				}
				continue
			}
			if service == "guardduty" {
				message := str(sub(rec, "responseElements"), "message")
				if message != "" && !strings.Contains(message, action) && !strings.Contains(message, "iam:PassRole") {
					t.Errorf("guardduty %s: response message %q", op, message)
				}
				continue
			}
			if src == "ec2.amazonaws.com" {
				if e := ec2DenialError(msg, action, "arn:aws:sts::"+account+":assumed-role/"+apiDeniedRole(service)+"/APICoverage"); e != "" {
					t.Errorf("ec2 %s: %s", op, e)
				}
				if rec["requestParameters"] == nil && !bare[op] {
					t.Errorf("%s %s: an EC2 denial keeps the request parameters, and logs none", service, op)
				}
				continue
			}
			head := "User: arn:aws:sts::" + account + ":assumed-role/" + apiDeniedRole(service) + "/APICoverage is not authorized to perform: "
			if service == "dynamodb" {
				// DynamoDB names the permission it checked, which is not always the operation (dynamodb:PutItem for
				// TransactWriteItems, dynamodb:PartiQLSelect for a SELECT statement, dynamodb:StartBulkOperation
				// for StartBulkPutItems), and a denied data event keeps its request parameters, as the capture shows.
				if !strings.HasPrefix(msg, head+"dynamodb:") || !strings.Contains(msg, " because no identity-based policy allows the dynamodb:") {
					t.Errorf("dynamodb %s: message %q", op, msg)
				}
				if rec["requestParameters"] != nil && rec["eventCategory"] != "Data" {
					t.Errorf("dynamodb %s: a denied management call has request parameters", op)
				}
				continue
			}
			// IAM's denial says why: no identity-based policy allows the action, or a resource-based policy denies it
			// explicitly (a secret whose policy denies the role). A call that passes a role is refused iam:PassRole
			// (SSM's CreateAssociation with the instance profile's role): the message names that action instead.
			keep := false
			if responseErrorSources[spec.Source] {
				// EKS logs no errorMessage: a write's denial has the text in responseElements, a read's the code
				// alone, and the request's parameters are kept.
				keep = true
				if _, exists := rec["errorMessage"]; exists {
					t.Errorf("%s %s: unexpected errorMessage %q", service, op, msg)
				}
				if spec.Operations[op].ReadOnly {
					if rec["responseElements"] != nil {
						t.Errorf("%s %s: denied read has responseElements", service, op)
					}
					continue
				}
				msg = str0(sub(rec, "responseElements"), "message")
				if msg == "" {
					t.Errorf("%s %s: denied write has no message in responseElements", service, op)
					continue
				}
				if msg == "User is not authorized to perform this action" {
					continue
				}
			}
			if service == "logs" && strings.HasPrefix(msg, "User with accountId: 100000000001 is not authorized to perform "+op+" on resources ") && strings.HasSuffix(msg, ".") {
				// Logs' own refusal of an Insights query (StartQuery), as the capture shows: the account and the log
				// groups, not the caller's ARN.
				if rec["requestParameters"] != nil {
					t.Errorf("logs %s: a denied call has request parameters", op)
				}
				continue
			}
			if service == "s3" {
				// S3 names its own permission, which is not always the operation (s3:ListAllMyBuckets for
				// ListBuckets, s3:ListBucket for ListObjects, s3:GetObject for HeadObject and a copy's source), and a
				// denied call keeps its request parameters, as the capture shows.
				if !strings.HasPrefix(msg, head+"s3:") || !strings.Contains(msg, " because no identity-based policy allows the s3:") {
					t.Errorf("s3 %s: message %q", op, msg)
				}
				if rec["requestParameters"] == nil && str(rec, "eventType") == "AwsApiCall" { // a batch delete's key logs none of its own
					t.Errorf("s3 %s: an S3 denial keeps the request parameters, and logs none", op)
				}
				continue
			}
			if service == "bedrock" {
				// Bedrock names the permission a call needs, which is not always the operation (bedrock:InvokeModel
				// for Converse), or logs the code alone, its text in responseElements (the agent APIs); an agent or
				// flow API's denial keeps its request parameters, as the capture shows.
				if msg != "" && (!strings.HasPrefix(msg, head+"bedrock:") || !strings.Contains(msg, " because no identity-based policy allows the bedrock:")) {
					t.Errorf("bedrock %s: message %q", op, msg)
				}
				continue
			}
			refused := action
			if strings.HasPrefix(msg, head+"iam:PassRole ") {
				refused = "iam:PassRole"
			}
			// CloudFormation's DetectStackDrift API is authorized as cloudformation:DetectStackResourceDrift: the
			// denial names the permission the service checks, not the API name (as the iam:PassRole case above).
			if service == "cloudformation" && op == "DetectStackDrift" {
				refused = "cloudformation:DetectStackResourceDrift"
			}
			// SNS names the action with its service in capitals (SNS:ListTopics) and SQS in lower case
			// (sqs:getqueueattributes), SQS adding where to read the authorization's details: the action is
			// compared without case.
			lower, want := strings.ToLower(msg), strings.ToLower(refused)
			if !strings.HasPrefix(lower, strings.ToLower(head)+want+" ") ||
				!strings.Contains(lower, " because no identity-based policy allows the "+want+" action") &&
					!strings.HasSuffix(msg, " with an explicit deny in a resource-based policy") &&
					// Identity Center refuses an application's access scope in words of its own, as its capture shows.
					(op != "PutApplicationAccessScope" || !strings.HasPrefix(msg, head+refused+" with the provided access scopes. ")) {
				t.Errorf("%s %s: message %q", service, op, msg)
			}
			if rec["requestParameters"] != nil && !keep {
				t.Errorf("%s %s: a denied call has request parameters", service, op)
			}
		}
		if seen != refused {
			t.Errorf("%s: %d denials of the %d the spec lists for the role without permissions", service, seen, refused)
		}
	}
}

// apiDenialActions are the IAM actions a denial names that are not the operation's and that the engine does not
// map itself (apiIAMActions): a batch call asks for the action of one (SNS's PublishBatch is sns:Publish, SQS's
// SendMessageBatch sqs:SendMessage).
var apiDenialActions = map[string]string{"sns:PublishBatch": "sns:Publish", "sqs:SendMessageBatch": "sqs:SendMessage",
	"sqs:DeleteMessageBatch": "sqs:DeleteMessage", "sqs:ChangeMessageVisibilityBatch": "sqs:ChangeMessageVisibility"}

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
	msg = strings.TrimPrefix(msg, "Failed to verify the given VPC by calling ec2:DescribeVpcs: ")
	msg = ec2ServiceSuffixRE.ReplaceAllString(msg, "")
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

// apiDeniedAction is the IAM action the captured denial names. Some services expose a lower-cased event name,
// and a batch operation can be denied under the underlying per-item action.
func apiDeniedAction(service, eventName string) string {
	if service == "route53resolver" && eventName == "BatchDeleteFirewallRule" {
		return "DeleteFirewallRule"
	}
	if eventName != "" {
		return strings.ToUpper(eventName[:1]) + eventName[1:]
	}
	return eventName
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
	ec2AuthIDRe        = regexp.MustCompile(`^[a-z2-7]{25}$`)
	ec2EncodedRe       = regexp.MustCompile(`^[A-Za-z0-9_-]{64,}$`)
	ec2ServiceSuffixRE = regexp.MustCompile(` \(Service: AmazonEC2; Status Code: 403; Error Code: UnauthorizedOperation; Request ID: [0-9a-f-]{36}; Proxy: null\)$`)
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
		// AWS Organizations' spec has no names or ids (a member account names the organization's constant example
		// ids alone), so the seed has nothing to move there.
		varies := service != "organizations"
		c1, c2 := sdktest.Ctx(3), sdktest.Ctx(4)
		// A run with no name of its own (EC2 Instance Connect's pushes keys to an instance id) draws none.
		if n1, n2 := apiNames(c1, spec), apiNames(c2, spec); varies && len(spec.Names) > 0 && reflect.DeepEqual(n1, n2) {
			t.Errorf("%s: names do not depend on the seed", service)
		}
		if n1, n2 := apiNames(c1, spec), apiNames(sdktest.Ctx(3), spec); !reflect.DeepEqual(n1, n2) {
			t.Errorf("%s: names differ between runs of a seed", service)
		}
		if i1, i2 := apiIDs(c1, spec), apiIDs(c1, spec); varies && len(spec.IDs) > 0 && reflect.DeepEqual(i1, i2) { // a spec may bind no id (Sign-In's)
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
	case "upper":
		return len(v) == id.N && strings.Trim(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == ""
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

// The embedded specs hold no literal account ID, IAM role ID, UUID, address or capture name, and every record
// of a run names one of the accounts a placeholder may become.
func TestAPISpecsSynthetic(t *testing.T) {
	t.Parallel()
	roleID := regexp.MustCompile(`\bAROA[A-Z0-9]{17}\b`)
	for _, service := range apiServices() {
		raw, err := apiSpecFiles.ReadFile("apidata/" + service + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if roleID.Match(raw) {
			t.Errorf("%s: literal IAM role ID in the spec", service)
		}
		for _, re := range []*regexp.Regexp{digits12Re, uuidRe, captureRe} {
			if m := re.Find(raw); m != nil {
				t.Errorf("%s: %q in the spec", service, m)
			}
		}
		if m := capturedAddress(string(raw)); m != "" {
			t.Errorf("%s: address %q in the spec", service, m)
		}
		if a := apispec.RoutableAddress(string(raw)); a != "" {
			t.Errorf("%s: address %q in the spec", service, a)
		}
		spec := apiSpecSet()[service]
		// A spec logs its service's eventSource: its name, except CloudWatch's, which logs as monitoring, and IAM
		// Identity Center's, whose spec's own is its admin API's (sso), VPC's, whose operations are EC2's API, and IAM Access Analyzer's (access-analyzer).
		if want := map[string]string{"cloudwatch": "monitoring.amazonaws.com", "identitycenter": "sso.amazonaws.com", "vpc": "ec2.amazonaws.com", "accessanalyzer": "access-analyzer.amazonaws.com"}[service]; spec.Source != firstNonEmpty(want, service+".amazonaws.com") {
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
		logged := map[string]string{} // an operation's row is keyed by the name the service logs it under
		for _, c := range spec.Calls {
			logged[c.Op] = firstNonEmpty(c.Name, c.Op)
		}
		for op, o := range spec.Operations {
			if o.Logged == "yes" && !rows["AwsApiCall/"+firstNonEmpty(logged[op], op)] {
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
		map[string]string{"r2": "widget-smoke-user-abcd"}, map[string]string{"i3": "AIDAEXAMPLE2222222222", "i4": "AKIAEXAMPLE222222222"}, apiSweepStart)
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
	failed := rec(apiRecord(c, apiSweepStart+60, spec, apiStep{Step: spec.Calls[0].Step, call: true}, a, str(a.Identity, "accountId"), "us-east-1", apiSweepStart, names, ids, "", "", nil))
	if resp, _ := failed["responseElements"].(map[string]any); failed["errorCode"] != "AlreadyExistsException" ||
		resp["keyId"] != "arn:aws:kms:us-east-1:100000000001:key/"+ids["i1"] || failed["readOnly"] != false {
		t.Fatalf("failed call: %v", failed)
	}
	null := rec(apiRecord(c, apiSweepStart+70, spec, apiStep{Step: spec.Calls[1].Step, call: true}, a, str(a.Identity, "accountId"), "us-east-1", apiSweepStart, names, ids, "", "", nil))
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

// CloudTrail's run logs a trail's tampering calls as its capture shows them, the case a detection of a stopped or
// narrowed trail reads: a successful StopLogging, DeleteTrail, UpdateTrail, PutEventSelectors or PutInsightSelectors
// names the trail in its request parameters (and its resources, when it logs them), and the same call by the role without permissions
// logs IAM's AccessDenied with no request parameters and no resources, the trail's ARN only inside errorMessage.
// LookupEvents, the reconnaissance read, is logged readOnly true, refused or not.
func TestAPIRunCloudTrailTampering(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	account, region := w.AWSStaging, w.AWSRegions[0]
	spec := apiSpecSet()["cloudtrail"]
	if spec == nil {
		t.Fatal("no CloudTrail spec")
	}
	evs := mustDrive(t, "cloudtrail", 11, 0, account, region)
	name := apiNames(sdktest.Ctx(11), spec)["r1"] // the trail the run creates
	trail := "arn:aws:cloudtrail:" + region + ":" + account + ":trail/" + name
	tamper := []string{"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "PutInsightSelectors"}
	denied, done := map[string]int{}, map[string]int{}
	lookups := 0
	for _, e := range evs {
		r := rec(e)
		if str(r, "eventSource") != "cloudtrail.amazonaws.com" {
			continue
		}
		op := str(r, "eventName")
		if op == "LookupEvents" {
			lookups++
			if r["readOnly"] != true {
				t.Errorf("LookupEvents readOnly %v, want true", r["readOnly"])
			}
		}
		if !slices.Contains(tamper, op) {
			continue
		}
		switch str0(r, "errorCode") {
		case "AccessDenied":
			denied[op]++
			if r["requestParameters"] != nil || r["resources"] != nil {
				t.Errorf("denied %s: request parameters %v, resources %v; want both null", op, r["requestParameters"], r["resources"])
			}
			if msg := str(r, "errorMessage"); !strings.Contains(msg, " on resource: "+trail+" because ") {
				t.Errorf("denied %s: message %q does not name %s", op, msg, trail)
			}
		case "":
			done[op]++
			params := sub(r, "requestParameters")
			if str(params, "name")+str(params, "trailName") != name || r["readOnly"] != false {
				t.Errorf("%s: request parameters %v, readOnly %v; want the trail %s, a write", op, params, r["readOnly"], name)
			}
			list, _ := r["resources"].([]any)
			for _, res := range list { // PutInsightSelectors logs none
				if m, _ := res.(map[string]any); str0(m, "ARN") != trail {
					t.Errorf("%s: resource %v, want %s", op, res, trail)
				}
			}
		}
	}
	for _, op := range tamper {
		if denied[op] == 0 || done[op] == 0 {
			t.Errorf("%s: %d successful and %d denied records, want both", op, done[op], denied[op])
		}
	}
	if lookups == 0 {
		t.Error("no LookupEvents record")
	}
}

// STS's run logs to STS, as the job's own session does: the OIDC session's AssumeRoleWithWebIdentity before the
// first record and the AssumeRole into another run's role without permissions are told apart from the run's own
// records by what they are, not by their eventSource, so nothing of the run is counted as the session's and the
// session's records are not the run's. STS's spec has no AssumeRoleWithWebIdentity of its own (its capture's
// failed ones left no record) and no caller without permissions.
func TestAPIRunSTSSessionApart(t *testing.T) {
	t.Parallel()
	spec := apiSpecSet()["sts"]
	if spec == nil {
		t.Fatal("no STS spec")
	}
	for _, st := range apiSteps(spec) {
		if st.Op == "AssumeRoleWithWebIdentity" || st.Caller == "restricted" {
			t.Fatalf("the STS spec has a step the job's own session would be mistaken for: %+v", st.Step)
		}
	}
	w := sdktest.World()
	evs := mustDrive(t, "sts", 11, 0, w.AWSStaging, w.AWSRegions[0])
	if len(evs) != len(apiSteps(spec))+1 || !apiSessionRecord(rec(evs[0]), "sts") {
		t.Fatalf("%d records, want the session and %d steps", len(evs), len(apiSteps(spec)))
	}
	for i, e := range evs[1:] {
		if apiSessionRecord(rec(e), "sts") {
			t.Errorf("record %d (%s) of the run is taken for the job's session", i+1, str(rec(e), "eventName"))
		}
	}
	// The other services' runs: their only STS records are the session's, and a service's own AssumeRole as itself
	// (AWS Config assuming the role it records with, VPC Flow Logs its delivery role, ECS a task's roles:
	// userIdentity the type AWSService), which names no caller and is not taken for the session.
	for _, service := range apiServices() {
		if service == "sts" {
			continue
		}
		for _, e := range mustDrive(t, service, 5, 1, w.AWSStaging, w.AWSRegions[0]) {
			r := rec(e)
			if str(sub(r, "userIdentity"), "type") == "AWSService" {
				if apiSessionRecord(r, service) {
					t.Errorf("%s: a service's %s is taken for the job's session", service, str(r, "eventName"))
				}
				continue
			}
			if str(r, "eventSource") == "sts.amazonaws.com" && !apiSessionRecord(r, service) {
				t.Errorf("%s: an STS record that is not the session's: %s", service, str(r, "eventName"))
			}
		}
	}
}

// A session the run assumed itself is the one the AssumeRole that made it returned: the caller's ARN and key in
// its records are the assumedRoleUser and the credentials of that response, and a chained session carries the
// source identity its first hop set. A SAML user is the NameID its AssumeRoleWithSAML asked for and the provider
// hash its response names. A call to the global endpoint names it in tlsDetails, the others their Region's.
func TestAPIRunSTSCallers(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	evs := mustDrive(t, "sts", 7, 0, w.AWSStaging, w.AWSRegions[0])
	issued := map[string]string{} // assumedRoleUser.arn -> credentials.accessKeyId, from the responses
	sources := map[string]string{}
	roles, saml, global := 0, 0, 0
	for _, e := range evs[1:] {
		r := rec(e)
		ident, resp := sub(r, "userIdentity"), sub(r, "responseElements")
		if arn := str(sub(resp, "assumedRoleUser"), "arn"); arn != "" {
			issued[arn] = str(sub(resp, "credentials"), "accessKeyId")
			sources[arn] = str(resp, "sourceIdentity")
		}
		switch str(ident, "type") {
		case "AssumedRole":
			if str(sub(sub(ident, "sessionContext"), "sessionIssuer"), "userName") == w.CIRole {
				break
			}
			roles++
			arn := str(ident, "arn")
			key, ok := issued[arn]
			if !ok || key != str(ident, "accessKeyId") {
				t.Errorf("%s by %s: no earlier AssumeRole returned this session and key", str(r, "eventName"), arn)
			}
			if si := str(sub(ident, "sessionContext"), "sourceIdentity"); si != "" && si != sources[arn] {
				t.Errorf("%s: source identity %q, the AssumeRole returned %q", arn, si, sources[arn])
			}
		case "SAMLUser":
			saml++
			if str(sub(r, "requestParameters"), "roleSessionName") != str(ident, "userName") ||
				str(resp, "nameQualifier") != str(ident, "identityProvider") || !strings.HasSuffix(str(ident, "userName"), "@example.com") {
				t.Errorf("SAML user %v, request %v, response %v", ident, r["requestParameters"], resp)
			}
			// The NameID at the company's domain is one of its people's addresses, as every source writes it.
			if !slices.ContainsFunc(w.ActivePeople, func(p sdk.Person) bool { return p.Email() == str(ident, "userName") }) {
				t.Errorf("SAML user %s is no configured person", str(ident, "userName"))
			}
		}
		host := str(sub(r, "tlsDetails"), "clientProvidedHostHeader")
		switch str(sub(sub(r, "additionalEventData"), "RequestDetails"), "endpointType") {
		case "global":
			global++
			if host != "sts.amazonaws.com" {
				t.Errorf("%s on the global endpoint names %s", str(r, "eventName"), host)
			}
		case "regional":
			if host != "sts."+str(r, "awsRegion")+".amazonaws.com" {
				t.Errorf("%s on a regional endpoint names %s", str(r, "eventName"), host)
			}
		}
	}
	if roles == 0 || saml != 1 || global == 0 {
		t.Errorf("%d records of a role's session, %d of a SAML user, %d on the global endpoint", roles, saml, global)
	}
}

// ECR's run: every digest of an image or a layer is a sha256 the run draws (new in every run, never the capture's),
// a call on the whole registry names the resource "*", the account setting written is logged read-only, and the
// pull-through cache's service-linked role acts in a session an SDK named with a random number, one per run.
func TestAPIRunECR(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	account, region := w.AWSStaging, w.AWSRegions[0]
	digest := regexp.MustCompile(`sha256:[0-9a-f]+`)
	digests := func(seed int64) map[string]bool {
		out := map[string]bool{}
		for _, e := range mustDrive(t, "ecr", seed, 0, account, region) {
			raw, err := json.Marshal(e.Record)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range digest.FindAllString(string(raw), -1) {
				if len(d) != len("sha256:")+64 {
					t.Errorf("digest %q is not 64 hex characters", d)
				}
				out[d] = true
			}
		}
		return out
	}
	a, b := digests(11), digests(12)
	if len(a) < 50 {
		t.Fatalf("%d digests in a run, want the capture's images and layers", len(a))
	}
	for d := range a {
		if b[d] {
			t.Errorf("digest %s in two runs of different seeds: digests are drawn, not kept", d)
		}
	}
	sessions := map[string]bool{}
	var registry, setting, cache int
	for _, e := range mustDrive(t, "ecr", 11, 0, account, region) {
		r := rec(e)
		if str(r, "eventSource") != "ecr.amazonaws.com" {
			continue
		}
		if res, _ := r["resources"].([]any); len(res) == 1 {
			if m, _ := res[0].(map[string]any); m["ARN"] == "*" {
				registry++
			}
		}
		if str(r, "eventName") == "PutAccountSetting" && r["errorCode"] == nil {
			setting++
			if r["readOnly"] != true {
				t.Errorf("PutAccountSetting readOnly %v, want true as ECR logs it", r["readOnly"])
			}
		}
		ident := sub(r, "userIdentity")
		if str(ident, "invokedBy") != "pullthroughcache.ecr.amazonaws.com" {
			continue
		}
		cache++
		issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
		if str(issuer, "arn") != "arn:aws:iam::"+account+":role/aws-service-role/pullthroughcache.ecr.amazonaws.com/AWSServiceRoleForECRPullThroughCache" {
			t.Errorf("pull-through cache issuer %q", str(issuer, "arn"))
		}
		_, session, _ := strings.Cut(str(ident, "principalId"), ":")
		if !regexp.MustCompile(`^aws-go-sdk-[0-9]{19}$`).MatchString(session) {
			t.Errorf("pull-through cache session %q, want aws-go-sdk- and 19 digits", session)
		}
		sessions[session] = true
	}
	if registry == 0 || setting == 0 || cache < 100 || len(sessions) != 1 {
		t.Errorf("%d registry-wide records, %d account settings written, %d pull-through cache records in %d sessions", registry, setting, cache, len(sessions))
	}
}

// CloudWatch Logs' run: the service creates the log stream that validates a delivery as itself (AWSService, no
// principal, its name as source and user agent, vpcEndpointId naming it, a sharedEventID), the live tail's record
// names the streaming endpoint in tlsDetails, the window of an Insights query is a JSON number of seconds of the
// run, and Logs has OpenSearch Serverless make the integration's access policy in the caller's own session.
func TestAPIRunLogs(t *testing.T) {
	t.Parallel()
	const account = "100000000001"
	spec := apiSpecSet()["logs"]
	if spec == nil {
		t.Fatal("no logs spec")
	}
	evs := mustDrive(t, "logs", 11, 0, account, "us-east-1")
	got := map[string]int{}
	for _, e := range evs {
		r := rec(e)
		ident := sub(r, "userIdentity")
		if v, ok := r["apiVersion"]; ok {
			got["apiVersion"]++
			if v != "20140328" || str(r, "eventSource") != spec.Source {
				t.Errorf("apiVersion %v on %s", v, str(r, "eventSource"))
			}
		}
		switch name := str(r, "eventName"); {
		case str(ident, "type") == "AWSService":
			got["service as itself"]++
			if name != "CreateLogStream" || str(ident, "invokedBy") != spec.Source || len(ident) != 2 || str(r, "sourceIPAddress") != spec.Source ||
				str(r, "userAgent") != spec.Source || r["tlsDetails"] != nil || str(r, "vpcEndpointId") != spec.Source || str(r, "vpcEndpointAccountId") != spec.Source ||
				!uuidRe.MatchString(str0(r, "sharedEventID")) || str(sub(r, "requestParameters"), "forAccount") != account {
				t.Errorf("the service as itself: %v", r)
			}
		case name == "StartLiveTail":
			got["live tail"]++
			if host := str(sub(r, "tlsDetails"), "clientProvidedHostHeader"); host != "stream-logs.us-east-1.amazonaws.com" {
				t.Errorf("StartLiveTail names %q in tlsDetails", host)
			}
		case name == "StartQuery" && r["errorCode"] == nil:
			got["query"]++
			p := sub(r, "requestParameters")
			at, _ := time.Parse(time.RFC3339, str(r, "eventTime"))
			for _, k := range []string{"startTime", "endTime"} {
				if n, ok := p[k].(int64); !ok || n < at.Unix()-1 || n > at.Unix()+1 {
					t.Errorf("StartQuery %s %v (%T), want the record's moment %d in seconds", k, p[k], p[k], at.Unix())
				}
			}
		case str(r, "eventSource") == "aoss.amazonaws.com":
			got["aoss"]++
			if str(ident, "invokedBy") != spec.Source || str(ident, "type") != "AssumedRole" || str(r, "sourceIPAddress") != spec.Source {
				t.Errorf("OpenSearch Serverless for the caller: %v", r)
			}
		}
	}
	for _, k := range []string{"service as itself", "live tail", "query", "aoss", "apiVersion"} {
		if got[k] == 0 {
			t.Errorf("the run has no record of the %s (%v)", k, got)
		}
	}
}

// S3's run logs what its capture shows and the earlier services never did: object reads and writes as data
// events, the keys of a batch delete as S3's own events in the caller's session naming the call as their parent,
// a presigned URL and an anonymous request fetched with curl, the copy's read of its source under AWS Internal,
// the replication role S3 assumes itself, ListDirectoryBuckets under s3express, and S3's own requestIDs.
func TestAPIRunS3Forms(t *testing.T) {
	t.Parallel()
	const account = "100000000001"
	apiSpecSet()
	evs := mustDrive(t, "s3", 11, 0, account, "us-east-1")
	var data, keys, presigned, anonymous, internal, replicated, express int
	parents := map[string]bool{} // the requestIDs of the DeleteObjects calls
	for _, e := range evs {
		r := rec(e)
		src, name, ident := str(r, "eventSource"), str(r, "eventName"), sub(r, "userIdentity")
		ad := sub(r, "additionalEventData")
		if src == "s3express.amazonaws.com" {
			express++
			continue
		}
		if src != "s3.amazonaws.com" {
			continue
		}
		if r["eventCategory"] == "Data" {
			data++
			if r["managementEvent"] != false {
				t.Errorf("%s: a data event with managementEvent %v", name, r["managementEvent"])
			}
		}
		if rid := str(r, "requestID"); r["requestID"] != nil && !s3RequestID.MatchString(rid) {
			t.Errorf("%s: requestID %q is not S3's form", name, rid)
		}
		switch {
		case name == "DeleteObjects":
			parents[str(r, "requestID")] = true
		case str(r, "eventType") == "AwsServiceEvent" && name == "DeleteObject":
			keys++
			if r["requestID"] != nil || r["requestParameters"] != nil || !parents[str(ad, "parentRequestID")] || r["eventCategory"] != "Data" {
				t.Errorf("a batch delete's key: %v", r)
			}
		case str(ident, "type") == "AWSAccount":
			anonymous++
			if str(ident, "accountId") != "anonymous" || str(ident, "principalId") != "" || str(r, "userAgent") != "[curl/7.88.1]" || r["recipientAccountId"] != account {
				t.Errorf("the anonymous request: %v", r)
			}
		case str(ad, "AuthenticationMethod") == "QueryString":
			presigned++
			p := sub(r, "requestParameters")
			at, _ := time.Parse(time.RFC3339, str(r, "eventTime"))
			if exp, err := strconv.ParseInt(str(p, "Expires"), 10, 64); err != nil || exp != at.Unix()+apiPresignSeconds || str(r, "userAgent") != "[curl/7.88.1]" {
				t.Errorf("the presigned request: Expires %v at %s, agent %q", p["Expires"], str(r, "eventTime"), str(r, "userAgent"))
			}
		case str(ident, "invokedBy") == internalCaller:
			internal++ // the source a copy reads
			if name != "GetObject" || str(r, "sourceIPAddress") != internalCaller || r["tlsDetails"] != nil {
				t.Errorf("a copy's read of its source: %v", r)
			}
		case str(ident, "invokedBy") == "s3.amazonaws.com":
			replicated++
			if !strings.HasSuffix(str(ident, "arn"), "/s3-replication") || str(r, "vpcEndpointId") != "transport.amazonaws.com" {
				t.Errorf("a replicated object: %v", r)
			}
		}
		if s, e := ad["startTime"], ad["endTime"]; s != nil && e != nil && s.(int64) >= e.(int64) {
			t.Errorf("%s: startTime %v not before endTime %v", name, s, e)
		}
	}
	if data == 0 || keys == 0 || presigned == 0 || anonymous == 0 || internal == 0 || replicated != 3 || express != 1 {
		t.Errorf("data %d, keys %d, presigned %d, anonymous %d, copy reads %d, replicated %d, s3express %d", data, keys, presigned, anonymous, internal, replicated, express)
	}
}

// The Sign-In API's run logs what its capture shows: every record read-only, the revocations and token requests
// too; CreateOAuth2TokenWithIAM and RevokeOAuth2TokenWithIAM under the names the service logs (CreateOAuth2Token,
// RevokeOAuth2Token); tlsDetails naming the service's dual-stack endpoint (signin.<region>.api.aws), or its OAuth
// endpoint (<region>.oauth.signin.aws) for the token calls; the calls made again in a second Region, each on that
// Region's host. The run is a CI job calling the API: none of its records is a console sign-in.
func TestAPIRunSignInAPI(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	account, region := w.AWSStaging, w.AWSRegions[0]
	evs := mustDrive(t, "signin", 11, 0, account, region)
	names, regions := map[string]int{}, map[string]bool{}
	for _, e := range evs {
		rec := rec(e)
		if str(rec, "eventSource") != "signin.amazonaws.com" {
			continue
		}
		name, reg := str(rec, "eventName"), str(rec, "awsRegion")
		names[name]++
		regions[reg] = true
		if str(rec, "eventType") != "AwsApiCall" || rec["readOnly"] != true {
			t.Errorf("%s: eventType %v, readOnly %v", name, rec["eventType"], rec["readOnly"])
		}
		want := "signin." + reg + ".api.aws"
		if strings.HasSuffix(name, "OAuth2Token") || name == "CreateBearerToken" {
			want = reg + ".oauth.signin.aws"
		}
		if host := str(sub(rec, "tlsDetails"), "clientProvidedHostHeader"); host != want {
			t.Errorf("%s in %s: tlsDetails names %q, want %q", name, reg, host, want)
		}
		if e.Label.Write == nil || *e.Label.Write {
			t.Errorf("%s: labelled a write", name)
		}
	}
	for _, name := range []string{"CreateOAuth2Token", "RevokeOAuth2Token", "BatchRevokeSessions", "CreateBearerToken", "GetSession", "ListSessions"} {
		if names[name] == 0 {
			t.Errorf("no %s record", name)
		}
	}
	for _, name := range []string{"CreateOAuth2TokenWithIAM", "RevokeOAuth2TokenWithIAM", "ConsoleLogin"} {
		if names[name] != 0 {
			t.Errorf("%d %s records", names[name], name)
		}
	}
	if len(regions) != 2 || !regions[region] {
		t.Errorf("Regions %v, want the run's own (%s) and the next", regions, region)
	}
}

// EventBridge names its API's model version (apiVersion) on a call that did not fail, and logs PutEvents as a
// data event, on the event bus: its records in the run say eventCategory Data and
// managementEvent false, list the bus under resources and hide each entry's detail, as the capture shows; every
// other record of the run is a management event. A spoofed aws.* source fails per entry, with no errorCode on the
// record, and the denial keeps resources with no request parameters.
func TestAPIRunEventBridgeDataEvents(t *testing.T) {
	t.Parallel()
	spec := apiSpecSet()["events"]
	want := 0
	for _, st := range apiSteps(spec) {
		if st.Data {
			if st.Op != "PutEvents" {
				t.Errorf("%s is a data event in the spec", st.Op)
			}
			want++
		}
	}
	if want == 0 {
		t.Fatal("the EventBridge spec has no data event")
	}
	got, perEntry, denied := 0, 0, 0
	for _, e := range mustDrive(t, "events", 5, 0, "111111111111", "us-east-1") {
		r := rec(e)
		if r["eventSource"] != "events.amazonaws.com" {
			continue
		}
		if _, failed := r["errorCode"]; !failed && r["apiVersion"] != "2015-10-07" {
			t.Errorf("%s: apiVersion %v, want the model's 2015-10-07", r["eventName"], r["apiVersion"])
		}
		if r["eventName"] != "PutEvents" {
			if r["eventCategory"] != "Management" || r["managementEvent"] != true {
				t.Errorf("%s: eventCategory %v, managementEvent %v", r["eventName"], r["eventCategory"], r["managementEvent"])
			}
			continue
		}
		got++
		res, _ := r["resources"].([]any)
		if r["eventCategory"] != "Data" || r["managementEvent"] != false || r["readOnly"] != false || len(res) == 0 {
			t.Fatalf("PutEvents: %v", r)
		}
		if bus, _ := res[0].(map[string]any); bus["type"] != "AWS::Events::EventBus" || !strings.HasPrefix(str(bus, "ARN"), "arn:aws:events:us-east-1:111111111111:event-bus/") {
			t.Errorf("PutEvents resources: %v", res)
		}
		if r["errorCode"] == "AccessDenied" {
			denied++
			if r["requestParameters"] != nil {
				t.Errorf("a denied PutEvents keeps its parameters: %v", r["requestParameters"])
			}
			continue
		}
		for _, x := range sub(r, "requestParameters")["entries"].([]any) {
			if d := x.(map[string]any)["detail"]; d != "HIDDEN_DUE_TO_SECURITY_REASONS" {
				t.Errorf("PutEvents detail %v", d)
			}
		}
		if n := fmt.Sprint(sub(r, "responseElements")["failedEntryCount"]); n != "0" {
			perEntry++
			if _, set := r["errorCode"]; set {
				t.Errorf("a per-entry failure has an errorCode: %v", r["errorCode"])
			}
		}
	}
	if got != want || perEntry == 0 || denied == 0 {
		t.Errorf("%d PutEvents records (want %d), %d with a per-entry failure, %d denied", got, want, perEntry, denied)
	}
}

// CloudWatch's run, as its capture shows it: the five metric APIs (PutMetricData, GetMetricData,
// GetMetricStatistics, ListMetrics, GetMetricWidgetImage) are data events, the denied ones too, and every other
// call is a management event; before its first call the job makes the SNS topic, the log group and the Firehose
// stream its alarms and streams name, in its own session; PutLogAlarm has CloudWatch Logs make the alarm's
// scheduled query for the caller, logged under CloudWatch's override name; a dashboard's body is hidden and a
// metric's values are never logged.
func TestAPIRunCloudWatch(t *testing.T) {
	t.Parallel()
	account := sdktest.World().AWSStaging
	spec := apiSpecSet()["cloudwatch"]
	metric := map[string]bool{"PutMetricData": true, "GetMetricData": true, "GetMetricStatistics": true, "ListMetrics": true, "GetMetricWidgetImage": true}
	evs := mustDrive(t, "cloudwatch", 11, 0, account, "us-east-1")
	const override = "aws-called-via-override.cloudwatch.amazonaws.com"
	var ciARN string
	data, denied, before, scheduled, first := 0, 0, 0, 0, -1
	for i, e := range evs[1:] {
		r := rec(e)
		ident := sub(r, "userIdentity")
		src, name := str(r, "eventSource"), str(r, "eventName")
		switch {
		case src == "sts.amazonaws.com":
		case src == spec.Source:
			if first < 0 {
				first = i
			}
			isData := str(r, "eventCategory") == "Data"
			if isData != metric[name] || r["managementEvent"] != !metric[name] {
				t.Errorf("%s: eventCategory %v, managementEvent %v", name, r["eventCategory"], r["managementEvent"])
			}
			if isData {
				data++
				if str(r, "errorCode") == "AccessDenied" {
					denied++
				}
				if res, _ := r["resources"].([]any); len(res) != 1 || str(res[0].(map[string]any), "type") != "AWS::CloudWatch::Metric" {
					t.Errorf("%s: resources %v", name, r["resources"])
				}
			}
			p := sub(r, "requestParameters")
			if name == "PutDashboard" && p != nil && str(p, "dashboardBody") != "HIDDEN_DUE_TO_SECURITY_REASONS" {
				t.Errorf("PutDashboard logs its body: %v", p)
			}
			if name == "PutMetricData" { // a datum keeps its name and dimensions, never its value, values or statistics
				var data []any
				for _, x := range append(sanityList(p["metricData"]), sanityList(p["entityMetricData"])...) {
					data = append(data, x)
					if m, ok := x.(map[string]any); ok {
						data = append(data, sanityList(m["metricData"])...)
					}
				}
				for _, d := range data {
					m, _ := d.(map[string]any)
					for _, k := range []string{"value", "values", "counts", "statisticValues"} {
						if _, logged := m[k]; logged {
							t.Errorf("PutMetricData logs a datum's %s: %v", k, m)
						}
					}
				}
			}
		case str(ident, "invokedBy") == override:
			scheduled++
			if src != "logs.amazonaws.com" || !strings.HasSuffix(name, "ScheduledQuery") || str(r, "sourceIPAddress") != override ||
				str(r, "userAgent") != override || r["tlsDetails"] != nil || str(ident, "arn") != ciARN {
				t.Errorf("%s %s through CloudWatch: %v", src, name, r)
			}
		default: // the job's own calls to SNS, CloudWatch Logs and Firehose: before the first call, and the teardown
			if first < 0 {
				before++
				ciARN = str(ident, "arn")
			}
			if str(ident, "invokedBy") != "" || r["tlsDetails"] == nil || str(r, "eventCategory") != "Management" ||
				!slices.Contains([]string{"sns.amazonaws.com", "logs.amazonaws.com", "firehose.amazonaws.com"}, src) {
				t.Errorf("the job's own call %s %s: %v", src, name, r)
			}
		}
	}
	if before != 3 || len(spec.Before) != 3 || scheduled == 0 {
		t.Errorf("%d records before the first call (spec %d), %d scheduled-query records", before, len(spec.Before), scheduled)
	}
	wantData, wantDenied := 0, 0
	for _, st := range apiSteps(spec) {
		if st.Data {
			wantData++
			if st.Caller == "restricted" {
				wantDenied++
			}
		}
	}
	if data != wantData || denied != wantDenied || wantDenied != len(metric) {
		t.Errorf("%d data events, %d denied, want %d and %d (one denial per metric API)", data, denied, wantData, wantDenied)
	}
}

// {epoch-s-exp} is the record's moment as EKS writes it, seconds with the milliseconds as fraction in exponent form,
// and a day later under a member that says when something expires.
func TestAPIEpochSecondsExponent(t *testing.T) {
	for _, c := range []struct {
		ts        float64
		key, want string
	}{
		{1797734808.25, "createdAt", "1.79773480825E9"},
		{1797734808.6, "modifiedAt", "1.7977348086E9"},
		{1797734808.25, "activationExpiry", "1.79782120825E9"},
		{1797734800, "createdAt", "1.7977348E9"},
		{0, "createdAt", "0.0E0"},
		{0.001, "createdAt", "1.0E-3"},
		{-12.375, "createdAt", "-1.2375E1"},
	} {
		got, err := json.Marshal((&apiFill{ts: c.ts}).epochSExp(c.key))
		if err != nil || string(got) != c.want {
			t.Errorf("%v %s: %s, %v, want %s", c.ts, c.key, got, err, c.want)
		}
	}
}

func TestAPIRunEKSResourceTimes(t *testing.T) {
	t.Parallel()
	events := mustDrive(t, "eks", 11, 0, "111111111111", "us-east-1")
	type clusterTimes struct {
		arn, activationID string
		created, expiry   json.Number
	}
	clusters := make(map[string]clusterTimes)
	for _, event := range events {
		record := rec(event)
		cluster := sub(sub(record, "responseElements"), "cluster")
		if cluster == nil {
			continue
		}
		connector := sub(cluster, "connectorConfig")
		created, _ := cluster["createdAt"].(json.Number)
		expiry, _ := connector["activationExpiry"].(json.Number)
		clusters[str(record, "eventName")] = clusterTimes{str(cluster, "arn"), str(connector, "activationId"), created, expiry}
	}
	created, deleted := clusters["CreateCluster"], clusters["DeleteCluster"]
	if created.arn == "" || created.created == "" || created != deleted {
		t.Fatalf("cluster times differ between creation and deletion: %+v and %+v", created, deleted)
	}
	registered, deregistered := clusters["RegisterCluster"], clusters["DeregisterCluster"]
	if registered.arn == "" || registered.arn == created.arn || registered.activationID == "" ||
		registered.created == "" || registered.created == created.created || registered.expiry == "" || registered != deregistered {
		t.Fatalf("connector times differ between registration and deregistration: %+v and %+v", registered, deregistered)
	}
	timestamp, err := registered.created.Float64()
	if err != nil {
		t.Fatal(err)
	}
	expiry, err := registered.expiry.Float64()
	if err != nil || expiry-timestamp != 86400 {
		t.Errorf("activation expiry = %s, want a day after %s", registered.expiry, registered.created)
	}
}

// Only an address that could be a capture's own is a leak: private, unspecified and documentation addresses are
// constants a spec may hold.
func TestCapturedAddress(t *testing.T) {
	for s, want := range map[string]string{"198.18.0.1/32": "198.18.0.1", "0.0.0.0/0 172.20.0.0/16 10.0.0.2": "", "203.0.113.10/32 198.51.100.53 192.0.2.1": "", "127.0.0.1 169.254.169.253": ""} {
		if got := capturedAddress(s); got != want {
			t.Errorf("%s: %q, want %q", s, got, want)
		}
	}
}

// sanityList is v as a list, or nil.
func sanityList(v any) []any { l, _ := v.([]any); return l }

// AWS Organizations' run replays what its capture shows of a member account calling the organization's API. The
// service has one endpoint, so every record is logged in us-east-1 whatever the run's own Region, with
// organizations.us-east-1.amazonaws.com in tlsDetails. Organizations refuses a member account nearly every call:
// the run's own CI role gets an AccessDenied whose message says no resource-based policy allows the action, with
// no request parameters; the target is named in resources[] alone, under the management account (one of the
// documentation's example accounts) and the organization (the documentation's o-exampleorgid), with the account
// hidden. Every record carries a sharedEventID, as CloudTrail sets on a record it delivers to two accounts.
func TestAPIRunOrganizations(t *testing.T) {
	t.Parallel()
	spec := apiSpecSet()["organizations"]
	w := sdktest.World()
	account, region := w.AWSStaging, "us-west-2"
	if !slices.Contains(w.AWSRegions, region) {
		t.Fatalf("the default world lacks %s", region)
	}
	evs := mustDrive(t, "organizations", 13, 0, account, region)
	apiRunRecords(t, "organizations", spec, evs, account)
	refused, hidden, seen := 0, 0, 0
	for _, e := range evs {
		rec := rec(e)
		if str(rec, "eventSource") != spec.Source {
			continue
		}
		seen++
		op := str(rec, "eventName")
		if str(rec, "awsRegion") != "us-east-1" || str(sub(rec, "tlsDetails"), "clientProvidedHostHeader") != "organizations.us-east-1.amazonaws.com" {
			t.Errorf("%s: logged in %s through %v, want us-east-1", op, str(rec, "awsRegion"), rec["tlsDetails"])
		}
		if !uuidRe.MatchString(str0(rec, "sharedEventID")) || str0(rec, "sharedEventID") == str(rec, "eventID") {
			t.Errorf("%s: sharedEventID %v", op, rec["sharedEventID"])
		}
		if issuer := sub(sub(sub(rec, "userIdentity"), "sessionContext"), "sessionIssuer"); str(issuer, "userName") != w.CIRole {
			t.Errorf("%s: made by %v, want the CI role", op, issuer)
		}
		for _, r := range rec["resources"].([]any) {
			res := r.(map[string]any)
			arn := str0(res, "ARN") + str0(res, "ARNPrefix")
			if !strings.HasPrefix(arn, "arn:aws:organizations::") || !strings.Contains(arn, "o-exampleorgid") && !strings.HasPrefix(arn, "arn:aws:organizations::aws:") {
				t.Errorf("%s: resource %v", op, res)
			}
			if acct := strings.Split(arn, ":")[4]; acct != "aws" && acct != account && !sanity.SyntheticAccount(acct) {
				t.Errorf("%s: resource account %s", op, acct)
			}
			if str0(res, "accountId") == "HIDDEN_DUE_TO_SECURITY_REASONS" {
				hidden++
			}
		}
		if str(rec, "errorCode") != "AccessDenied" {
			continue
		}
		refused++
		action := "organizations:" + op
		msg := str(rec, "errorMessage")
		if !strings.HasPrefix(msg, "User: "+str(sub(rec, "userIdentity"), "arn")+" is not authorized to perform: "+action+" on resource: ") ||
			!strings.HasSuffix(msg, " because no resource-based policy allows the "+action+" action") {
			t.Errorf("%s: message %q", op, msg)
		}
		if rec["requestParameters"] != nil || rec["responseElements"] != nil {
			t.Errorf("%s: a refused call logs %v and %v", op, rec["requestParameters"], rec["responseElements"])
		}
	}
	want := 0
	for _, st := range apiSteps(spec) {
		if st.Error == "AccessDenied" {
			want++
		}
	}
	if seen != len(apiSteps(spec)) || refused != want || refused == 0 || hidden < refused {
		t.Errorf("%d records, %d refused (want %d), %d hidden accounts", seen, refused, want, hidden)
	}
	x := sanity.NewEnv(w, apiSweepStart-86400, apiSweepStart+86400, false)
	if msgs := checkAll(t, x, decode(t, evs)); len(msgs) > 0 {
		t.Errorf("sanity violations: %s", strings.Join(msgs[:min(5, len(msgs))], "\n"))
	}
}

// EC2 Instance Connect's run calls EC2's API beside its own, as the capture did: the serial console setting and
// the EC2 Instance Connect Endpoint operations are records of ec2.amazonaws.com in the caller's own session (no
// invokedBy, EC2's user agent), and the serial console is enabled, a key pushed to it and the setting disabled,
// after a push the disabled setting refused. A key push succeeds for root, logs the whole public key and the OS
// user; a refused push logs no request parameters and names the instance in its message, and so does a push to a
// serial console the account has not enabled, whose message names the account.
func TestAPIRunEC2InstanceConnect(t *testing.T) {
	t.Parallel()
	const account = "100000000001"
	evs := mustDrive(t, "ec2-instance-connect", 11, 0, account, "us-east-1")
	bySource := map[string]int{}
	var order []string // the serial console's story: refused, enabled, pushed, disabled
	roots, refused, disabled := 0, 0, 0
	sessions := map[string]bool{} // the caller's sessions of the run's records, both APIs
	for _, e := range evs[1:] {
		rec := rec(e)
		src, name, code := str(rec, "eventSource"), str(rec, "eventName"), str(rec, "errorCode")
		ident := sub(rec, "userIdentity")
		bySource[src]++
		ua, params := str(rec, "userAgent"), sub(rec, "requestParameters")
		switch src {
		case "ec2-instance-connect.amazonaws.com":
			if !strings.Contains(ua, " api/ec2instanceconnect#") {
				t.Errorf("%s: user agent %q", name, ua)
			}
			if key := str(params, "sSHPublicKey"); code == "" && !strings.HasPrefix(key, "ssh-ed25519 ") && !strings.HasPrefix(key, "ssh-rsa ") {
				t.Errorf("%s: public key %q", name, key)
			}
			if name == "SendSSHPublicKey" && code == "" && str(params, "instanceOSUser") == "root" {
				roots++
			}
			switch code {
			case "AccessDenied":
				refused++
				if rec["requestParameters"] != nil || rec["responseElements"] != nil ||
					!strings.Contains(str(rec, "errorMessage"), " on resource: arn:aws:ec2:us-east-1:"+account+":instance/i-") {
					t.Errorf("%s refused: %v", name, rec)
				}
			case "SerialConsoleAccessDisabledException":
				disabled++
				if rec["requestParameters"] != nil || !strings.Contains(str(rec, "errorMessage"), "("+account+")") {
					t.Errorf("%s with the serial console disabled: %v", name, rec)
				}
			}
		case "ec2.amazonaws.com":
			if !strings.Contains(ua, " api/ec2#") || str(ident, "invokedBy") != "" || str(ident, "type") != "AssumedRole" {
				t.Errorf("%s on EC2's API: user agent %q, identity %v", name, ua, ident)
			}
		default:
			continue // the job's sessions
		}
		sessions[str(ident, "arn")] = true
		switch {
		case name == "SendSerialConsoleSSHPublicKey" && code == "SerialConsoleAccessDisabledException" && len(order) == 0,
			name == "EnableSerialConsoleAccess" && code == "", name == "DisableSerialConsoleAccess" && code == "":
			order = append(order, name)
		case name == "SendSerialConsoleSSHPublicKey" && code == "":
			order = append(order, name+" success")
		}
	}
	want := []string{"SendSerialConsoleSSHPublicKey", "EnableSerialConsoleAccess", "SendSerialConsoleSSHPublicKey success", "DisableSerialConsoleAccess"}
	if bySource["ec2-instance-connect.amazonaws.com"] != 33 || bySource["ec2.amazonaws.com"] != 15 || !reflect.DeepEqual(order, want) ||
		roots == 0 || refused != 6 || disabled != 3 || len(sessions) != 2 {
		t.Errorf("records by source %v, serial console %v, root pushes %d, refusals %d, disabled %d, sessions %d", bySource, order, roots, refused, disabled, len(sessions))
	}
	// A call on EC2's API is made in EC2's console, whichever run makes it (and in VPC's too, when VPC's run, a
	// part of EC2's API, makes it as well: the Instance Connect Endpoint's calls).
	for _, row := range apiRunRows() {
		want := map[string]string{"AwsApiCall/CreateInstanceConnectEndpoint": "The Amazon EC2 and Amazon VPC console,", "AwsApiCall/GetSerialConsoleAccessStatus": "The Amazon EC2 console,",
			"AwsApiCall/SendSSHPublicKey": "The EC2 Instance Connect console,"}[row.ID]
		if want != "" && !strings.HasPrefix(row.Doc.UI, want) {
			t.Errorf("%s: UI %q, want %q", row.ID, row.Doc.UI, want)
		}
	}
}

// Bedrock's run logs its model invocations as a trail with Bedrock's data selectors does: Converse and InvokeModel
// twice, a management record and then a data record (eventCategory Data, managementEvent false) under the same
// requestID; the data-only families (ApplyGuardrail, the agent runtime's sessions and invocations) once, as data
// events. A public foundation model keeps its id in the request, the ARN and the denial's message.
func TestAPIRunBedrock(t *testing.T) {
	t.Parallel()
	spec := apiSpecSet()["bedrock"]
	w := sdktest.World()
	evs := mustDrive(t, "bedrock", 11, 0, w.AWSStaging, w.AWSRegions[0])
	var prev map[string]any // the record before, of the run's own service
	data, pairs, denied := 0, 0, 0
	dataNames := map[string]bool{}
	for _, e := range evs {
		r := rec(e)
		if str(r, "eventSource") != spec.Source {
			continue
		}
		name := str(r, "eventName")
		if str(r, "eventCategory") == "Data" {
			data++
			dataNames[name] = true
			if r["managementEvent"] != false {
				t.Errorf("%s: a data event with managementEvent %v", name, r["managementEvent"])
			}
			if prev != nil && str(prev, "eventName") == name && str(prev, "requestID") == str(r, "requestID") && str(prev, "eventCategory") == "Management" {
				pairs++ // the management copy, then the data copy under its requestID
				if str(prev, "eventID") == str(r, "eventID") {
					t.Errorf("%s: both copies have the eventID %s", name, str(r, "eventID"))
				}
			}
		} else if str(r, "eventCategory") != "Management" || r["managementEvent"] != true {
			t.Errorf("%s: eventCategory %v, managementEvent %v", name, r["eventCategory"], r["managementEvent"])
		}
		if name == "InvokeModel" && str(r, "errorCode") == "AccessDenied" {
			denied++
			if msg := str(r, "errorMessage"); !strings.Contains(msg, "::foundation-model/amazon.nova-micro-v1:0 because") {
				t.Errorf("the denied InvokeModel names no public model: %q", msg)
			}
		}
		prev = r
	}
	wantData := 0
	for _, st := range apiSteps(spec) {
		if st.Data {
			wantData++
		}
	}
	for _, want := range []string{"Converse", "InvokeModel", "ApplyGuardrail", "InvokeAgent", "Retrieve"} {
		if !dataNames[want] {
			t.Errorf("the run logs no %s as a data event: %v", want, dataNames)
		}
	}
	if data != wantData || wantData == 0 || pairs == 0 || denied == 0 {
		t.Errorf("%d data events (want %d), %d double-logged calls, %d denied InvokeModel", data, wantData, pairs, denied)
	}
}

// SNS's and SQS's runs come from one capture: a publish and a queue's messages and reads are data events, and SQS
// logs each notification SNS delivers to a subscribed queue as SendMessage made by SNS itself (userIdentity the
// type AWSService and invokedBy sns.amazonaws.com alone), in the run's account.
func TestAPIRunSNSAndSQS(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	account := w.AWSStaging
	data := map[string]map[string]int{}
	delivered := 0
	for _, service := range []string{"sns", "sqs"} {
		spec := apiSpecSet()[service]
		data[service] = map[string]int{}
		for _, e := range mustDrive(t, service, 11, 0, account, w.AWSRegions[0]) {
			r := rec(e)
			if str(r, "eventSource") != spec.Source {
				continue
			}
			name, ident := str(r, "eventName"), sub(r, "userIdentity")
			if str(r, "eventCategory") == "Data" {
				data[service][name]++
				if r["managementEvent"] != false {
					t.Errorf("%s %s: a data event with managementEvent %v", service, name, r["managementEvent"])
				}
			}
			if str(ident, "type") == "AWSService" {
				delivered++
				if service != "sqs" || name != "SendMessage" || str(ident, "invokedBy") != "sns.amazonaws.com" || len(ident) != 2 ||
					str(r, "recipientAccountId") != account || str(r, "eventCategory") != "Data" || r["tlsDetails"] != nil {
					t.Errorf("%s: not SNS delivering to a queue: %v", service, r)
				}
			}
		}
	}
	if data["sns"]["Publish"] == 0 || data["sns"]["CreateTopic"] != 0 || data["sqs"]["SendMessage"] == 0 || data["sqs"]["ReceiveMessage"] == 0 ||
		data["sqs"]["CreateQueue"] != 0 || delivered == 0 {
		t.Errorf("data events %v, %d deliveries", data, delivered)
	}
}

// DynamoDB's run logs what its capture shows and the earlier services never did: item, PartiQL and stream calls
// as data events, the service's apiVersion on every record, DynamoDB's own 52-character requestID, and the
// account's own endpoint ({account}.ddb.{region}.amazonaws.com) as the host its SDK called.
func TestAPIRunDynamoDBForms(t *testing.T) {
	t.Parallel()
	const account = "100000000001"
	evs := mustDrive(t, "dynamodb", 11, 0, account, "us-east-1")
	var data, versioned, accountHost, own int
	for _, e := range evs {
		r := rec(e)
		if str(r, "eventSource") != "dynamodb.amazonaws.com" {
			continue
		}
		own++
		name := str(r, "eventName")
		if r["eventCategory"] == "Data" {
			data++
			if r["managementEvent"] != false {
				t.Errorf("%s: a data event with managementEvent %v", name, r["managementEvent"])
			}
		} else if r["eventCategory"] != "Management" || r["managementEvent"] != true {
			t.Errorf("%s: category %v, managementEvent %v", name, r["eventCategory"], r["managementEvent"])
		}
		if r["apiVersion"] != nil {
			versioned++
			if r["apiVersion"] != "2012-08-10" {
				t.Errorf("%s: apiVersion %v", name, r["apiVersion"])
			}
		}
		if rid := str(r, "requestID"); r["requestID"] != nil && !ddbRequestID.MatchString(rid) {
			t.Errorf("%s: requestID %q is not DynamoDB's form", name, rid)
		}
		if host := str(sub(r, "tlsDetails"), "clientProvidedHostHeader"); strings.HasPrefix(host, account+".") {
			accountHost++
			if !ddbAccountHost.MatchString(strings.TrimPrefix(host, account)) {
				t.Errorf("%s: host %s", name, host)
			}
		}
	}
	if data == 0 || versioned == 0 || accountHost == 0 || own == 0 {
		t.Errorf("of %d records: data %d, apiVersion %d, the account's endpoint %d", own, data, versioned, accountHost)
	}
}

// IAM Identity Center's API is several, and its run logs each call under the eventSource of the API it went to:
// the instance and its permission sets under sso.amazonaws.com (the spec's own), the identity store's users and
// groups under identitystore.amazonaws.com, a token under sso-oauth.amazonaws.com. Each record's user agent names
// the API's own SDK module (ssoadmin, identitystore, ssooidc), and its tlsDetails the endpoint the capture's did
// (the OIDC API's is oidc.<region>). A response that says who created a group or a membership names the caller's
// principalId, as the identity store logs it. The identity store an instance gets is created and deleted by Identity
// Center through the caller's own session (invokedBy sso.amazonaws.com), after CreateInstance and DeleteInstance.
func TestAPIRunIdentityCenterAPIs(t *testing.T) {
	t.Parallel()
	const account = "100000000001"
	spec := apiSpecSet()["identitycenter"]
	if spec.Source != "sso.amazonaws.com" {
		t.Fatalf("the spec's own eventSource is %q", spec.Source)
	}
	want := map[string]int{} // calls per eventSource
	for _, st := range apiSteps(spec) {
		if st.call {
			want[apiStepSource(spec, st)]++
		}
	}
	if want["sso.amazonaws.com"] == 0 || want["identitystore.amazonaws.com"] == 0 || want["sso-oauth.amazonaws.com"] == 0 {
		t.Fatalf("the spec's calls go to %v", want)
	}
	evs := mustDrive(t, "identitycenter", 11, 0, account, "us-east-1")
	module := map[string]string{"sso.amazonaws.com": "ssoadmin", "identitystore.amazonaws.com": "identitystore", "sso-oauth.amazonaws.com": "ssooidc"}
	got := map[string]int{}
	createdBy, through := 0, map[string]bool{}
	for _, e := range evs[1:] {
		rec := rec(e)
		src, ident := str(rec, "eventSource"), sub(rec, "userIdentity")
		if src == "sts.amazonaws.com" {
			continue
		}
		if via := str(ident, "invokedBy"); via != "" {
			through[str(rec, "eventName")] = true
			if via != "sso.amazonaws.com" || src != "identitystore.amazonaws.com" {
				t.Errorf("%s through %s to %s", str(rec, "eventName"), via, src)
			}
			continue
		}
		got[src]++
		if ua := str(rec, "userAgent"); !strings.Contains(ua, " api/"+module[src]+"#") {
			t.Errorf("%s %s: user agent %q names no api/%s", src, str(rec, "eventName"), ua, module[src])
		}
		for _, key := range []string{"createdBy", "updatedBy"} {
			if v, ok := sub(rec, "responseElements")[key]; ok {
				createdBy++
				if v != str(ident, "principalId") {
					t.Errorf("%s %s: %s %v, want the caller's principalId %q", src, str(rec, "eventName"), key, v, str(ident, "principalId"))
				}
			}
		}
		if src == "sso-oauth.amazonaws.com" {
			if host := str(sub(rec, "tlsDetails"), "clientProvidedHostHeader"); host != "oidc.us-east-1.amazonaws.com" {
				t.Errorf("sso-oauth %s: tlsDetails names %q", str(rec, "eventName"), host)
			}
		}
	}
	for src, n := range want {
		if got[src] < n {
			t.Errorf("%s: %d records, the spec's calls %d", src, got[src], n)
		}
	}
	if createdBy == 0 || !through["CreateIdentityStore"] || !through["DeleteIdentityStore"] {
		t.Errorf("%d createdBy or updatedBy, records through Identity Center %v", createdBy, through)
	}
}

// AWS Config acts as itself and through its service-linked roles on other services' APIs: it assumes the role the
// caller gave it in STS with no principal but the service (userIdentity type AWSService and invokedBy alone), and
// its conformance packs' role creates and deletes stacks in CloudFormation. The run assumes the role without
// permissions once itself: the harness's own switch into it is not replayed.
func TestAPIRunConfigActsAsItselfAndThroughItsRoles(t *testing.T) {
	t.Parallel()
	const account = "100000000001"
	spec := apiSpecSet()["config"]
	want := map[string]int{}
	for _, st := range apiSteps(spec) {
		switch {
		case st.Identity == apispec.IdentityService:
			want["self"]++
		case st.Api == "cloudformation.amazonaws.com":
			want["stack"]++
		}
	}
	if want["self"] == 0 || want["stack"] == 0 {
		t.Fatalf("the spec has no record of the service as itself or of its stacks: %v", want)
	}
	got := map[string]int{}
	for _, e := range mustDrive(t, "config", 11, 0, account, "us-east-1") {
		rec := rec(e)
		ident := sub(rec, "userIdentity")
		switch {
		case str(ident, "type") == "AWSService":
			got["self"]++
			params := sub(rec, "requestParameters")
			role, _ := strings.CutPrefix(str(params, "roleArn"), "arn:aws:iam::"+account+":role/")
			if len(ident) != 2 || str(ident, "invokedBy") != "config.amazonaws.com" || str(rec, "eventSource") != "sts.amazonaws.com" ||
				str(rec, "eventName") != "AssumeRole" || str(rec, "sourceIPAddress") != "config.amazonaws.com" || str(rec, "userAgent") != "config.amazonaws.com" ||
				str(rec, "recipientAccountId") != account || rec["tlsDetails"] != nil ||
				!strings.HasPrefix(str(sub(rec, "requestParameters"), "roleArn"), "arn:aws:iam::"+account+":role/") {
				t.Errorf("Config assuming a role as itself: %v", rec)
			}
			response := sub(rec, "responseElements")
			if user := sub(response, "assumedRoleUser"); user != nil {
				wantARN := "arn:aws:sts::" + account + ":assumed-role/" + role + "/" + str(params, "roleSessionName")
				if arn := str(user, "arn"); arn != wantARN {
					t.Errorf("Config's assumed role ARN is %q, want %q", arn, wantARN)
				}
				if roleID, session, _ := strings.Cut(str(user, "assumedRoleId"), ":"); len(roleID) != 21 ||
					!strings.HasPrefix(roleID, "AROAEXAMPLE") || session != str(params, "roleSessionName") {
					t.Error("Config's assumed role ID must use the synthetic IAM role ID and the requested session")
				}
			}
			if credentials := sub(response, "credentials"); credentials != nil {
				// The lifetime the capture shows (the spec's {time+N}: an hour, once 15 minutes, as Config asked), never
				// the moment of the call.
				exp, err := time.Parse(time.RFC3339, str(credentials, "expiration"))
				if life := exp.Sub(time.Unix(int64(e.TS), 0).UTC()); err != nil || life < 15*time.Minute || life > time.Hour {
					t.Errorf("Config's credentials expire at %q, %s after the call", str(credentials, "expiration"), life)
				}
			}
		case str(rec, "eventSource") == "cloudformation.amazonaws.com":
			got["stack"]++
			if str(ident, "invokedBy") != "config-conforms.amazonaws.com" ||
				!strings.HasPrefix(str(sub(sub(ident, "sessionContext"), "sessionIssuer"), "arn"), "arn:aws:iam::"+account+":role/aws-service-role/config-conforms.amazonaws.com/") {
				t.Errorf("the conformance packs' role on CloudFormation: %v", rec)
			}
		case str(rec, "eventName") == "AssumeRole":
			got["assume"]++
		}
	}
	want["assume"] = 1 // the CI job's switch into the role without permissions (its own session is AssumeRoleWithWebIdentity)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("records %v, want %v", got, want)
	}
}

// Security Hub logs its failures with the code alone, a denial's text, when it has one, in responseElements naming
// the record's own caller; an ARN in a path parameter keeps its colons URL-encoded and names the run's account.
func TestAPIRunSecurityHubDenialsAndEncodedARNs(t *testing.T) {
	t.Parallel()
	const account = "100000000001"
	denials, encoded := 0, 0
	for _, e := range mustDrive(t, "securityhub", 11, 0, account, "us-east-1") {
		rec := rec(e)
		if code := str(rec, "errorCode"); code != "" && str(rec, "eventSource") == "securityhub.amazonaws.com" {
			if _, ok := rec["errorMessage"]; ok {
				t.Errorf("a Security Hub failure with an errorMessage: %v", rec)
			}
			if msg := str(sub(rec, "responseElements"), "message"); code == "AccessDenied" && strings.HasPrefix(msg, "User: ") {
				denials++
				if !strings.HasPrefix(msg, "User: "+str(sub(rec, "userIdentity"), "arn")+" is not authorized to perform: ") {
					t.Errorf("the denial's text does not name its caller: %q", msg)
				}
			}
		}
		for _, v := range sub(rec, "requestParameters") {
			if s, ok := v.(string); ok && strings.HasPrefix(s, "arn%3A") {
				encoded++
				if !strings.HasPrefix(s, "arn%3Aaws%3Asecurityhub%3Aus-east-1%3A"+account+"%3A") || strings.Contains(s, "{") {
					t.Errorf("an encoded ARN: %q", s)
				}
			}
		}
	}
	if denials == 0 || encoded == 0 {
		t.Errorf("%d denials with their text, %d encoded ARNs", denials, encoded)
	}
}

// VPC's run (its operations are EC2's API: eventSource ec2.amazonaws.com) replays the services that act after a
// call as its capture shows them. VPC Flow Logs and EC2 Instance Connect assume a role under their own identity
// (userIdentity.type AWSService, invokedBy, no account); Flow Logs writes to a log group with a delivery role of
// the account, through itself, in a session named after the account; EC2 Instance Connect's own code manages its
// endpoint's network interface with its service-linked role, without invokedBy and from AWS's network, in a
// session named after the endpoint. The run's only AssumeRole as its caller is its own, into the role without
// permissions: the capture's, made by the harness, is not replayed.
func TestAPIRunVPCServicesActingAfterACall(t *testing.T) {
	t.Parallel()
	const account = "100000000001"
	w := sdktest.World()
	spec := apiSpecSet()["vpc"]
	if spec == nil || spec.Source != "ec2.amazonaws.com" || !strings.HasPrefix(spec.Model, "ec2/") {
		t.Fatalf("the VPC spec: %+v", spec)
	}
	evs := mustDrive(t, "vpc", 11, 0, account, "us-east-1")
	got := map[string]int{}
	for _, e := range evs {
		rec := rec(e)
		ident := sub(rec, "userIdentity")
		issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
		_, session, _ := strings.Cut(str(ident, "principalId"), ":")
		switch {
		case str(ident, "type") == "AWSService":
			via := str(ident, "invokedBy")
			if len(ident) != 2 || str(rec, "sourceIPAddress") != via || str(rec, "userAgent") != via || rec["tlsDetails"] != nil ||
				str(rec, "recipientAccountId") != account {
				t.Errorf("an AWS service's own identity: %v", rec)
			}
			got["aws service "+via]++
		case strings.Contains(str(issuer, "arn"), ":role/aws-service-role/ec2-instance-connect.amazonaws.com/"):
			if _, via := ident["invokedBy"]; via || str(rec, "sourceIPAddress") != internalCaller || str(rec, "userAgent") != internalCaller ||
				!regexp.MustCompile(`^CreateCustomerENI-eice-[0-9a-f]{17}$`).MatchString(session) {
				t.Errorf("EC2 Instance Connect's own code: %v", rec)
			}
			got["instance connect"]++
		case str(ident, "invokedBy") == "vpc-flow-logs.amazonaws.com" && str(issuer, "userName") != w.CIRole:
			if session != "vpc-flow-logging+"+account || str(rec, "eventSource") != "logs.amazonaws.com" || str(rec, "sourceIPAddress") != "vpc-flow-logs.amazonaws.com" {
				t.Errorf("the flow logs delivery role: %v", rec)
			}
			got["delivery role"]++
		case str(rec, "eventName") == "AssumeRole" && str(issuer, "userName") == w.CIRole:
			if !strings.HasSuffix(str(sub(rec, "requestParameters"), "roleArn"), ":role/"+apiDeniedRole("vpc")) {
				t.Errorf("an AssumeRole of the caller into %v", sub(rec, "requestParameters"))
			}
			got["caller's AssumeRole"]++
		}
	}
	for _, what := range []string{"aws service vpc-flow-logs.amazonaws.com", "aws service ec2-instance-connect.amazonaws.com",
		"aws service delivery.logs.amazonaws.com", "instance connect", "delivery role"} {
		if got[what] == 0 {
			t.Errorf("no record of %s: %v", what, got)
		}
	}
	if got["caller's AssumeRole"] != 1 {
		t.Errorf("%d AssumeRole records of the caller, want the run's own alone", got["caller's AssumeRole"])
	}
}

// apiSessionLifetime is how long the credentials of an STS session call last by the API's own default, when the
// request names no durationSeconds: an hour for a role, twelve hours for a user's session or a federation token.
var apiSessionLifetime = map[string]int{"AssumeRole": 3600, "AssumeRoleWithSAML": 3600, "AssumeRoleWithWebIdentity": 3600,
	"GetSessionToken": 43200, "GetFederationToken": 43200}

// apiWantLifetime is the lifetime a caller's STS session call asks for: durationSeconds, else the API's default
// (GetScopedCredentials has none this test knows: its run always names one).
func apiWantLifetime(op string, params any) (int, bool) {
	p, _ := params.(map[string]any)
	switch d := p["durationSeconds"].(type) {
	case float64:
		return int(d), true
	case int:
		return d, true
	case int64:
		return int(d), true
	case json.Number:
		n, err := d.Int64()
		return int(n), err == nil
	}
	n, ok := apiSessionLifetime[op]
	return n, ok
}

// Every STS session a caller asks for in a spec (AssumeRole, GetSessionToken, GetFederationToken and the other
// session calls, the job's own and a service's own aside) returns credentials that expire the requested
// lifetime after the record: {time+N}, N the request's durationSeconds or the API's default, never {time} (the
// moment of the call: credentials that expired as they were issued).
func TestAPISpecSTSSessionExpiration(t *testing.T) {
	t.Parallel()
	seen := 0
	for _, service := range apiServices() {
		spec := apiSpecSet()[service]
		for _, st := range apiSteps(spec) {
			if apiStepSource(spec, st) != "sts.amazonaws.com" || st.Identity == apispec.IdentityService || st.Error != "" {
				continue
			}
			resp, _ := st.Response.(map[string]any)
			creds, _ := resp["credentials"].(map[string]any)
			if creds == nil {
				continue
			}
			want, ok := apiWantLifetime(st.Op, st.Params)
			if !ok {
				t.Errorf("%s %s: no durationSeconds and no default lifetime known", service, st.Op)
				continue
			}
			seen++
			if got := creds["expiration"]; !reflect.DeepEqual(got, apispec.Parts{apispec.Ref(fmt.Sprintf("time+%d", want))}) {
				t.Errorf("%s %s: expiration %v, want {time+%d}", service, st.Op, got, want)
			}
		}
	}
	if seen < 14 {
		t.Errorf("%d STS session responses with credentials, want STS's 14 at least", seen)
	}
}

// The STS run's session records: every response's expiration is after the record's eventTime, by the lifetime the
// request asked for (its durationSeconds, else the API's default).
func TestAPIRunSTSSessionExpiration(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	n := 0
	for _, e := range mustDrive(t, "sts", 11, 0, w.AWSStaging, w.AWSRegions[0]) {
		r := rec(e)
		creds := sub(sub(r, "responseElements"), "credentials")
		if str(r, "eventSource") != "sts.amazonaws.com" || apiSessionRecord(r, "sts") || creds == nil {
			continue
		}
		at, err1 := time.Parse(time.RFC3339, str(r, "eventTime"))
		exp, err2 := time.Parse(time.RFC3339, str(creds, "expiration"))
		want, ok := apiWantLifetime(str(r, "eventName"), r["requestParameters"])
		if err1 != nil || err2 != nil || !ok {
			t.Errorf("%s: eventTime %q, expiration %q, lifetime known %v", str(r, "eventName"), str(r, "eventTime"), str(creds, "expiration"), ok)
			continue
		}
		n++
		if !exp.After(at) || exp.Sub(at) != time.Duration(want)*time.Second {
			t.Errorf("%s: expiration %s is %s after eventTime %s, want %ds", str(r, "eventName"), exp, exp.Sub(at), at, want)
		}
	}
	if n < 14 {
		t.Errorf("%d STS records with credentials, want 14", n)
	}
}

// ECS assumes two roles for a task, the task's and its execution role's: both read SSM from the task's own
// address, in a session named after the task (the id the run drew for the role's session), with the task as the
// scope of the credentials (userIdentity.inScopeOf, issuerType AWS::ECS::Task); on a session's data channel the
// identity is the scope alone, from the same address. One actor per role and session: the execution role on a
// second task is another session, with another key and another address. ECS and ECS Tasks assume these roles as
// themselves first (userIdentity of the type AWSService, invokedBy naming the service, which is also the source
// address and the user agent; no session, no tlsDetails), once from AWS Internal; IAM logs the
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
		case st.Identity == apispec.IdentityService: // ECS and ECS Tasks assuming a role as themselves
			want["principal "+st.Via]++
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
	var sessionID string                  // the session the caller's ExecuteCommand started, which the data channel opens on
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
	got, met := map[string]int{}, map[string]map[string]bool{}
	callIDs := map[string]bool{}           // the requestIDs of the records a call made, an event's own among none of them
	slrKeys := map[string]bool{}           // the keys the service-linked roles' records carried so far
	slrIDs := map[string]map[string]bool{} // the role ids a service-linked role's records carried, by role
	assumer := map[string]string{}         // the principal whose AssumeRole gave a role its credentials, by role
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
				assumer[role] = svc
			}
			// The credentials expire the lifetime the call asked for after it (durationSeconds; ECS Tasks names none
			// and gets six hours), never at the call's own moment.
			at, _ := time.Parse(time.RFC3339, str(rec, "eventTime"))
			exp, err := time.Parse(time.RFC3339, str(credentials, "expiration"))
			life := exp.Sub(at).Seconds()
			asked, ok := sub(rec, "requestParameters")["durationSeconds"]
			d, _ := strconv.ParseFloat(fmt.Sprint(asked), 64)
			if err != nil || (ok && life != d) || (!ok && (life < 900 || life > 36*3600)) {
				t.Errorf("record %d, AssumeRole's credentials expire %s after %s: %v", i, str(credentials, "expiration"), str(rec, "eventTime"), rec["requestParameters"])
			}
			if str(rec, "eventSource") != "sts.amazonaws.com" || name != "AssumeRole" || len(ident) != 2 || str(rec, "sourceIPAddress") != svc ||
				str(rec, "userAgent") != svc || rec["tlsDetails"] != nil || !attributed || e.Label.Attribution.Value != svc {
				t.Errorf("record %d, a service's own AssumeRole: %v (%v)", i, rec, e.Label.Attribution)
			}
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
				!strings.HasPrefix(str(rec, "userAgent"), w.AWS.UserAgents.SDKGo) || !attributed || e.Label.Attribution.Value != assumer[role] {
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
			if slrIDs[str(issuer, "userName")] == nil {
				slrIDs[str(issuer, "userName")] = map[string]bool{}
			}
			slrIDs[str(issuer, "userName")][str(issuer, "principalId")] = true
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
	for role, ids := range slrIDs { // one role, one id: before its session's first AssumeRole too
		if len(ids) != 1 {
			t.Errorf("the service-linked role %s carries %d role ids: %v", role, len(ids), ids)
		}
	}
	// Across the whole run, a role keeps one id (in the identities that act as it, the AssumeRole responses that
	// name it and the IAM responses that describe it), and two roles never share one.
	for role, ids := range apiRoleIDsMet(evs) {
		if len(ids) != 1 {
			t.Errorf("the role %s carries %d role ids: %v", role, len(ids), ids)
		}
	}
	byID := map[string]string{}
	for role, ids := range apiRoleIDsMet(evs) {
		for id := range ids {
			if other, seen := byID[id]; seen && other != role {
				t.Errorf("the roles %s and %s share the role id %s", role, other, id)
			}
			byID[id] = role
		}
	}
	if len(byID) < 5 {
		t.Errorf("%d role ids met, want the run's roles' (the service-linked ones, the task's two, the denied one): %v", len(byID), byID)
	}
	if assumer[execRole] != "ecs-tasks.amazonaws.com" || assumer[taskRole] != "ecs-tasks.amazonaws.com" {
		t.Errorf("the task's roles are assumed by %q and %q, want ECS Tasks", assumer[execRole], assumer[taskRole])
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

// apiRoleIDsMet is the role ids the records name for each role of the account, by the role's name: the identity
// of a session of the role (its principalId and its sessionIssuer's), the assumedRoleUser of an AssumeRole and
// the role block of an IAM response (roleId and roleName).
func apiRoleIDsMet(evs []sdk.Ev) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	add := func(role, id string) {
		id, _, _ = strings.Cut(id, ":")
		if role == "" || !strings.HasPrefix(id, "AROA") {
			return
		}
		if out[role] == nil {
			out[role] = map[string]bool{}
		}
		out[role][id] = true
	}
	sessionRole := func(arn string) string { // arn:aws:sts::<account>:assumed-role/<role>/<session>
		_, rest, ok := strings.Cut(arn, ":assumed-role/")
		role, _, _ := strings.Cut(rest, "/")
		if !ok {
			return ""
		}
		return role
	}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			switch {
			case str(t, "type") == "Role":
				add(str(t, "userName"), str(t, "principalId"))
			case str(t, "type") == "AssumedRole":
				add(sessionRole(str(t, "arn")), str(t, "principalId"))
			case t["assumedRoleId"] != nil:
				add(sessionRole(str(t, "arn")), str(t, "assumedRoleId"))
			case t["roleId"] != nil:
				add(str(t, "roleName"), str(t, "roleId"))
			}
			for _, x := range t {
				walk(x)
			}
		case []any:
			for _, x := range t {
				walk(x)
			}
		}
	}
	for _, e := range evs {
		walk(rec(e))
	}
	return out
}

// A drawn private address is a host of one of the default VPC's /20 subnets: never one of the four addresses AWS
// reserves at a subnet's start nor its last, and .0 or .255 inside a subnet are drawn like any other host.
func TestAPIPrivateAddressIsASubnetHost(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 7))
	var zero, full bool
	for range 200000 {
		ip := net.ParseIP(apiDrawName(nil, &apispec.Spec{Service: "ec2"}, apispec.Name{What: "private address"}, r)).To4()
		if ip == nil || ip[0] != 172 || ip[1] != 31 {
			t.Fatalf("address %v is not in 172.31.0.0/16", ip)
		}
		off := int(ip[2]&0x0f)<<8 | int(ip[3])
		if off < apiSubnetFirstHost || off > 4094 {
			t.Fatalf("address %v is AWS-reserved (offset %d in its /20)", ip, off)
		}
		zero, full = zero || ip[3] == 0, full || ip[3] == 255
	}
	if !zero || !full {
		t.Errorf("no host ending .0 (%v) or .255 (%v) drawn: inner /24 boundaries are excluded", zero, full)
	}
}

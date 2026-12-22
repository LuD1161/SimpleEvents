// Package apispec is the format of the API run specs a source replays: the calls of one coverage run of an AWS
// service against a test account, in order, with the shape of each call's CloudTrail record and the records logged
// around each call. A spec is derived data, built by corpus-tools api-spec from the capture (see
// corpus/SOURCES.md), and holds no captured value: names, ids, accounts, regions and times are placeholders, the
// strings kept are reviewed public constants and the messages are reviewed templates of the service's own texts.
package apispec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Op is one operation of the service as the coverage run called it.
type Op struct {
	ReadOnly bool   `json:"readOnly"` // the service logs it readOnly true
	Logged   string `json:"logged"`   // yes, partial or no: whether its calls left a record
}

// Name is a name a person chose in the capture (a resource identifier), and what kind of resource it names.
type Name struct {
	Key          string `json:"key"`                    // the first request or response member it was read from
	Type         string `json:"type,omitempty"`         // resource type of its ARN (db, subgrp, role, ...), when it has one
	What         string `json:"what,omitempty"`         // what it names, when the review says so (else its type, else the member)
	Domain       string `json:"domain,omitempty"`       // the parent of a name that is a DNS name (login.example.com: example.com)
	Of           string `json:"of,omitempty"`           // the name this one extends with a suffix of its own ({r1}): a secret's name in its ARN is the name asked for, a hyphen and six characters
	Hierarchical bool   `json:"hierarchical,omitempty"` // the name is a path that starts with a slash, as a hierarchical name does (an SSM parameter's; its ARN drops the slash)
	Mail         string `json:"mail,omitempty"`         // the domain of a name that is an email address (a SAML assertion's NameID: name@example.com)
}

// User is a caller of the run other than the job's own session and the role without permissions, by Kind:
//   - "" an IAM user with its own key: the placeholders of its name and of the ids of the user and of its key;
//   - "token" the same with the temporary credentials GetSessionToken gave the user (an ASIA key; the record's
//     userIdentity carries a sessionContext with the session's start and no MFA);
//   - "role" a session of a role of the account the run assumed itself (STS's role chains): Name and ID are the
//     role's name and id, Session the session's name, AccessKey the session's key and SourceIdentity the source
//     identity the session carries from its first hop, when it does;
//   - "saml" a SAML user (the caller of AssumeRoleWithSAML): Name is the assertion's NameID and ID the hash that
//     names the provider; it has no key.
type User struct {
	Kind           string `json:"kind,omitempty"`
	Name           string `json:"name"`
	ID             string `json:"id"`
	AccessKey      string `json:"accessKey,omitempty"`
	Session        string `json:"session,omitempty"`
	SourceIdentity string `json:"source_identity,omitempty"`
}

// ID is how an opaque id AWS generates is rebuilt: the text before the random part, the alphabet of that part
// (hex, base32, upper: Route 53's capitals and digits, lower, digits, uuid, b64, b64url, token: S3's upload and
// version ids, letters, digits and _ -, or hexpairs: colon-separated hex pairs) and its length. A b64 id
// is N base64 characters padded to a multiple of four: a SHA-256 fingerprint of a key pair, a session stream's
// token (180) or the public key an instance registers (hundreds).
type ID struct {
	Prefix string `json:"prefix,omitempty"`
	Kind   string `json:"kind"`
	N      int    `json:"n,omitempty"`
}

// Service is an AWS service that acts in the account after a call, through a role whose records name this
// service's DNS name as their eventSource: its service-linked role under aws-service-role/<Path>/, or a role of
// the account that another service assumes to run the account's code (AssumedBy: the execution role of the
// Lambda function Secrets Manager calls to rotate a secret, whose calls to Secrets Manager and to KMS follow
// the RotateSecret call; the instance profile of an EC2 instance, whose agent reads SSM).
type Service struct {
	Role         string `json:"role"`                    // the role's name: under aws-service-role/<Path>/, or the account's own under role/ when AssumedBy is set
	Session      string `json:"session"`                 // its session name: a constant, {caller-session}, or the placeholder of the id or the name the run draws for it (a function's session carries its name; an EC2 instance's is the instance), alone or after and before constant text ({account} too: vpc-flow-logging+{account}); the first met when a step names its own
	Path         string `json:"path,omitempty"`          // when the role is not under aws-service-role/<service>: the service's part that acts
	AssumedBy    string `json:"assumed_by,omitempty"`    // the service that assumes the role to run code of the account's (lambda.amazonaws.com): its records are the function's own calls, from the function's address, with tlsDetails and no invokedBy, or made through the service (Via) on the function's behalf
	Source       string `json:"source,omitempty"`        // the eventSource of the role's records, when the key is not it: a role that stands under another service (an EC2 instance's profile, keyed by EC2, whose agent reads SSM; a task's roles, keyed by ECS and the role's what)
	InScopeOf    string `json:"in_scope_of,omitempty"`   // the shape of inScopeOf, the instance the role's credentials were issued to: an EC2 instance profile (AssumedBy ec2.amazonaws.com)
	RoleDelivery string `json:"role_delivery,omitempty"` // sessionContext.ec2RoleDelivery, how the credentials reached the instance (2.0)
}

// Step is one record of the run.
type Step struct {
	Op         string `json:"op"`
	Name       string `json:"name,omitempty"`       // the eventName the service logs, when it is not the operation's own (Sign-In logs CreateOAuth2TokenWithIAM as CreateOAuth2Token; Route 53 Domains logs PushDomain a second time as pushDomain)
	Caller     string `json:"caller,omitempty"`     // ci, restricted, or a key of Users; the call's own caller when empty
	Service    string `json:"service,omitempty"`    // the DNS name of the AWS service that made it, and the record's eventSource: a key of Services (its role), or the service a service event names
	Api        string `json:"api,omitempty"`        // another service's API, used as the record's eventSource: in a caller's own session through this one (Via: Secrets Manager has KMS generate a data key for the caller) or by the caller itself, by the service as itself (VPC Flow Logs assuming its delivery role), or by a service's role (AWS Config's conformance packs creating stacks); the spec's own event source only for an operation of its API it does not list (VPC's run reading EC2's subnets)
	Session    string `json:"session,omitempty"`    // the session name of the service's role for this record, when the service has several: a constant, {caller-session} (the caller's own), or the placeholder of a name or an id, alone or within constant text
	Identity   string `json:"identity,omitempty"`   // scope: userIdentity is the type, the account and an empty inScopeOf alone, without the session (the agent's OpenDataChannel on a session's data channel); service: the type AWSService and invokedBy (Via) alone, a service acting as itself (SNS delivering a message to a subscribed SQS queue; Logs creating the log stream that validates a delivery)
	Source     string `json:"source,omitempty"`     // AWS Internal: sourceIPAddress and userAgent, when AWS's network made the call for a service's role (the agent's CreateControlChannel; a service-linked role's own code, without invokedBy)
	Host       any    `json:"host,omitempty"`       // the clientProvidedHostHeader of tlsDetails as a template when it is not the eventSource's own endpoint: an instance's agent opens its channels on SSM's message gateway (ssmmessages), whose records SSM logs as ssm
	Issuer     any    `json:"issuer,omitempty"`     // the template of the session issuer's principalId, when it is not the role's id ({account}:aws:ec2-instance: the instance's RegisterManagedInstance)
	ReadOnly   bool   `json:"read_only,omitempty"`  // read only as the service logs it: an operation of another service's API (api) or a service event's own action, else the operation's
	Params     any    `json:"params,omitempty"`     // the shape of requestParameters, nil for null
	Response   any    `json:"response,omitempty"`   // the shape of responseElements, nil for null; with an error too when the service logs one (KMS names the key)
	Resources  any    `json:"resources,omitempty"`  // the shape of the resources array (IAM lists the entity a write touches), nil when the record has none
	Error      string `json:"error,omitempty"`      // errorCode
	Message    any    `json:"message,omitempty"`    // the errorMessage template: strings and Refs; absent when the service logs the code alone, and present alone when a service event says why it failed
	Via        string `json:"via,omitempty"`        // logged as made under this name: userIdentity.invokedBy, and its host as source and user agent, no tlsDetails (a service event: AWS Internal, or the service's own name)
	Endpoint   string `json:"endpoint,omitempty"`   // the vpcEndpointId and vpcEndpointAccountId a record logged through a service names, when they are not the service it came through: AWS Internal, as EC2's frontend has KMS log its calls
	Region     string `json:"region,omitempty"`     // {regionN}: logged in another Region of the run than its own (a multi-region key's replica)
	Event      string `json:"event,omitempty"`      // AwsServiceEvent: the service's own action, logged by no principal (without a requestID when the service logs none), or in the caller's own session when the step names no service (S3 logs each key of a batch delete so)
	Details    any    `json:"details,omitempty"`    // the shape of a service event's serviceEventDetails
	Additional any    `json:"additional,omitempty"` // the shape of additionalEventData (KMS names the key material a cryptographic call used; a service event says what it did), nil when the record has none
	RequestID  any    `json:"request_id,omitempty"` // the template of a requestID the service composed (a label and the secret's ARN; a batch call's children: {call}, the call's requestID, and the secret): absent when the record has none, or a UUID the run draws
	Data       bool   `json:"data,omitempty"`       // a data event: eventCategory Data and managementEvent false (an S3 object read or write)
	Agent      string `json:"agent,omitempty"`      // the user agent of a client that is no AWS SDK or CLI (curl fetching an object by a presigned URL or anonymously), as captured; empty, the run's own
	Pause      int    `json:"pause,omitempty"`      // seconds after the previous record
	Count      int    `json:"count,omitempty"`      // times in a row the record repeated in the capture
	Keys       int    `json:"keys"`                 // index into Keysets: the record's top-level keys
}

// Call is one API call of the run and the records logged between it and the next one.
type Call struct {
	Step
	After []Step `json:"after,omitempty"`
}

// Spec is the API run of one service.
type Spec struct {
	About      string             `json:"about"`
	Service    string             `json:"service"`
	Source     string             `json:"source"` // eventSource
	Model      string             `json:"model"`  // botocore service model the shapes rest on
	Operations map[string]Op      `json:"operations"`
	Names      map[string]Name    `json:"names"`            // by placeholder, r1, r2, ...
	IDs        map[string]ID      `json:"ids"`              // by placeholder, i1, i2, ...
	Shapes     map[string]any     `json:"shapes"`           // compiled shape by id (s1, s2, ...); a file holds them as JSON
	Before     []Step             `json:"before,omitempty"` // records logged before the first call (the managed instance's registration and pings), in order
	Calls      []Call             `json:"calls"`
	Keysets    [][]string         `json:"keysets"`         // top-level keys of a record, sorted
	Services   map[string]Service `json:"services"`        // by the service's DNS name
	Users      map[string]User    `json:"users,omitempty"` // the IAM users among the callers, by the Step's caller
}

// Anonymous is the caller of a request with no credentials: S3 logs it under the AWSAccount anonymous.
const Anonymous = "anonymous"

// AWSInternal is what a record of AWS's own making names as its source, or as the endpoint a service's
// frontend went through to another service's API.
const AWSInternal = "AWS Internal"

// IdentityScope is a Step's Identity when userIdentity is the type, the account and an empty inScopeOf alone.
const IdentityScope = "scope"

// IdentityService is a Step's Identity when a service logs a record as made by a service itself: userIdentity is
// the type AWSService and invokedBy alone, no principal and no session, the invoking service's name as source and
// user agent (CloudWatch Logs creating the log stream that validates a delivery; SNS delivering a message to a
// subscribed SQS queue, which SQS logs as SendMessage; AWS Config assuming the role it records with, a record of
// STS's API).
const IdentityService = "service"

// MaxRepeats is how many times a record that repeated in a row is replayed: a waiter polling for minutes is
// shown polling, at the capture's interval, without taking hundreds of slots.
const MaxRepeats = 3

// Parts is a string of a shape or a message that holds placeholders: its pieces, strings and Refs.
type Parts []any

// Ref is a placeholder in a shape or a message: rN (a name), iN (an id), account or accountN, region, or
// regionN for another Region of the run (also as an Availability Zone, a region followed by a letter), time,
// time+N (N seconds after the record: when the credentials a call returned expire),
// time-local (an ISO 8601 time with no zone, a DynamoDB stream label), time-ms, epoch-ms (a JSON number of milliseconds since the epoch), epoch-s (a JSON number of seconds since the
// epoch: the window of a Logs Insights query), epoch-s-exp (a JSON number of seconds since the epoch with
// milliseconds as its fraction, in exponent form, as EKS logs when an access entry was created), epoch (a string of seconds since the epoch: the Expires of a
// presigned URL), date, caller (the caller's ARN), caller-id (the principalId of the caller's session, its role's
// id and its name: Identity Center's createdBy),
// caller-session (the name of the caller's session: SSM names a service role's session and a session's id after
// it), action (<service>:<operation>) and call (the requestID of the call the record follows, in a request_id
// alone).
type Ref string

var (
	placeholder = regexp.MustCompile(`\{(?:r|i|account|region)\d*\}|\{(?:time|time-local|time-ms|time-offset|time-text|epoch-ms|epoch-s-exp|epoch-s|epoch|date|caller|caller-id|caller-session|action|call)\}|\{time\+[1-9][0-9]*\}`)
	regionRef   = regexp.MustCompile(`^\{region(?:[2-9][0-9]*)?\}$`)
	validName   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]+$`) // an event name (Route 53 Domains logs some calls again under a lower-case first letter)
	shapeID     = regexp.MustCompile(`^s[1-9][0-9]*$`)
	dnsName     = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)
	// sessionRef is a session of a service's role: a constant, or the caller's session, the account or a name or
	// an id placeholder, alone or within constant text (CreateCustomerENI-{i3}, vpc-flow-logging+{account});
	// SessionRefs finds the placeholder.
	sessionRef = regexp.MustCompile(`^[^{}]*(?:\{(?:caller-session|account|r[1-9][0-9]*|i[1-9][0-9]*)\}[^{}]*)?$`)
	// SessionRefs is the placeholder in a session of a service's role.
	SessionRefs = regexp.MustCompile(`\{(?:caller-session|account|r[1-9][0-9]*|i[1-9][0-9]*)\}`)
	// hostRef is the host a step's tlsDetails names when it is not the eventSource's own endpoint: labels, the Region's
	// placeholder, amazonaws.com; a service's global endpoint, a label and amazonaws.com (sts.amazonaws.com); a label
	// may be a name of the run or the account (S3's virtual-hosted bucket, <bucket>.s3.amazonaws.com, and its control
	// endpoint, <account>.s3-control.<region>.amazonaws.com, and DynamoDB's account endpoint,
	// <account>.ddb.<region>.amazonaws.com); or labels with the Region's placeholder among them under
	// api.aws or signin.aws, the domains of AWS's dual-stack endpoints and of the sign-in service's OAuth endpoint
	// (signin.{region}.api.aws, {region}.oauth.signin.aws).
	hostRef = regexp.MustCompile(`^(?:(?:[a-z0-9-]+|\{r[1-9][0-9]*\}|\{account\})(?:\.(?:[a-z0-9-]+|\{r[1-9][0-9]*\}|\{account\}|\{region[0-9]*\}))*\.amazonaws\.com|(?:[a-z0-9-]+\.)*\{region[0-9]*\}(?:\.[a-z0-9-]+)*\.(?:api\.aws|signin\.aws))$`)
)

// file is a spec as its file holds it: shapes by id, and each record naming its shapes and its message template.
type file struct {
	About      string                     `json:"about"`
	Service    string                     `json:"service"`
	Source     string                     `json:"source"`
	Model      string                     `json:"model"`
	Operations map[string]Op              `json:"operations"`
	Names      map[string]Name            `json:"names"`
	IDs        map[string]ID              `json:"ids"`
	Shapes     map[string]json.RawMessage `json:"shapes"`
	Before     []fileStep                 `json:"before"`
	Calls      []fileCall                 `json:"calls"`
	Keysets    [][]string                 `json:"keysets"`
	Services   map[string]Service         `json:"services"`
	Users      map[string]User            `json:"users"`
}

type fileStep struct {
	Op         string  `json:"op"`
	Name       string  `json:"name"`
	Caller     string  `json:"caller"`
	Service    string  `json:"service"`
	Api        string  `json:"api"`
	Session    string  `json:"session"`
	Identity   string  `json:"identity"`
	Source     string  `json:"source"`
	Host       string  `json:"host"`
	Issuer     string  `json:"issuer"`
	Params     *string `json:"params"`
	Response   *string `json:"response"`
	Resources  *string `json:"resources"`
	Error      string  `json:"error"`
	Message    string  `json:"message"`
	RequestID  string  `json:"request_id"`
	ReadOnly   bool    `json:"read_only"`
	Via        string  `json:"via"`
	Endpoint   string  `json:"endpoint"`
	Region     string  `json:"region"`
	Event      string  `json:"event"`
	Details    *string `json:"details"`
	Additional *string `json:"additional"`
	Agent      string  `json:"agent"`
	Pause      int     `json:"pause"`
	Count      int     `json:"count"`
	Keys       int     `json:"keys"`
	EventName  string  `json:"event_name"`
	Data       bool    `json:"data"`
}

type fileCall struct {
	fileStep
	After []fileStep `json:"after"`
}

// Parse reads one spec and compiles its shapes and messages. It fails when a placeholder names nothing, a shape
// or a keyset is missing or the file does not follow the format.
func Parse(data []byte) (*Spec, error) {
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	s := &Spec{About: f.About, Service: f.Service, Source: f.Source, Model: f.Model, Operations: f.Operations,
		Keysets: f.Keysets, Services: f.Services}
	// A file keys names, ids and a user's placeholders by the placeholder with its braces ({r1}); the compiled
	// spec by its name.
	s.Users = make(map[string]User, len(f.Users))
	for label, u := range f.Users {
		s.Users[label] = User{Kind: u.Kind, Name: strings.Trim(u.Name, "{}"), ID: strings.Trim(u.ID, "{}"), AccessKey: strings.Trim(u.AccessKey, "{}"),
			Session: strings.Trim(u.Session, "{}"), SourceIdentity: strings.Trim(u.SourceIdentity, "{}")}
	}
	s.Names = make(map[string]Name, len(f.Names))
	for ph, n := range f.Names {
		n.Of = strings.Trim(n.Of, "{}")
		s.Names[strings.Trim(ph, "{}")] = n
	}
	s.IDs = make(map[string]ID, len(f.IDs))
	for ph, id := range f.IDs {
		s.IDs[strings.Trim(ph, "{}")] = id
	}
	if s.Service == "" || s.Source == "" || len(f.Calls) == 0 || len(f.Shapes) == 0 || len(s.Keysets) == 0 {
		return nil, fmt.Errorf("%s: service, source, shapes, keysets and calls are required", s.name())
	}
	var errs []string
	for ph, n := range s.Names {
		seen := map[string]bool{ph: true}
		for n.Of != "" { // the names each one extends end at a name of the run's own
			if seen[n.Of] {
				errs = append(errs, fmt.Sprintf("name {%s}: extends {%s}, itself or a name that extends it", ph, n.Of))
				break
			}
			seen[n.Of] = true
			next, ok := s.Names[n.Of]
			if !ok {
				errs = append(errs, fmt.Sprintf("name {%s}: of {%s} names no bound name", ph, n.Of))
				break
			}
			n = next
		}
	}
	for ph, id := range s.IDs {
		switch id.Kind {
		case "uuid":
		case "hex", "HEX", "base32", "upper", "lower", "digits", "hexpairs":
			if id.N <= 0 || id.N > 128 {
				errs = append(errs, fmt.Sprintf("%s: id of %d characters", ph, id.N))
			}
		case "b64", "b64url", "token": // an encoded message of EC2's denials, a session stream's token, a public key, S3's upload and version ids: up to thousands of characters
			if id.N <= 0 || id.N > 4096 {
				errs = append(errs, fmt.Sprintf("%s: id of %d characters", ph, id.N))
			}
		default:
			errs = append(errs, fmt.Sprintf("%s: unknown id kind %q", ph, id.Kind))
		}
	}
	s.Shapes = make(map[string]any, len(f.Shapes))
	for id, sh := range f.Shapes {
		if !shapeID.MatchString(id) {
			errs = append(errs, fmt.Sprintf("shape id %q", id))
		}
		v, err := compileJSON(sh)
		if err != nil {
			errs = append(errs, fmt.Sprintf("shape %s: %v", id, err))
			continue
		}
		s.Shapes[id] = v
	}
	// refs fails for a placeholder that names no bound name or id, and for {call} outside a request_id: it is the
	// requestID of the call the record follows, which only a service's composed requestID names.
	refs := func(where string, v any, callOK bool) {
		for _, r := range Refs(v) {
			if _, ok := s.Names[string(r)]; RefKind(r) == "r" && !ok {
				errs = append(errs, fmt.Sprintf("%s: %s names no bound name", where, r))
			}
			if _, ok := s.IDs[string(r)]; RefKind(r) == "i" && !ok {
				errs = append(errs, fmt.Sprintf("%s: %s names no bound id", where, r))
			}
			if RefKind(r) == "call" && !callOK {
				errs = append(errs, fmt.Sprintf("%s: {call} is only for a request_id", where))
			}
		}
	}
	shape := func(where string, id *string) any {
		if id == nil {
			return nil
		}
		v, ok := s.Shapes[*id]
		if !ok {
			errs = append(errs, fmt.Sprintf("%s: no shape %s", where, *id))
		}
		return v
	}
	step := func(where string, fs fileStep, callOK bool) Step {
		name := fs.Name
		if name == "" {
			name = fs.EventName
		}
		st := Step{Op: fs.Op, Name: name, Caller: fs.Caller, Service: fs.Service, Api: fs.Api, Session: fs.Session, Identity: fs.Identity, Source: fs.Source, ReadOnly: fs.ReadOnly, Error: fs.Error, Via: fs.Via, Endpoint: fs.Endpoint, Region: fs.Region, Event: fs.Event,
			Data: fs.Data, Agent: fs.Agent, Pause: fs.Pause, Count: fs.Count, Keys: fs.Keys, Params: shape(where+".params", fs.Params), Response: shape(where+".response", fs.Response),
			Resources: shape(where+".resources", fs.Resources), Details: shape(where+".details", fs.Details),
			Additional: shape(where+".additional", fs.Additional)}
		if fs.Message != "" { // absent when the service logs the code alone
			st.Message = compileString(fs.Message)
		}
		if fs.RequestID != "" {
			st.RequestID = compileString(fs.RequestID)
			refs(where+".request_id", st.RequestID, true)
		}
		if fs.Issuer != "" {
			st.Issuer = compileString(fs.Issuer)
			refs(where+".issuer", st.Issuer, false)
		}
		if st.Name != "" && !validName.MatchString(st.Name) {
			errs = append(errs, fmt.Sprintf("%s: name %q is no event name", where, st.Name))
		}
		if op, own := s.Operations[st.Op]; own {
			if fs.ReadOnly {
				errs = append(errs, fmt.Sprintf("%s: read_only is for a record of another service's API or a service event; %s is the spec's own operation", where, st.Op))
			}
			st.ReadOnly = op.ReadOnly
		}
		if st.Name == st.Op {
			errs = append(errs, fmt.Sprintf("%s: name %q is the operation's own: leave it out", where, st.Name))
		}
		if st.Identity == IdentityService && (st.Service != "" || st.Event != "" || (callOK && st.Caller != "")) {
			// The service as itself: no role of its own, no event, and after a call no principal of the run's. It
			// may name another service's API (AWS Config assuming its recording role, a record of STS's API).
			errs = append(errs, fmt.Sprintf("%s: identity %s is a service's own call, made under via alone: a record of a service acting as itself names no role or service event", where, st.Identity))
		}
		if st.Keys < 0 || st.Keys >= len(s.Keysets) {
			errs = append(errs, fmt.Sprintf("%s: keyset %d", where, st.Keys))
		}
		if st.Region != "" && !regionRef.MatchString(st.Region) {
			errs = append(errs, fmt.Sprintf("%s: region %q", where, st.Region))
		}
		if st.Event != "" && st.Event != "AwsServiceEvent" {
			errs = append(errs, fmt.Sprintf("%s: unknown event type %q", where, st.Event))
		}
		if st.Details != nil && st.Event == "" {
			errs = append(errs, fmt.Sprintf("%s: serviceEventDetails only with eventType AwsServiceEvent", where))
		}
		// The spec's own event source only for a caller's own call to an operation of its API the spec does not list
		// (VPC's run reads EC2's subnets): never through a service, by a service or on an operation of the spec.
		_, own := s.Operations[st.Op]
		callersOwn := st.Service == "" && st.Via == "" && st.Identity == "" && st.Event == ""
		if st.Api != "" && (!dnsName.MatchString(st.Api) || st.Api == s.Source && (own || !callersOwn)) {
			errs = append(errs, fmt.Sprintf("%s: api %q is another service's DNS name", where, st.Api))
		}
		switch {
		case st.Event != "" && st.Service == "": // the service's own action in the caller's session (an S3 batch delete's keys): an operation of the spec
			if _, ok := s.Operations[st.Op]; !ok {
				errs = append(errs, fmt.Sprintf("%s: %s is not an operation of the spec", where, st.Op))
			}
			if st.Via != "" || st.Api != "" {
				errs = append(errs, fmt.Sprintf("%s: a service event in the caller's session is logged as the caller's, through no service", where))
			}
		case st.Event != "": // the service's own action: it names its service and the name it acts under, and no role of the spec
			if st.Via == "" {
				errs = append(errs, fmt.Sprintf("%s: a service event says under what name it acts (via)", where))
			}
			if st.Details == nil && st.Additional == nil {
				errs = append(errs, fmt.Sprintf("%s: a service event says what it did (details or additional)", where))
			}
		case st.Service != "":
			if _, ok := s.Services[st.Service]; !ok {
				errs = append(errs, fmt.Sprintf("%s: unknown service %q", where, st.Service))
			}
		case st.Identity == IdentityService: // a service acting as itself: this one, or another delivering to it (SNS to SQS), or AWS Internal (ECS assuming a role)
			if st.Via != s.Source && st.Via != AWSInternal && (!dnsName.MatchString(st.Via) || !strings.HasSuffix(st.Via, ".amazonaws.com")) {
				errs = append(errs, fmt.Sprintf("%s: a record of a service acting as itself is logged under a service's name (via %q)", where, st.Via))
			}
		case st.Api != "": // a call to another service's API (checked above): through this one (via), or the caller's own
		default:
			if _, ok := s.Operations[st.Op]; !ok {
				errs = append(errs, fmt.Sprintf("%s: %s is not an operation of the spec", where, st.Op))
			}
		}
		if st.Endpoint != "" {
			if st.Endpoint != AWSInternal && (!dnsName.MatchString(st.Endpoint) || !strings.HasSuffix(st.Endpoint, ".amazonaws.com")) {
				errs = append(errs, fmt.Sprintf("%s: endpoint %q is not %s or an AWS host", where, st.Endpoint, AWSInternal))
			}
			if st.Via == "" || st.Event != "" {
				errs = append(errs, fmt.Sprintf("%s: endpoint is for a record logged through a service, not a service event or the caller's own", where))
			}
		}
		// The session, the scope alone as identity, AWS's network as source and the issuer's principalId are for a
		// record of a service's role.
		if st.Service == "" || st.Event != "" {
			for what, set := range map[string]bool{"session": st.Session != "", "identity": st.Identity == "scope", "source": st.Source != "", "issuer": st.Issuer != nil} {
				if set {
					errs = append(errs, fmt.Sprintf("%s: %s is for a record of a service's role", where, what))
				}
			}
		}
		if st.Session != "" && !sessionRef.MatchString(st.Session) {
			errs = append(errs, fmt.Sprintf("%s: session %q is a constant, or {caller-session}, {account} or a name or an id placeholder within constant text", where, st.Session))
		}
		for _, r := range SessionRefs.FindAllString(st.Session, -1) {
			refs(where+".session", Ref(strings.Trim(r, "{}")), false)
		}
		if st.Identity != "" && st.Identity != IdentityScope && st.Identity != IdentityService {
			errs = append(errs, fmt.Sprintf("%s: identity %q", where, st.Identity))
		}
		if st.Identity == IdentityService && (st.Service != "" || st.Event != "" || (callOK && st.Caller != "")) {
			// The service as itself: no role of its own, no event, and after a call no principal of the run's.
			errs = append(errs, fmt.Sprintf("%s: identity %s is a service's own call, made under via alone", where, st.Identity))
		}
		if st.Source != "" && st.Source != AWSInternal {
			errs = append(errs, fmt.Sprintf("%s: source %q is not %s", where, st.Source, AWSInternal))
		}
		if st.Source != "" && st.Via != "" {
			errs = append(errs, fmt.Sprintf("%s: source and via both say where the call came from", where))
		}
		if fs.Host != "" {
			if !hostRef.MatchString(fs.Host) {
				errs = append(errs, fmt.Sprintf("%s: host %q is a name under amazonaws.com of labels, names of the run, the account and the Region's placeholder, or under api.aws or signin.aws with the Region's placeholder", where, fs.Host))
			}
			if st.Via != "" || st.Identity != "" || (st.Event != "" && st.Service != "") {
				errs = append(errs, fmt.Sprintf("%s: host is for a record with tlsDetails: not one logged through a service, in the scope alone or a service event by no principal", where))
			}
			st.Host = compileString(fs.Host)
			refs(where+".host", st.Host, false)
		}
		switch st.Caller {
		case "", "ci", "restricted", Anonymous:
		default:
			if _, ok := s.Users[st.Caller]; !ok {
				errs = append(errs, fmt.Sprintf("%s: caller %q", where, st.Caller))
			}
		}
		refs(where, st.Params, false)
		refs(where, st.Response, false)
		refs(where, st.Resources, false)
		refs(where, st.Details, false)
		refs(where, st.Additional, callOK) // a record after a call may name the call's requestID in its body (an S3 batch delete's keys: parentRequestID)
		refs(where, st.Message, false)
		return st
	}
	for label, u := range s.Users {
		where := "user " + label
		for _, ph := range []string{u.Name, u.ID, u.AccessKey, u.Session, u.SourceIdentity} {
			if ph != "" {
				refs(where, Ref(ph), false)
			}
		}
		// What each kind holds: a key but for a SAML user, a session name for a role's session alone, a source
		// identity on a role's session alone.
		switch {
		case u.Kind != "" && u.Kind != "token" && u.Kind != "role" && u.Kind != "saml":
			errs = append(errs, fmt.Sprintf("%s: unknown kind %q", where, u.Kind))
		case u.Name == "" || u.ID == "":
			errs = append(errs, where+": no name or id")
		case (u.AccessKey == "") != (u.Kind == "saml"):
			errs = append(errs, where+": a key is for every caller but a SAML user")
		case (u.Session == "") != (u.Kind != "role"), u.SourceIdentity != "" && u.Kind != "role":
			errs = append(errs, where+": a session name and a source identity are for a role's session alone")
		}
	}
	for name, svc := range s.Services {
		if svc.Role == "" || svc.Session == "" {
			errs = append(errs, "service "+name+": no role or session")
		}
		if svc.Source != "" && (svc.AssumedBy == "" || svc.Source == name || !dnsName.MatchString(svc.Source)) {
			errs = append(errs, fmt.Sprintf("service %s: source %q is the eventSource of the role's records, for a role another service assumes", name, svc.Source))
		}
		if svc.InScopeOf != "" {
			if _, ok := s.Shapes[svc.InScopeOf]; !ok {
				errs = append(errs, fmt.Sprintf("service %s: no shape %s", name, svc.InScopeOf))
			}
			if svc.AssumedBy == "" {
				errs = append(errs, fmt.Sprintf("service %s: in_scope_of is for a role another service assumes (an EC2 instance profile)", name))
			}
		}
		if svc.RoleDelivery != "" && svc.InScopeOf == "" {
			errs = append(errs, fmt.Sprintf("service %s: role_delivery says how the credentials of an instance profile (in_scope_of) reached the instance", name))
		}
		placeholderOf := func(what, v string) {
			switch {
			case !strings.Contains(v, "{"): // a constant
			case what == "session" && sessionRef.MatchString(v): // a placeholder alone or within constant text
				for _, r := range SessionRefs.FindAllString(v, -1) {
					if r != "{caller-session}" && r != "{account}" {
						refs("service "+name+" "+what, Ref(strings.Trim(r, "{}")), false)
					}
				}
			case (strings.HasPrefix(v, "{r") || strings.HasPrefix(v, "{i")) && strings.Count(v, "{") == 1 && strings.HasSuffix(v, "}"):
				refs("service "+name+" "+what, Ref(strings.Trim(v, "{}")), false)
			default:
				errs = append(errs, fmt.Sprintf("service %s: %s %q is a name or an id placeholder", name, what, v))
			}
		}
		if strings.Contains(svc.Role, "{") && svc.AssumedBy == "" {
			errs = append(errs, fmt.Sprintf("service %s: role %q is a name placeholder: only a role another service assumes (assumed_by) is the account's own", name, svc.Role))
		}
		placeholderOf("role", svc.Role)
		placeholderOf("session", svc.Session)
	}
	s.Before = make([]Step, len(f.Before))
	for i := range f.Before {
		s.Before[i] = step(fmt.Sprintf("before %d (%s)", i, f.Before[i].Op), f.Before[i], false)
	}
	s.Calls = make([]Call, len(f.Calls))
	for i := range f.Calls {
		c := &f.Calls[i]
		where := fmt.Sprintf("call %d (%s)", i, c.Op)
		if c.Caller == "" || c.Service != "" {
			errs = append(errs, fmt.Sprintf("%s: a call is made by ci, restricted or a user", where))
		}
		call := Call{Step: step(where, c.fileStep, false)}
		refs(where+".request_id", call.RequestID, false) // a call's own requestID cannot name the call it follows
		call.After = make([]Step, 0, len(c.After))
		for j := range c.After {
			call.After = append(call.After, step(fmt.Sprintf("%s after %d", where, j), c.After[j], true))
		}
		s.Calls[i] = call
	}
	for id, sh := range s.Shapes {
		// {call} is checked where a step uses the shape: a record after a call may name it in its body, nothing else.
		refs("shape "+id, sh, true)
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s: %s", s.name(), strings.Join(errs, "; "))
	}
	return s, nil
}

func (s *Spec) name() string {
	if s.Service == "" {
		return "apispec"
	}
	return "apispec " + s.Service
}

// compileJSON decodes a shape: JSON numbers become int64 or float64 and strings with placeholders become parts.
func compileJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return compileValue(v), nil
}

func compileValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			t[k] = compileValue(x)
		}
	case []any:
		for i, x := range t {
			t[i] = compileValue(x)
		}
	case json.Number:
		return number(t)
	case string:
		return compileString(t)
	}
	return v
}

func number(n json.Number) any {
	if i, err := n.Int64(); err == nil {
		return i
	}
	f, _ := n.Float64()
	return f
}

// compileString is a string of a shape or a message: itself when it has no placeholder, else its parts, strings
// and Refs.
func compileString(s string) any {
	if !strings.Contains(s, "{") || !placeholder.MatchString(s) {
		return s
	}
	var parts Parts
	last := 0
	for _, m := range placeholder.FindAllStringIndex(s, -1) {
		if m[0] > last {
			parts = append(parts, s[last:m[0]])
		}
		parts = append(parts, Ref(strings.Trim(s[m[0]:m[1]], "{}")))
		last = m[1]
	}
	if last < len(s) {
		parts = append(parts, s[last:])
	}
	return parts
}

// Refs lists the placeholders of a compiled shape or message.
func Refs(v any) []Ref {
	var out []Ref
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, x := range t {
				if r, ok := KeyRef(k); ok {
					out = append(out, r)
				}
				walk(x)
			}
		case []any:
			for _, x := range t {
				walk(x)
			}
		case Parts:
			walk([]any(t))
		case Ref:
			out = append(out, t)
		}
	}
	walk(v)
	return out
}

// RefKind is the kind of a placeholder: r, i, account, region, time (time+N too), time-ms, epoch-ms, epoch-s, epoch-s-exp, epoch, date, caller,
// caller-id, caller-session, action or call.
func RefKind(r Ref) string {
	s := string(r)
	if strings.HasPrefix(s, "time+") {
		return "time"
	}
	if i := strings.IndexAny(s, "0123456789"); i > 0 && (s[0] == 'r' || s[0] == 'i' || strings.HasPrefix(s, "account") || strings.HasPrefix(s, "region")) {
		return s[:i]
	}
	return s
}

// TimeOffset is N of time+N, the seconds after the record's own time (0 for any other placeholder).
func TimeOffset(r Ref) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(string(r), "time+"))
	if !strings.HasPrefix(string(r), "time+") {
		return 0
	}
	return n
}

// AccountIndex is N of accountN (0 for account itself).
func AccountIndex(r Ref) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(string(r), "account"))
	return n
}

// RegionIndex is N of regionN, 0 for region.
func RegionIndex(r Ref) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(string(r), "region"))
	return n
}

// KeyRef is the placeholder a map's key is ({r3}: the label of an encryption context is a name of the run), ok
// false for a member name.
func KeyRef(k string) (Ref, bool) {
	if len(k) > 2 && k[0] == '{' && k[len(k)-1] == '}' && placeholder.FindString(k) == k {
		return Ref(k[1 : len(k)-1]), true
	}
	return "", false
}

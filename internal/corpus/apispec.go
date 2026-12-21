package corpus

import (
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/LuD1161/SimpleEvents/sdk/apispec"
)

// The API run spec of one AWS service (sources/aws/apidata/<service>.json) is derived data: the calls of one
// coverage run against the maintainer's test account, in order, and the shape of the CloudTrail record of each
// call. No captured value is kept. Names, ids, accounts, regions and times are placeholders ({r1}, {i1},
// {account}, {region}, {time}); the only strings kept are reviewed public constants, and the only messages kept
// are reviewed templates of the service's own error texts.

// APISpecReview is the reviewed part of one capture. It stays outside the repository: its text keys are the
// capture's own strings.
type APISpecReview struct {
	Literals []string          `json:"literals"` // public constants kept as they are: statuses, engine names, API filter names
	Text     map[string]string `json:"text"`     // the capture's free text (descriptions, tag values, made-up invalid values) and what replaces it
	Messages []string          `json:"messages"` // approved errorMessage templates
	Numbers  []string          `json:"numbers"`  // approved numbers of a million or more under a key that is not a size
	Names    map[string]string `json:"names"`    // captured values to bind as names although no member names them as such (a tag value, a custom suffix), and what each names
	Roles    map[string]string `json:"roles"`    // the roles of the account another AWS service assumes to run code of the account's, and that service (the execution role of a rotation function: lambda.amazonaws.com); a service that assumes several roles tells them apart: ecs.amazonaws.com/task-execution-role
}

// APISpecReport lists what the builder saw: every string and number it could not place, the names and ids it
// bound and every message template, for the review.
type APISpecReport struct {
	Unresolved []string `json:"unresolved"` // "<value>  <-  key, key"
	Names      []string `json:"names"`      // "{r1}  type=<ARN resource type>  key=<member>  <captured value>"
	IDs        []string `json:"ids"`        // "{i1}  prefix[kind x n]  key=<member>  <captured value>"
	Text       []string `json:"text"`       // unresolved strings under free-text keys
	Literals   []string `json:"literals"`   // the other unresolved strings
	Numbers    []string `json:"numbers"`    // numbers of a million or more under a key that is not a size
	Messages   []string `json:"messages"`   // every errorMessage template
	Unlogged   []string `json:"unlogged"`   // "op variant who outcome" of the calls that left no record
}

type apiSpecName struct {
	Key          string `json:"key"`                    // the first member the name was read from
	Type         string `json:"type,omitempty"`         // resource type of its ARN (db, subgrp, role, ...)
	What         string `json:"what,omitempty"`         // what the review says it names
	Domain       string `json:"domain,omitempty"`       // the parent of a name that is a DNS name
	Of           string `json:"of,omitempty"`           // the name this one extends: a secret's name in its ARN is the name asked for, a hyphen and six characters
	Hierarchical bool   `json:"hierarchical,omitempty"` // the name is a path that starts with a slash (an SSM parameter's hierarchical name, whose ARN drops it)
}

// specUser is a caller that is an IAM user: the placeholders of its name and of the ids of the user and its key.
type specUser struct {
	Name      string `json:"name"`
	ID        string `json:"id"`
	AccessKey string `json:"accessKey"`
}

// apiSpecID is how the generator rebuilds an opaque id of the capture: the text before the random part, the
// alphabet of that part (hex, base32, lower, digits or uuid) and its length.
type apiSpecID struct {
	Prefix string `json:"prefix,omitempty"`
	Kind   string `json:"kind"`
	N      int    `json:"n,omitempty"`
}

type specOp struct {
	ReadOnly bool   `json:"readOnly"`
	Logged   string `json:"logged"` // yes, partial or no
}

type specCall struct {
	Op         string      `json:"op"`
	Caller     string      `json:"caller"`            // ci, restricted or a user (a key of the spec's users)
	Outcome    string      `json:"outcome,omitempty"` // empty for a success, error, denied
	Error      string      `json:"error,omitempty"`
	Params     *string     `json:"params"`              // the id of a shape, or null
	Response   *string     `json:"response"`            // the id of a shape, or null
	Resources  *string     `json:"resources,omitempty"` // the id of the shape of the resources array, when the record has one
	Message    string      `json:"message,omitempty"`
	Region     string      `json:"region,omitempty"`     // {regionN} when the record is logged in another region than the run's own
	Additional *string     `json:"additional,omitempty"` // the shape of additionalEventData (KMS names the key material a cryptographic call used)
	RequestID  any         `json:"request_id,omitempty"` // the template of a requestID the service composed, when the record's is not a UUID
	Pause      int         `json:"pause,omitempty"`      // seconds after the previous record: nothing under ten
	Via        string      `json:"via,omitempty"`        // the record is logged as made by this AWS service (userIdentity.invokedBy, its host as source and user agent, no tlsDetails)
	Keys       int         `json:"keys"`                 // index into the spec's keysets: the record's top-level keys
	After      []specAfter `json:"after,omitempty"`

	requestID string // the call's own requestID, which the records after it may name (not in the file)
}

// specAfter is a record logged between a call and the next one, or before the first call: the caller's own read
// that calls.jsonl does not list (a waiter polling, a look before a change), a read by an AWS service the call
// brought about, the service's own event, a change the service made through the caller's own session, a call the
// caller made itself to another service's API, or a record of a role of the account another service assumes (a
// function's execution role, an instance's profile); a multi-region key's replica is logged in another Region.
type specAfter struct {
	Op         string  `json:"op"`
	Caller     string  `json:"caller,omitempty"`     // when it is not the call's own caller: another caller of the run
	Service    string  `json:"service,omitempty"`    // the DNS name of the AWS service that made it: a key of the spec's services, or the service a service event names
	Api        string  `json:"api,omitempty"`        // the service whose API a record went to when it is not this spec's own (its eventSource): in a caller's own session (KMS generating a data key for the caller of Secrets Manager), a service principal's, or a service-linked role's (ECS's reads EC2)
	Principal  string  `json:"principal,omitempty"`  // the service principal that made the call (userIdentity of the type AWSService: ECS assuming a role; AWS Internal), which is also the source address and the user agent, with no tlsDetails
	Session    string  `json:"session,omitempty"`    // the session of the service's role for this record, when the service has several: a constant, {caller-session} or a placeholder
	Identity   string  `json:"identity,omitempty"`   // scope: userIdentity is the type, the account and an empty inScopeOf alone (an instance agent's OpenDataChannel)
	Source     string  `json:"source,omitempty"`     // AWS Internal: sourceIPAddress and userAgent, when AWS's network made the call for the role (the agent's CreateControlChannel)
	Host       string  `json:"host,omitempty"`       // the host tlsDetails names when it is not the eventSource's own endpoint (the agent's channels: ssmmessages), the Region as {region}
	Issuer     any     `json:"issuer,omitempty"`     // the template of the session issuer's principalId, when it is not the role's id ({account}:aws:ec2-instance: an instance's registration)
	ReadOnly   bool    `json:"read_only,omitempty"`  // read only as logged, for an operation of another service's API or a service event's own action (the spec's own operations carry theirs)
	Event      string  `json:"event,omitempty"`      // AwsServiceEvent: the service's own action, logged as made by no principal
	Details    *string `json:"details,omitempty"`    // the shape of a service event's serviceEventDetails
	Additional *string `json:"additional,omitempty"` // the shape of additionalEventData
	Via        string  `json:"via,omitempty"`        // logged as made under this name: through the service in the caller's own session, or the name a service event acts under
	Endpoint   string  `json:"endpoint,omitempty"`   // the vpcEndpointId and vpcEndpointAccountId a call to another service's API logs, when they are not the service it came through
	RequestID  any     `json:"request_id,omitempty"` // the template of a requestID the service composed ({call} is the requestID of the call it follows), when the record's is not a UUID
	Params     *string `json:"params"`
	Response   *string `json:"response"`
	Resources  *string `json:"resources,omitempty"`
	Error      string  `json:"error,omitempty"`
	Message    string  `json:"message,omitempty"`
	Region     string  `json:"region,omitempty"` // {regionN} when it is logged in another region than the run's own
	Pause      int     `json:"pause,omitempty"`  // seconds after the previous record
	Count      int     `json:"count"`            // times in a row it repeated
	Keys       int     `json:"keys"`

	role    string // the role of the account that made it, as captured (placeServices keys it)
	session string // the session of the role for this record, as placed
	scope   string // the EC2 instance or ECS task whose role made it, as captured (its id)
}

// specService is an AWS service that acts in the account through a role: its service-linked role, or a role of the
// account that another service assumes (AssumedBy).
type specService struct {
	Role         string `json:"role"`                    // under aws-service-role/<path>/, or the account's own role under role/
	Session      string `json:"session"`                 // the first session met: its session name, {caller-session}, or the placeholder of the name or id the run draws it as
	Path         string `json:"path,omitempty"`          // when the role is not under aws-service-role/<service>: the service's part that acts (mrk.kms.amazonaws.com)
	AssumedBy    string `json:"assumed_by,omitempty"`    // the service that assumes the role to run code of the account's (a rotation function's execution role: lambda.amazonaws.com; the roles ECS assumes for a task: ecs.amazonaws.com)
	Source       string `json:"source,omitempty"`        // the eventSource of the role's records, when the key is not it: a role that stands under another service (an EC2 instance's profile, keyed by EC2, whose agent reads SSM; the roles ECS assumes for a task, keyed by ECS and the role's what, which read SSM)
	InScopeOf    string `json:"in_scope_of,omitempty"`   // the shape of inScopeOf, what the credentials were issued to (an EC2 instance profile, an ECS task)
	RoleDelivery string `json:"role_delivery,omitempty"` // sessionContext.ec2RoleDelivery, how the credentials reached the instance (2.0)
}

// specFunction is a role of the account that another service assumes, from its first record until placeServices:
// its entry (the session bound first), the eventSources of its records, the key the review gives it (a service,
// or a service and the role's what when the service assumes several roles: ECS, for a task), and the scope of
// its records as captured with the instance or the task that is the session left out ("" for a function's
// execution role): a record of the same role whose scope says the same is the same role on another task.
type specFunction struct {
	svc   specService
	srcs  map[string]bool
	key   string
	scope string
}

type apiSpec struct {
	About      string                     `json:"about"`
	Service    string                     `json:"service"`
	Source     string                     `json:"source"`
	Model      string                     `json:"model"`
	Operations map[string]specOp          `json:"operations"`
	Names      map[string]apiSpecName     `json:"names"`
	IDs        map[string]apiSpecID       `json:"ids"`
	Shapes     map[string]json.RawMessage `json:"shapes"`
	Before     []specAfter                `json:"before,omitempty"` // records logged before the first call, in order
	Calls      []specCall                 `json:"calls"`
	Keysets    [][]string                 `json:"keysets"`         // top-level keys of a record, sorted
	Services   map[string]specService     `json:"services"`        // by the service's DNS name
	Users      map[string]specUser        `json:"users,omitempty"` // the IAM users among the callers, by caller
}

var (
	specTS      = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`)
	specTSMilli = regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d+)?$`)
	specDate    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	specDateAny = regexp.MustCompile(`\d{4}-\d{2}-\d{2}`)
	specUUID    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	specUUIDAny = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	// specClock is an ISO 8601 time inside a longer string (the time in a requestID a service composed).
	specClock = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})`)
	// specTypeWord is the type of a resource in an ARN before an opaque id (key/<uuid>, network-interface/eni-…).
	specTypeWord = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	// specB64 is the base64 of a digest with its padding: the SHA-256 fingerprint of a key pair (43 characters
	// and an equals sign) or an MD5 one (22 and two); specB64URL is a long base64url token (the encoded
	// authorization failure message of EC2's denials); specHexPairs is a run of colon-separated hex pairs (the
	// MAC of a network interface, the MD5 fingerprint of a key pair); specOrgID is an organization of AWS
	// Organizations (o- and ten to twelve characters: o-exampleorg1 in the documentation).
	specB64    = regexp.MustCompile(`^(?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{22}==)$`)
	specB64URL = regexp.MustCompile(`[A-Za-z0-9_-]{64,}`)
	// specB64Long is a long run of the standard base64 alphabet, padded or not: a token a service issued (a
	// session stream's cell-number), the public key an instance registers, the key of an encryption context
	// (aws-crypto-public-key); specB64Run is such a run inside a longer string (a URL's query).
	specB64Long  = regexp.MustCompile(`^[A-Za-z0-9+/]{40,}={0,2}$`)
	specB64Run   = regexp.MustCompile(`(?:[A-Za-z0-9+/]|%[0-9A-Fa-f]{2}){40,}={0,2}`) // plain, or percent-encoded in a URL (%2F, %20)
	specB64URL21 = regexp.MustCompile(`[A-Za-z0-9_-]{21}`)                            // a service deployment's id (ECS): twenty-one characters of the base64url alphabet
	specHexPairs = regexp.MustCompile(`^(?:[0-9a-f]{2}:){2,}[0-9a-f]{2}$`)
	specOrgID    = regexp.MustCompile(`^o-[a-z0-9]{10,12}$`)
	// specEpochMS is a time as a JSON number of milliseconds since the epoch (2001 to 2286), under a member that
	// says when (launchTime); specPrivateDNS is the name EC2 gives a private address: ip-a-b-c-d under a domain.
	specIPv4       = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)
	specEpochMS    = regexp.MustCompile(`^1[0-9]{12}$`)
	specTimeKey    = regexp.MustCompile(`(?i)time$`)
	specPrivateDNS = regexp.MustCompile(`^ip-(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})\.`)
	// specARNID is an ARN inside a requestID a service composed: its resource ends before a colon (the time of a
	// deletion follows one) and a hyphenated word (the state of a replication) is part of it.
	specARNID = regexp.MustCompile(`arn:[A-Za-z0-9-]*:[A-Za-z0-9-]*:[A-Za-z0-9-]*:[A-Za-z0-9-]*:[^\s'"),;:]*`)
	// specBraced is a placeholder as the builders write them ({r1}, {account}): protected again after a template
	// was placed inside a string that is still read word by word.
	specBraced = regexp.MustCompile(`\{[^}]*\}`)
	// specSecretSuffix splits the name AWS gives a secret in its ARN: the name asked for, a hyphen and six characters.
	specSecretSuffix = regexp.MustCompile(`^(.+)-[A-Za-z0-9]{6}$`)
	specAcct         = regexp.MustCompile(`^[0-9]{12}$`)
	specAny12        = regexp.MustCompile(`[0-9]{12}`)
	specHexRun       = regexp.MustCompile(`^[0-9a-f]{12,}$`)
	specBase32       = regexp.MustCompile(`^[A-Z2-7]{16,}$`)
	specIAMID        = regexp.MustCompile(`\b(?:ABPA|ACCA|AGPA|AIDA|AIPA|AKIA|ANPA|ANVA|APKA|AROA|ASCA|VAHK)[A-Z0-9]{12,}\b`)
	specUpper4       = regexp.MustCompile(`^[A-Z]{4}$`)
	specLower        = regexp.MustCompile(`^[a-z0-9]{12,}$`)
	specDigits       = regexp.MustCompile(`^[0-9]{10,}$`)
	specDigitsAll    = regexp.MustCompile(`^[0-9]+$`) // a revision or a counter at the end of an ARN's resource
	specPrefix       = regexp.MustCompile(`^[A-Za-z]{1,12}(-[A-Za-z]{1,12}){0,2}$`)
	specPrefixed     = regexp.MustCompile(`[A-Za-z]{1,12}(-[A-Za-z]{1,12}){0,2}-[0-9A-Za-z]{12,}`)
	specPrefixedUUID = regexp.MustCompile(`[A-Za-z]{1,32}(-[A-Za-z]{1,32}){0,2}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`) // a UUID behind the text that names it
	// specARNPath is an ARN type whose resource is a path, the name of the resource as it is asked for.
	specARNPath = map[string]bool{"parameter": true}
	specWord    = regexp.MustCompile(`\x00\{[^}]*\}\x00|[A-Za-z0-9]+`)
	specARN     = regexp.MustCompile(`arn:[A-Za-z0-9-]*:[A-Za-z0-9-]*:[A-Za-z0-9-]*:[A-Za-z0-9-]*:[^\s'"),;]*`)
	specNameKey = regexp.MustCompile(`(Identifier|[nN]ame)$`)
	specFreeKey = regexp.MustCompile(`(?i)(description|comment|tag|value|key)$`)
	specSizeKey = regexp.MustCompile(`(?i)(size|count|limit|bytes|iops|throughput|memory|max|min|quota|capacity|port|records|version)`)
	specNumber  = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,6})?$`)
	specVersion = regexp.MustCompile(`^\d+(\.\d+){1,3}$`)
	// specStructural are the tokens an ARN or a DNS name is built from, besides the service's own names. Any
	// other token of such a string is unresolved until it is reviewed as a literal.
	specStructural = map[string]bool{
		"arn": true, "aws": true, "amazonaws": true, "com": true, "cn": true, "gov": true, "aws-us-gov": true,
		"iam": true, "sts": true, "kms": true, "s3": true, "ec2": true, "lambda": true, "logs": true, "sns": true,
		"sqs": true, "ssm": true, "cloudtrail": true, "monitoring": true, "ecr": true, "ecs": true, "eks": true,
		"events": true, "config": true, "servicequotas": true, "secretsmanager": true, "dynamodb": true,
		"route53": true, "organizations": true, "signin": true, "sso": true, "identitycenter": true, "states": true,
		"elasticloadbalancing": true, "bedrock": true, "guardduty": true, "securityhub": true, "accessanalyzer": true,
		"cloudformation": true, "ec2-instance-connect": true, "vpc": true, "root": true, "aws-service-role": true,
		"alias": true, "mrk": true, "instance": true,
	}
	// specHidden is the value CloudTrail writes for a member the service does not log.
	specHidden = "HIDDEN_DUE_TO_SECURITY_REASONS"
	// specMarker is the harness's mark on everything of its own in a capture (tags, descriptions, roles): the
	// review places it, and the spec never keeps it.
	specMarker = "ctcov"
	// specCallers maps the harness's name of a caller to the spec's: the job's own session, a role without
	// permissions, or an IAM user (see specUsers). The job's own session from another region (admin-w2) is the
	// job's own session too (see specCaller). Any other label is unplaced.
	specCallers = map[string]string{"admin": "ci", "denied": "restricted", "actor": "user"}
	// specRegion is an AWS Region code, as a record's awsRegion and an ARN name it.
	specRegion      = regexp.MustCompile(`^(af|ap|ca|cn|eu|il|me|mx|sa|us)(-(gov|iso[a-z]))?-[a-z]+-[1-9]$`)
	specRoleCallers = map[string]bool{"ci": true, "restricted": true}
	specDNSName     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	specAboutText   = "API run spec: the calls of one coverage run of a test account, in order, with the shape of each call's CloudTrail record. Derived data built by corpus-tools api-spec; see corpus/SOURCES.md."
)

type apiSpecBuilder struct {
	service, source, region, account string
	review                           APISpecReview
	model                            *apiSpecModel
	regions                          map[string]string // another region of the capture -> {regionN}
	literals, enum, numbers          map[string]bool
	structural, types, typeWords     map[string]bool
	ops                              map[string]specOp // the operations the capture called (operations.csv)
	accounts                         map[string]string // another 12-digit account of the capture -> {accountN}
	names                            map[string]string // captured name -> binding
	nameInfo                         map[string]apiSpecName
	nameBound, nameOrder             []string          // captured names in binding order, and longest first
	ids                              map[string]string // captured id -> binding
	idPat                            map[string]apiSpecID
	idKey                            map[string]string
	idOrder                          []string
	shapes                           map[string]string // shape JSON -> id
	freeText, messages               map[string]bool
	messageOrder                     []string
	keysets                          map[string]int // sorted keys -> index
	keysetList                       [][]string
	services                         map[string]specService
	functions                        map[string]*specFunction   // the roles another service assumes, by the role's name until placeServices
	before                           []specAfter                // the records logged before the first call
	callerSessions                   map[string]bool            // the session names of the callers (never placed, never kept)
	scopeRole                        map[string]string          // the id of an EC2 instance or an ECS task -> the role its credentials were issued to
	scopeIP                          map[string]string          // the address an instance's or a task's records come from -> its id
	users                            map[string]specUser        // the IAM users among the callers, by caller
	principals                       map[string]string          // session issuer of the capture's callers -> ci or restricted
	callerARNs                       map[string]bool            // the assumed-role ARNs of the capture's callers: a record that names one (createdBy) names the caller
	unresolved                       map[string]map[string]bool // value -> keys
	bigNumbers                       map[string]bool
	unlogged                         []string
	named                            map[string]bool // the captured values the review binds as names
	textWords                        map[string]bool // every word of a reviewed replacement: a token template accepts
}

func newAPISpecBuilder(service string) *apiSpecBuilder {
	b := &apiSpecBuilder{
		service:  service,
		literals: map[string]bool{}, enum: map[string]bool{}, numbers: map[string]bool{},
		structural: map[string]bool{}, types: map[string]bool{}, typeWords: map[string]bool{},
		accounts: map[string]string{}, regions: map[string]string{}, names: map[string]string{}, nameInfo: map[string]apiSpecName{},
		ids: map[string]string{}, idPat: map[string]apiSpecID{}, idKey: map[string]string{},
		shapes: map[string]string{}, freeText: map[string]bool{}, messages: map[string]bool{},
		keysets: map[string]int{}, services: map[string]specService{}, users: map[string]specUser{}, principals: map[string]string{},
		callerARNs: map[string]bool{}, functions: map[string]*specFunction{}, callerSessions: map[string]bool{},
		scopeRole: map[string]string{}, scopeIP: map[string]string{},
		unresolved: map[string]map[string]bool{}, bigNumbers: map[string]bool{}, named: map[string]bool{},
		textWords: map[string]bool{},
	}
	for k := range specStructural {
		b.structural[k] = true
	}
	return b
}

// BuildAPISpec derives the API run spec of service from capture, the folder of one coverage run, and botocore,
// the botocore data directory. reviewFile holds the reviewed decisions (it may be missing on a first pass) and
// reportFile receives what the builder saw. out is written only when every string and number of the capture is
// placed and nothing identifying is left in the result.
func (c *Config) BuildAPISpec(capture, botocore, service, reviewFile, reportFile, out string) error {
	c.defaults()
	b := newAPISpecBuilder(service)
	if reviewFile != "" {
		raw, err := os.ReadFile(reviewFile)
		if err != nil {
			return fmt.Errorf("review file: %w", err)
		}
		if err := json.Unmarshal(raw, &b.review); err != nil {
			return fmt.Errorf("review file: %w", err)
		}
	}
	for _, l := range b.review.Literals {
		b.literals[l] = true
	}
	for _, n := range b.review.Numbers {
		b.numbers[n] = true
	}
	for v := range b.review.Names {
		b.named[v] = true
	}
	for _, r := range b.review.Text {
		for _, loc := range specWord.FindAllStringIndex(r, -1) {
			w := r[loc[0]:loc[1]]
			if p, isID := wholeID(w); isID && p.Kind != "b64" && p.Kind != "lower" && !inB64Run(r, loc[0], loc[1]) {
				continue // an id the replacement names is drawn (see replaceTextIDs), here as there: not a token
			}
			b.textWords[w] = true
		}
	}
	version, err := b.loadModel(botocore)
	if err != nil {
		return err
	}
	calls, err := readSpecCalls(filepath.Join(capture, "raw", "calls.jsonl"))
	if err != nil {
		return err
	}
	match, err := readSpecMatch(filepath.Join(capture, "raw", "calls-vs-cloudtrail.csv"))
	if err != nil {
		return err
	}
	ops, err := readSpecOps(filepath.Join(capture, "operations.csv"))
	if err != nil {
		return err
	}
	b.ops = ops
	records, events, err := b.loadRecords(filepath.Join(capture, "cloudtrail"), calls, match)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(c.Log, "api-spec %s: %d calls, %d with a record, %d records, %d operations\n", service, len(calls),
		len(calls)-len(b.unlogged), len(events), len(ops))
	// The sessions of the callers, from their own calls' records: a service's role may act in a session named after
	// the caller's own (see placeService), and a service may draw a session's id after it (see replaceCallerSessions).
	for _, rec := range records {
		if rec != nil {
			b.noteSession(sub(rec, "userIdentity"))
		}
	}
	// Names are numbered as the calls first use them; a name seen only in a record between two calls comes last.
	for _, e := range events {
		if e.call < 0 {
			records = append(records, e.rec)
		}
	}
	// The assumed-role ARNs of the callers: one names a session, not a resource, so a record that names it (a
	// launch template's createdBy) names the caller, and no name is bound of its session. A user's ARN names the
	// user, a resource like another.
	for _, rec := range records {
		if rec == nil {
			continue
		}
		if arn := str(sub(rec, "userIdentity")["arn"]); strings.Contains(arn, ":assumed-role/") {
			b.callerARNs[arn] = true
		}
	}
	b.collectNames(records)
	specCalls := b.buildCalls(events, calls)
	for _, sc := range specCalls {
		if _, ok := ops[sc.Op]; !ok {
			b.fail(sc.Op, "operations.csv")
		}
	}
	if reportFile != "" {
		raw, err := json.MarshalIndent(b.report(), "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(reportFile, append(raw, '\n'), 0o644); err != nil {
			return err
		}
	}
	if len(b.unresolved) > 0 || len(b.bigNumbers) > 0 {
		return fmt.Errorf("%d strings and %d numbers of %s are not placed; see the report %s",
			len(b.unresolved), len(b.bigNumbers), capture, reportFile)
	}
	shapes := make(map[string]json.RawMessage, len(b.shapes))
	for raw, id := range b.shapes {
		shapes[id] = json.RawMessage(raw)
	}
	names := make(map[string]apiSpecName, len(b.names))
	for _, v := range b.nameBound {
		names[b.names[v]] = b.nameInfo[b.names[v]]
	}
	ids := make(map[string]apiSpecID, len(b.ids))
	for _, v := range b.idOrder {
		ids[b.ids[v]] = b.idPat[v]
	}
	services := make(map[string]specService, len(b.services))
	for k, v := range b.services {
		services[k] = v
	}
	users := make(map[string]specUser, len(b.users))
	for k, v := range b.users {
		users[k] = v
	}
	spec := apiSpec{
		About: specAboutText, Service: service, Source: b.source, Model: service + "/" + version,
		Operations: ops, Names: names, IDs: ids, Shapes: shapes, Before: b.before, Calls: specCalls,
		Keysets: b.keysetList, Services: services, Users: users,
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	if err := b.leak(string(raw)); err != nil {
		return err
	}
	// The file must load the way the source loads it: a replacement that names a placeholder nothing bound
	// fails here, before the file is written.
	if _, err := apispec.Parse(raw); err != nil {
		return fmt.Errorf("the spec does not load: %w", err)
	}
	return os.WriteFile(out, append(raw, '\n'), 0o644)
}

// apiSpecModel is what the builder keeps of the botocore model: the enum values, and the shape tree of every
// operation's input and output, to tell the entries of a map from the members of a structure (the label of an
// encryption context is a value of the capture, a member name is not).
type apiSpecModel struct {
	Metadata struct {
		EndpointPrefix string `json:"endpointPrefix"`
		SigningName    string `json:"signingName"`
	} `json:"metadata"`
	Operations map[string]struct {
		Input struct {
			Shape string `json:"shape"`
		} `json:"input"`
		Output struct {
			Shape string `json:"shape"`
		} `json:"output"`
	} `json:"operations"`
	Shapes map[string]apiSpecShape `json:"shapes"`
}

// apiSpecShape is one shape of the model.
type apiSpecShape struct {
	Type    string `json:"type"`
	Enum    []any  `json:"enum"`
	Members map[string]struct {
		Shape string `json:"shape"`
	} `json:"members"`
	Key struct {
		Shape string `json:"shape"`
	} `json:"key"`
	Value struct {
		Shape string `json:"shape"`
	} `json:"value"`
}

// cursor is the shape a block of a record of op is logged after: requestParameters follows the operation's
// input and responseElements its output; resources, serviceEventDetails and additionalEventData follow nothing
// the model knows.
func (m *apiSpecModel) cursor(op, block string) string {
	if m == nil {
		return ""
	}
	o, ok := m.Operations[op]
	if !ok {
		return ""
	}
	switch block {
	case "requestParameters":
		return o.Input.Shape
	case "responseElements":
		return o.Output.Shape
	}
	return ""
}

// isMap says whether the shape cur is a map, whose keys are values.
func (m *apiSpecModel) isMap(cur string) bool {
	s, ok := m.shape(cur)
	return ok && s.Type == "map"
}

// member is the shape under the member k of the structure cur, as CloudTrail logs it (aWSAccountId stands for
// AWSAccountId); ok is false when the model has no such member.
func (m *apiSpecModel) member(cur, k string) (string, bool) {
	s, ok := m.shape(cur)
	if !ok || s.Type != "structure" {
		return "", false
	}
	if mm, ok := s.Members[k]; ok {
		return mm.Shape, true
	}
	for name, mm := range s.Members {
		if strings.EqualFold(name, k) {
			return mm.Shape, true
		}
	}
	return "", false
}

// entry is the shape of an entry of the list or map cur, nothing when cur is neither.
func (m *apiSpecModel) entry(cur string) string {
	s, ok := m.shape(cur)
	if !ok || (s.Type != "list" && s.Type != "map") {
		return ""
	}
	return s.Value.Shape
}

func (m *apiSpecModel) shape(cur string) (apiSpecShape, bool) {
	if m == nil || cur == "" {
		return apiSpecShape{}, false
	}
	s, ok := m.Shapes[cur]
	return s, ok
}

// loadModel reads the newest botocore model of the service: its version, its enum values and the names of its
// endpoints.
func (b *apiSpecBuilder) loadModel(dir string) (string, error) {
	versions, err := os.ReadDir(filepath.Join(dir, b.service))
	if err != nil {
		return "", fmt.Errorf("botocore data: %w", err)
	}
	var latest string
	for _, v := range versions {
		if v.IsDir() && v.Name() > latest {
			latest = v.Name()
		}
	}
	if latest == "" {
		return "", fmt.Errorf("botocore data: no %s model under %s", b.service, dir)
	}
	f, err := os.Open(filepath.Join(dir, b.service, latest, "service-2.json.gz"))
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	var model apiSpecModel
	if err := json.NewDecoder(zr).Decode(&model); err != nil {
		return "", err
	}
	b.model = &model
	for _, s := range model.Shapes {
		for _, e := range s.Enum {
			if v, ok := e.(string); ok && v != "" {
				b.enum[v] = true
			}
		}
	}
	for _, n := range []string{model.Metadata.EndpointPrefix, model.Metadata.SigningName} {
		if n != "" {
			b.structural[n] = true
		}
	}
	return latest, nil
}

type specRawCall struct {
	Op      string `json:"op"`
	Variant string `json:"variant"`
	Who     string `json:"who"`
	Region  string `json:"region"`
	Outcome string `json:"outcome"`
	Request string `json:"request_id"`
}

func readSpecCalls(path string) ([]specRawCall, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []specRawCall
	dec := json.NewDecoder(f)
	for {
		var c specRawCall
		if err := dec.Decode(&c); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no calls", path)
	}
	return out, nil
}

type specMatch struct {
	Logged   string
	EventIDs string
}

// readSpecMatch is what raw/calls-vs-cloudtrail.csv states per call: whether CloudTrail logged it and the ids
// of its records. The captures before RDS have no such file (nil, no error): their calls.jsonl names the
// request id of each call, and the record with that requestID is the call's own (see loadRecords).
func readSpecMatch(path string) (map[string]specMatch, error) {
	rows, err := readSpecCSV(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]specMatch{}
	for _, r := range rows {
		if r["request_id"] != "" {
			out[r["request_id"]] = specMatch{Logged: r["logged"], EventIDs: r["event_ids"]}
		}
	}
	return out, nil
}

func readSpecOps(path string) (map[string]specOp, error) {
	rows, err := readSpecCSV(path)
	if err != nil {
		return nil, err
	}
	out := map[string]specOp{}
	// The columns say yes, partial (at times with a note) or no; the earlier captures capitalise True and
	// count the calls after yes.
	for _, r := range rows {
		if !strings.HasPrefix(r["called"], "yes") {
			continue
		}
		o := out[r["operation"]]
		if o.Logged == "" {
			o.Logged = "no"
		}
		if strings.EqualFold(r["read_only"], "true") {
			o.ReadOnly = true
		}
		logged := r["cloudtrail_logged"]
		switch {
		case strings.HasPrefix(logged, "yes") && o.Logged == "no":
			o.Logged = "yes"
		case strings.HasPrefix(logged, "partial") && o.Logged == "no":
			o.Logged = "partial"
		case !strings.HasPrefix(logged, "yes") && o.Logged == "yes":
			o.Logged = "partial"
		}
		out[r["operation"]] = o
	}
	return out, nil
}

func readSpecCSV(path string) ([]map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	head, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var out []map[string]string
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		m := map[string]string{}
		for i, h := range head {
			if i < len(rec) {
				m[h] = rec[i]
			}
		}
		out = append(out, m)
	}
	return out, nil
}

// specEvent is one record of the capture in time order: the record of call (negative for a record no call of
// calls.jsonl lists). order is the call it sorts after: its own for a call's record, the call whose csv row
// lists it for one that follows a call (the children of a batch call), the count of the calls for any other.
type specEvent struct {
	rec     map[string]any
	call    int
	follows int // the call a record follows by name: a child of the call its csv row lists, or a record carrying the call's requestID
	order   int
	at      float64
}

// loadRecords reads every record of the capture in time order. out[i] is the record of call i (nil where none);
// events is every record in time order, so the ones between two calls are read after the first of them.
func (b *apiSpecBuilder) loadRecords(dir string, calls []specRawCall, match map[string]specMatch) ([]map[string]any, []specEvent, error) {
	// The records are files named after the event: <eventName>-<eventID>.json.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	files := make(map[string]string, len(entries))
	for _, e := range entries {
		n := strings.TrimSuffix(e.Name(), ".json")
		if len(n) > 36 && n[len(n)-37] == '-' {
			files[n[len(n)-36:]] = filepath.Join(dir, e.Name())
		}
	}
	// Every record in time order (same second: by event id), whatever order the files were read in.
	type loaded struct {
		id  string
		at  float64
		rec map[string]any
	}
	var all []loaded
	for id, path := range files {
		rec, err := readSpecRecord(path)
		if err != nil {
			return nil, nil, err
		}
		at, err := time.Parse(time.RFC3339, str(rec["eventTime"]))
		if err != nil {
			return nil, nil, fmt.Errorf("%s: eventTime: %w", path, err)
		}
		all = append(all, loaded{id, float64(at.UnixMilli()) / 1000, rec})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].at != all[j].at {
			return all[i].at < all[j].at
		}
		return all[i].id < all[j].id
	})
	// The call's own record, when the capture does not say which it is: the earliest with its requestID that
	// names the call's operation in the call's region (a multi-region key's replica is created under the
	// caller's request id, in another region, as another operation); the other records with that requestID
	// follow the call.
	byRequest := map[string][]loaded{}
	for _, r := range all {
		if rid := str(r.rec["requestID"]); rid != "" {
			byRequest[rid] = append(byRequest[rid], r)
		}
	}
	ownRecord := func(c specRawCall) string {
		own, best := "", -1
		for _, r := range byRequest[c.Request] {
			score := 0
			if str(r.rec["eventName"]) == c.Op {
				score += 2
			}
			if str(r.rec["awsRegion"]) == c.Region {
				score++
			}
			if score > best {
				own, best = r.id, score
			}
		}
		return own
	}
	if match == nil { // a capture without calls-vs-cloudtrail.csv
		match = map[string]specMatch{}
		for _, c := range calls {
			if own := ownRecord(c); own != "" {
				match[c.Request] = specMatch{Logged: "yes", EventIDs: own}
			}
		}
	}
	// A call's own record is the one the csv names that scores best (the call's operation in its region); the
	// other held records its row lists follow it before any later call of the same second (the children of a
	// batch call, which carry its requestID). A call the csv says was logged naming no held record gets its
	// own record found by its requestID, as without the csv.
	held := make(map[string]loaded, len(all))
	for _, r := range all {
		held[r.id] = r
	}
	owner := map[string]int{}   // event id -> the call whose own record it is
	follows := map[string]int{} // event id -> the call a record follows, as its csv row says
	byCall := map[string]int{}  // the requestID of a logged call -> the call: a record carrying it follows the call
	out := make([]map[string]any, len(calls))
	for i, c := range calls {
		m, ok := match[c.Request]
		if !ok || m.Logged != "yes" || m.EventIDs == "" {
			b.unlogged = append(b.unlogged, fmt.Sprintf("%s %s %s %s", c.Op, c.Variant, c.Who, c.Outcome))
			continue
		}
		byCall[c.Request] = i
		own, best := "", -1
		for _, id := range specIDs(m.EventIDs) {
			r, ok := held[id]
			if !ok {
				continue
			}
			score := 0
			if str(r.rec["eventName"]) == c.Op {
				score += 2
			}
			if str(r.rec["awsRegion"]) == c.Region {
				score++
			}
			if score > best {
				own, best = id, score
			}
			follows[id] = i
		}
		if own == "" {
			own = ownRecord(c)
		}
		if own != "" {
			owner[own] = i
			delete(follows, own)
		}
	}
	events := make([]specEvent, len(all))
	for i, r := range all {
		events[i] = specEvent{rec: r.rec, call: -1, follows: -1, order: len(calls), at: r.at}
		if c, ok := owner[r.id]; ok {
			events[i].call, events[i].order = c, c
			out[c] = r.rec
		} else if c, ok := follows[r.id]; ok {
			events[i].order, events[i].follows = c, c
		} else if c, ok := byCall[str(r.rec["requestID"])]; ok {
			// A record no row lists that carries a call's requestID follows that call, not the one whose record
			// comes before it in time: EC2 has KMS describe the EBS key under the caller's request id.
			events[i].order, events[i].follows = c, c
		}
		if b.source == "" && r.rec["eventSource"] == b.service+".amazonaws.com" { // the service's own first record: a capture may begin with another service's (ECS's with EC2's network)
			b.source, _ = r.rec["eventSource"].(string)
			b.region, _ = r.rec["awsRegion"].(string)
			b.account, _ = r.rec["recipientAccountId"].(string)
		}
	}
	if b.source == "" && len(all) > 0 { // no record of the service itself: the first one's, and the check below says so
		b.source, _ = all[0].rec["eventSource"].(string)
		b.region, _ = all[0].rec["awsRegion"].(string)
		b.account, _ = all[0].rec["recipientAccountId"].(string)
	}
	if b.source == "" || b.region == "" || !specAcct.MatchString(b.account) {
		return nil, nil, fmt.Errorf("%s: no record names the service, the region and the account", dir)
	}
	// Same second: a call's own record comes before the records its csv row lists, two calls keep the order of
	// calls.jsonl, and a record no row lists (the service acting on its own meanwhile) goes by event id after
	// the last call of the second: two builds of one capture give the same spec whatever order the records were
	// read in.
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		if events[i].order != events[j].order {
			return events[i].order < events[j].order
		}
		if (events[i].call >= 0) != (events[j].call >= 0) {
			return events[i].call >= 0
		}
		return str(events[i].rec["eventID"]) < str(events[j].rec["eventID"])
	})
	return out, events, nil
}

// specIDs are the event ids a csv row lists for a call: one, or more apart (the children of a batch call).
func specIDs(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '|' || r == ';' || r == ' ' || r == '\t' })
}

// specPause is the seconds between two records as the spec keeps them: nothing under ten seconds, steps of ten
// seconds, at most half an hour.
func specPause(seconds float64) int {
	if seconds < 10 {
		return 0
	}
	return int(min(1800, math.Round(seconds/10)*10))
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func sub(m map[string]any, key string) map[string]any {
	s, _ := m[key].(map[string]any)
	return s
}

// specCaller is the spec's caller of a harness label: the job's own session (from the region of the run or from
// another one, as admin-w2), a role without permissions, or an IAM user. Any other label is unplaced.
func specCaller(who string) string {
	if c, ok := specCallers[who]; ok {
		return c
	}
	if strings.HasPrefix(who, "admin-") {
		return "ci"
	}
	return ""
}

// regionRef is the placeholder of a region of the capture: {region} for the capture's own, {region2}, ... for
// another one, numbered as the build first meets them (a multi-region key's replica region).
func (b *apiSpecBuilder) regionRef(v string) string {
	if v == b.region {
		return "{region}"
	}
	if r, ok := b.regions[v]; ok {
		return r
	}
	r := fmt.Sprintf("{region%d}", 2+len(b.regions))
	b.regions[v] = r
	return r
}

// replaceRegions swaps every region of the capture met so far in s for its placeholder, the longest first.
func (b *apiSpecBuilder) replaceRegions(s string) string {
	rs := append([]string{b.region}, slices.Sorted(maps.Keys(b.regions))...)
	slices.SortFunc(rs, func(a, c string) int { return len(c) - len(a) })
	for _, r := range rs {
		if r != "" {
			s = replaceBound(s, r, "\x00"+b.regionRef(r)+"\x00")
		}
	}
	return s
}

// stepRegion is the placeholder of the region a record is logged in, when it is not the capture's own.
func (b *apiSpecBuilder) stepRegion(rec map[string]any) string {
	reg := str(rec["awsRegion"])
	if reg == b.region {
		return ""
	}
	if !specRegion.MatchString(reg) {
		b.fail(reg, "awsRegion")
		return ""
	}
	return b.regionRef(reg)
}

// specPrincipal is who a record says made the call: the role behind an AssumedRole session, else the principalId.
func specPrincipal(rec map[string]any) string {
	ident := sub(rec, "userIdentity")
	if issuer := sub(sub(ident, "sessionContext"), "sessionIssuer"); issuer != nil {
		return str(issuer["principalId"])
	}
	return str(ident["principalId"])
}

// keyset is the index of the record's top-level keys among the spec's keysets.
func (b *apiSpecBuilder) keyset(rec map[string]any) int {
	keys := make([]string, 0, len(rec))
	for k := range rec {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	joined := strings.Join(keys, "\x1f")
	if i, ok := b.keysets[joined]; ok {
		return i
	}
	i := len(b.keysetList)
	b.keysets[joined] = i
	b.keysetList = append(b.keysetList, keys)
	return i
}

func readSpecRecord(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rec map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&rec); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return rec, nil
}

// collectNames binds every name a person chose: the value of a member that ends in Identifier or Name, the
// resource of an ARN, and the values the review names. Public constants, ids, times, the account and the region
// are not names.
func (b *apiSpecBuilder) collectNames(records []map[string]any) {
	blocks := []string{"requestParameters", "responseElements", "resources"} // a record's resources name the resource as its response does
	var arns []string
	tails := map[string]bool{} // the resource of every ARN: a name asked for with a leading slash stands here without it
	for _, rec := range records {
		for _, block := range append(slices.Clone(blocks), "errorMessage") { // a message names resources too, for the types and the tails only
			walkLeaves(rec[block], func(_ string, s string) {
				switch {
				case strings.HasPrefix(s, "arn:"):
					arns = append(arns, s)
					if t, _, ok := specARNResource(s); ok && t != "" {
						tails[t] = true
					}
				case specAcct.MatchString(s) && s != b.account:
					if _, ok := b.accounts[s]; !ok {
						b.accounts[s] = fmt.Sprintf("{account%d}", 2+len(b.accounts))
					}
				}
			})
		}
	}
	// A flat ARN that is only a type (arn:aws:rds:us-east-1:A:db) names no resource.
	for _, a := range arns {
		if _, typ, _ := specARNTail(a); typ != "" && !strings.ContainsAny(typ, "/:") {
			b.types[typ] = true
			for _, w := range strings.Split(typ, "-") {
				b.typeWords[w] = true
			}
		}
	}
	var order []string
	seen := map[string]bool{}
	info := map[string]apiSpecName{}
	for _, rec := range records {
		for _, block := range blocks {
			walkLeaves(rec[block], func(key, s string) {
				var v, typ string
				switch {
				case strings.HasPrefix(s, "arn:"):
					t, ty, ok := specARNResource(s)
					if !ok || (ty == "" && b.types[t]) || b.callerARNs[s] {
						return
					}
					v, typ = t, ty
					if block == "resources" && seen[v] {
						return // the record's resources add a name the request or the response did not; they do not re-read one
					}
				case specNameKey.MatchString(key):
					v = s
					if rest, slash := strings.CutPrefix(s, "/"); slash && tails[rest] { // a parameter's name: /path as asked for, parameter/path in its ARN: one name
						v = rest
					}
					if !b.isLiteral(v) { // a public path kept as it is (/aws/service/…) is not cut at its first word
						for head, rest, slash := strings.Cut(v, "/"); slash && b.structural[head]; head, rest, slash = strings.Cut(v, "/") {
							v = rest // alias/<name>, alias/aws/<name>: the path is structure, the tail is the name
						}
					}
				case b.named[s]:
					v = s
				default:
					return
				}
				if !seen[v] {
					seen[v] = true
					order = append(order, v)
				}
				i := info[v]
				if i.Key == "" {
					i.Key = key
				}
				if i.Type == "" {
					i.Type = typ
				}
				info[v] = i
			})
		}
	}
	for _, v := range order {
		if b.skipName(v) {
			continue
		}
		b.bindName(v, info[v])
	}
}

// bindName binds the captured value v as the next name and returns its placeholder. A name that is a DNS name
// keeps its parent domain, whose labels must be public constants; the review may say what the name is; a secret's
// name in its ARN (the name asked for and six characters) extends the name asked for. A name first met while the
// records are placed (one a message names) is bound then, after the ones the calls use.
func (b *apiSpecBuilder) bindName(v string, i apiSpecName) string {
	if id, ok := b.names[v]; ok {
		return id
	}
	if i.What == "" {
		i.What = b.review.Names[v]
	}
	if i.Of == "" && i.Type == "secret" {
		// Secrets Manager names a secret in its ARN: the name asked for, a hyphen and six characters.
		if head := specSecretSuffix.FindStringSubmatch(v); head != nil {
			if ph, bound := b.names[head[1]]; bound {
				i.Of = ph
			}
		}
	}
	if m := specPrivateDNS.FindStringSubmatch(v); m != nil && b.named[strings.Join(m[1:], ".")] {
		// EC2 names a private address in a DNS name, ip-a-b-c-d. The address is a name of the run too (the review
		// says so), bound here when the DNS name is met first.
		addr := strings.Join(m[1:], ".")
		i.Of = b.bindName(addr, apiSpecName{Key: "privateIpAddress", What: b.review.Names[addr]})
	}
	if d := specDomain(v); d != "" && !specIPv4.MatchString(v) { // an address is shaped like a DNS name and is none
		for _, label := range strings.Split(d, ".") {
			if !b.isLiteral(label) && !b.structural[label] {
				b.fail(d, "name domain")
			}
		}
		i.Domain = d
	}
	i.Hierarchical = strings.HasPrefix(v, "/") // met as it was asked for, slash and all: a hierarchical name (an SSM parameter's); met in its ARN, the shapes carry the slash
	id := fmt.Sprintf("{r%d}", len(b.names)+1)
	b.names[v] = id
	b.nameInfo[id] = i
	b.nameBound = append(b.nameBound, v)
	b.nameOrder = append(b.nameOrder, v)
	sort.SliceStable(b.nameOrder, func(i, j int) bool {
		if len(b.nameOrder[i]) != len(b.nameOrder[j]) {
			return len(b.nameOrder[i]) > len(b.nameOrder[j])
		}
		return b.nameOrder[i] < b.nameOrder[j]
	})
	return id
}

// specDomain is the parent of a name that is a DNS name (example.com for login.example.com), else nothing.
func specDomain(v string) string {
	if i := strings.IndexByte(v, '.'); i > 0 && specDNSName.MatchString(v) {
		return v[i+1:]
	}
	return ""
}

// specARNResource is specARNTail as a name is read: a resource that is a path (an SSM parameter:
// parameter/<path>, the parameter's name without its leading slash) names the whole path.
func specARNResource(arn string) (tail, typ string, ok bool) {
	tail, typ, ok = specARNTail(arn)
	if ok && specARNPath[typ] {
		tail = strings.TrimPrefix(strings.SplitN(arn, ":", 6)[5], typ+"/")
	}
	return tail, typ, ok
}

// specARNTail is the resource of an ARN and its type: role and name of arn:aws:iam::A:role/name, db and name of
// arn:aws:rds:R:A:db:name.
func specARNTail(arn string) (tail, typ string, ok bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || strings.Contains(parts[5], "*") {
		return "", "", false
	}
	rest := parts[5]
	typ, tail = "", rest
	if i := strings.LastIndexAny(rest, "/:"); i >= 0 {
		typ, tail = rest[:i], rest[i+1:]
	}
	if specDigitsAll.MatchString(tail) { // a revision (a task definition's family:1) or a counter (a made-up daemon deployment's /0) is no name: the name is before it, and the number stays
		if i := strings.LastIndexAny(typ, "/:"); i >= 0 {
			tail, typ = typ[i+1:], typ[:i]
		}
	}
	if j := strings.IndexAny(typ, "/:"); j >= 0 {
		typ = typ[:j]
	}
	return tail, typ, tail != "" && !strings.Contains(tail, "*")
}

func (b *apiSpecBuilder) skipName(v string) bool {
	if b.named[v] {
		return false
	}
	_, text := b.review.Text[v]
	_, az := b.az(v)
	if v == "" || text || az || b.isLiteral(v) || v == b.account || v == b.region || specRegion.MatchString(v) || specTS.MatchString(v) || specDate.MatchString(v) {
		return true
	}
	_, isID := wholeID(v)
	return isID
}

func (b *apiSpecBuilder) isLiteral(v string) bool {
	return v == specHidden || specVersion.MatchString(v) || b.literals[v] || b.enum[v]
}

// buildCalls turns the records of the capture, in time order, into the spec: each logged call with the records
// that follow it before the next call. A record that follows a call by name (a child of the call, or one carrying
// its requestID) goes to that call although other calls' records come before it in time: EC2 deletes the
// instance's network interface fifteen seconds after the TerminateInstances call, under its request id. The
// job's own AssumeRole into the role without permissions is left out: the engine logs that one where the run
// first needs the role.
func (b *apiSpecBuilder) buildCalls(events []specEvent, calls []specRawCall) []specCall {
	out := make([]specCall, 0, len(calls))
	pos := map[int]int{} // a call -> its place in out
	var last float64
	denied := ""               // the role the run assumes for the calls it expects to be refused
	for _, e := range events { // the callers are known before their records are placed: the harness's own calls come before the run's first
		if e.call < 0 {
			continue
		}
		if who := specCaller(calls[e.call].Who); who != "" {
			b.principals[specPrincipal(e.rec)] = who
		}
		if denied == "" && specCaller(calls[e.call].Who) == "restricted" {
			denied = str(sub(sub(sub(e.rec, "userIdentity"), "sessionContext"), "sessionIssuer")["arn"])
		}
	}
	for _, e := range events {
		if e.call < 0 {
			if denied != "" && str(e.rec["eventName"]) == "AssumeRole" && str(e.rec["eventSource"]) == "sts.amazonaws.com" &&
				str(sub(e.rec, "requestParameters")["roleArn"]) == denied && b.principals[specPrincipal(e.rec)] != "" {
				continue // the job's own AssumeRole into the role without permissions: the engine logs it itself
			}
			if len(out) == 0 {
				b.after(nil, e, last, &b.before) // before the first call: the managed instance's registration and pings
				last = e.at
				continue
			}
			to := &out[len(out)-1]
			if p, ok := pos[e.follows]; ok {
				to = &out[p]
			}
			b.after(to, e, last, &to.After)
			last = e.at
			continue
		}
		rec := e.rec
		sc := specCall{Op: calls[e.call].Op, Caller: specCaller(calls[e.call].Who), Keys: b.keyset(rec), Region: b.stepRegion(rec)}
		sc.requestID = str(rec["requestID"])
		sc.RequestID = b.requestID(rec, "")
		if last > 0 {
			sc.Pause = specPause(e.at - last)
		}
		if sc.Caller == "" {
			b.fail(calls[e.call].Who, "who")
			sc.Caller = calls[e.call].Who
		}
		if !specRoleCallers[sc.Caller] {
			b.placeUser(sc.Caller, sub(rec, "userIdentity"))
		}
		if er, _ := rec["errorCode"].((string)); er != "" {
			sc.Error, sc.Outcome = er, "error"
			if er == "AccessDenied" || er == "Client.UnauthorizedOperation" { // IAM's denial, EC2's own
				sc.Outcome = "denied"
			}
		}
		sc.Params, sc.Response, sc.Resources = b.shapeRef(rec["requestParameters"], sc.Op, "requestParameters"),
			b.shapeRef(rec["responseElements"], sc.Op, "responseElements"), b.shapeRef(rec["resources"], sc.Op, "resources")
		sc.Message = b.recordMessage(rec, sc.Op)
		sc.Additional = b.shapeRef(rec["additionalEventData"], sc.Op, "additionalEventData")
		if via := str(sub(rec, "userIdentity")["invokedBy"]); via != "" {
			if rec["sourceIPAddress"] != via || rec["userAgent"] != via {
				b.fail(via, "invokedBy")
			}
			sc.Via = via
		}
		b.principals[specPrincipal(rec)] = sc.Caller
		pos[e.call] = len(out)
		out = append(out, sc)
		last = e.at
	}
	b.placeServices(out)
	return out
}

// placeUser records the IAM user behind a caller label: the placeholders of its name and of the ids of the user
// and of its key, bound the way the records bind them, so a call the user makes carries the id CreateUser
// returned. One label, one user.
func (b *apiSpecBuilder) placeUser(caller string, ident map[string]any) {
	arn := str(ident["arn"])
	u := specUser{}
	if name, ok := strings.CutPrefix(arn, "arn:aws:iam::"+b.account+":user/"); ok && name != "" && !strings.Contains(name, "/") {
		if id, bound := b.names[name]; bound {
			u.Name = id
		} else if !b.skipName(name) {
			u.Name = b.bindName(name, apiSpecName{Key: "userName", Type: "user"})
		}
	} else {
		b.fail(arn, "user arn")
	}
	u.ID = b.identityID(str(ident["principalId"]), "principalId")
	u.AccessKey = b.identityID(str(ident["accessKeyId"]), "accessKeyId")
	if str(ident["type"]) != "IAMUser" || str(ident["accountId"]) != b.account || u.Name == "" {
		b.fail(arn, "user identity")
	}
	if old, ok := b.users[caller]; ok && old != u {
		b.fail(arn, "two users behind "+caller)
	}
	b.users[caller] = u
}

// identityID is the placeholder of an id of a caller's identity, which must look the way AWS builds one.
func (b *apiSpecBuilder) identityID(v, key string) string {
	if p, ok := wholeID(v); ok {
		return b.bindID(v, p, key)
	}
	b.fail(v, key)
	return ""
}

// recordMessage is the template of the record's errorMessage, if it has one.
func (b *apiSpecBuilder) recordMessage(rec map[string]any, op string) string {
	msg := str(rec["errorMessage"])
	if msg == "" {
		return ""
	}
	return b.message(msg, str(sub(rec, "userIdentity")["arn"]), op)
}

// after adds to list a record that follows call sc (nil: one logged before the first call): the caller's own
// read (merged with the same read before it), a read by an AWS service through its service-linked role, a change
// the service made through the caller's own session (IAM deleting the role a DeleteServiceLinkedRole asked for),
// a call the caller made itself to another service's API (the key it made for its parameters), a child of the
// call that carries its requestID (the KMS read EC2 makes for the caller, the network interface EC2 deletes after
// an instance), a call a service principal made in its own name (ECS assuming a role before it acts: principal),
// one a service logs as made through it from the caller's own address (IAM creating a service-linked role for
// ECS: source caller), or a record a role of the account made that another service assumes (a function's
// execution role, an instance's profile, a task's roles).
func (b *apiSpecBuilder) after(sc *specCall, e specEvent, last float64, list *[]specAfter) {
	rec := e.rec
	ident := sub(rec, "userIdentity")
	a := specAfter{Op: str(rec["eventName"]), Keys: b.keyset(rec), Count: 1, Region: b.stepRegion(rec)}
	if last > 0 {
		a.Pause = specPause(e.at - last)
	}
	var callID, caller, after string
	if sc != nil {
		callID, caller, after = sc.requestID, sc.Caller, " after "+sc.Op
	}
	a.Error = str(rec["errorCode"])
	a.Params, a.Response, a.Resources = b.shapeRef(rec["requestParameters"], a.Op, "requestParameters"),
		b.shapeRef(rec["responseElements"], a.Op, "responseElements"), b.shapeRef(rec["resources"], a.Op, "resources")
	a.Message = b.recordMessage(rec, a.Op)
	a.Additional = b.shapeRef(rec["additionalEventData"], a.Op, "additionalEventData")
	a.RequestID = b.requestID(rec, callID)
	if _, own := b.ops[a.Op]; !own { // KMS's API that Secrets Manager went to, or the service's own event: no operation of the csv says it
		a.ReadOnly = rec["readOnly"] == true
	}
	a.Endpoint = b.endpoint(rec)
	a.Host = b.tlsHost(rec)
	switch svc, p := str(ident["invokedBy"]), b.principals[specPrincipal(rec)]; {
	case svc != "":
		switch {
		case str(ident["type"]) == "": // the service's own event: no principal, the service's name alone
			a.Service, a.Via = b.placeInternal(rec)
			a.Api = b.otherAPI(rec) // a service event may be another service's (EC2's, in the ECS capture): api names its eventSource
			a.Event = str(rec["eventType"])
			a.Details = b.shapeRef(rec["serviceEventDetails"], a.Op, "serviceEventDetails")
		case str(ident["type"]) == "AWSService": // a service principal's own call (ECS assuming a role): no session, and the service is the source address and the user agent
			if rec["sourceIPAddress"] != svc || rec["userAgent"] != svc || rec["tlsDetails"] != nil {
				b.fail(svc, "principal")
			}
			a.Principal, a.Api = svc, b.otherAPI(rec)
		case rec["sourceIPAddress"] != svc || rec["userAgent"] != svc:
			b.fail(svc, "invokedBy")
		case p != "":
			// The caller's own record, logged as made through the service: RDS's proxy calls, and IAM's
			// CreateServiceLinkedRole for ECS, whose host is aws-called-via-override.ecs.amazonaws.com.
			a.Via, a.Caller, a.Api = svc, p, b.otherAPI(rec)
			if p == caller {
				a.Caller = ""
			}
			b.noteSession(ident)
		case serviceLinked(rec, b.account):
			a.Service, a.session = b.placeService(rec, svc)
			a.Api = b.otherAPI(rec) // the role's records may be another service's (ECS's linked role reads EC2)
		default:
			a.Via, a.Service = svc, b.placeFunction(rec, &a) // the service made the call for a role of the account
		}
	case p != "":
		a.Caller, a.Api = p, b.otherAPI(rec) // the caller's own read, or its call to another service's API (the key it made for a parameter)
		if p == caller {
			a.Caller = ""
		}
		b.noteSession(ident)
	case scopeOnly(ident):
		b.placeScope(rec, &a)
	case accountRole(rec, b.account):
		a.Service = b.placeFunction(rec, &a) // a function the service invoked, or an instance's agent, makes its own calls
	default:
		b.fail(a.Op, "record by another principal"+after)
	}
	if n := len(*list); n > 0 && !b.newRead((*list)[n-1], a) {
		(*list)[n-1].Count++
		return
	}
	*list = append(*list, a)
}

// newRead says whether a is another record than p (another operation, caller, parameters or result); a waiter
// polling repeats the same one.
func (b *apiSpecBuilder) newRead(p, a specAfter) bool {
	return p.Op != a.Op || p.Service != a.Service || p.Api != a.Api || p.Principal != a.Principal || p.Via != a.Via || p.Endpoint != a.Endpoint ||
		p.Error != a.Error || p.Message != a.Message ||
		fmt.Sprint(p.RequestID) != fmt.Sprint(a.RequestID) || fmt.Sprint(p.Issuer) != fmt.Sprint(a.Issuer) ||
		p.Identity != a.Identity || p.Source != a.Source || p.Host != a.Host || p.session != a.session || p.role != a.role || p.scope != a.scope ||
		!sameShapeRef(p.Params, a.Params) || !sameShapeRef(p.Response, a.Response) || !sameShapeRef(p.Additional, a.Additional)
}

// endpoint is what a record logged through a service (KMS's, or EC2's own image service's) names as
// vpcEndpointId and vpcEndpointAccountId when that is not the service it came through: EC2 has KMS and itself
// log AWS Internal. Secrets Manager, whose function's and caller's calls KMS logs with its own name, is left
// out, as the run names the service by default.
func (b *apiSpecBuilder) endpoint(rec map[string]any) string {
	v, acct := str(rec["vpcEndpointId"]), str(rec["vpcEndpointAccountId"])
	if v == "" && acct == "" {
		return ""
	}
	svc := str(sub(rec, "userIdentity")["invokedBy"])
	switch {
	case v == "" || acct == "":
		b.fail(v+acct, "vpcEndpoint")
	case v != acct:
		b.fail(v+" / "+acct, "vpcEndpoint")
	case v != svc && v != "AWS Internal":
		b.fail(v, "vpcEndpointId")
	case v == svc:
		return ""
	}
	return v
}

// tlsHost is the host a record's tlsDetails names when it is not the eventSource's own endpoint: the agent of an
// instance opens its channels on SSM's message gateway (ssmmessages), whose records SSM logs as ssm. The
// capture's Region becomes {region}; the engine fills the service's own host itself.
func (b *apiSpecBuilder) tlsHost(rec map[string]any) string {
	host := str(sub(rec, "tlsDetails")["clientProvidedHostHeader"])
	if host == "" {
		return ""
	}
	own := strings.TrimSuffix(str(rec["eventSource"]), ".amazonaws.com") + "." + str(rec["awsRegion"]) + ".amazonaws.com"
	if host == own || host == str(rec["eventSource"]) {
		return ""
	}
	if !specDNSName.MatchString(host) || !strings.HasSuffix(host, ".amazonaws.com") {
		b.fail(host, "clientProvidedHostHeader")
		return ""
	}
	return strings.ReplaceAll(b.replaceRegions(host), "\x00", "") // a plain string of the file, not a shape: the placeholder bare
}

// otherAPI is the service whose API a record in a caller's own session went to through this one: its eventSource,
// when that is not the spec's own service (Secrets Manager has KMS generate a data key for the caller).
func (b *apiSpecBuilder) otherAPI(rec map[string]any) string {
	if src := str(rec["eventSource"]); src != b.source {
		return src
	}
	return ""
}

func sameShapeRef(p, a *string) bool {
	if p == nil || a == nil {
		return p == a
	}
	return *p == *a
}

// serviceLinked says whether the record was made through an AWS service-linked role: the session issuer is
// under aws-service-role/.
func serviceLinked(rec map[string]any, account string) bool {
	arn := str(sub(sub(sub(rec, "userIdentity"), "sessionContext"), "sessionIssuer")["arn"])
	return strings.Contains(arn, ":iam::"+account+":role/aws-service-role/")
}

// accountRole says whether the record was made through a role of the account (arn:aws:iam::<account>:role/<name>),
// not a service-linked one.
func accountRole(rec map[string]any, account string) bool {
	ident := sub(rec, "userIdentity")
	issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
	return str(ident["type"]) == "AssumedRole" && str(ident["invokedBy"]) == "" && str(issuer["userName"]) != "" &&
		str(issuer["arn"]) == "arn:aws:iam::"+account+":role/"+str(issuer["userName"])
}

// scopeOnly says whether a record's identity is the type, the account and an empty inScopeOf alone: a call made
// on a channel the service already opened for an instance (an agent's OpenDataChannel).
func scopeOnly(ident map[string]any) bool {
	scope := sub(ident, "inScopeOf")
	return len(ident) == 3 && str(ident["type"]) != "" && str(ident["accountId"]) != "" && ident["inScopeOf"] != nil && len(scope) == 0
}

// noteSession remembers the name of a caller's session, the last part of its assumed-role ARN: a service's role
// may act in a session named after the caller's own (see placeService), and SSM draws a session's id after it
// (see replaceCallerSessions). The name is never placed and never kept.
func (b *apiSpecBuilder) noteSession(ident map[string]any) {
	if rest, ok := strings.CutPrefix(str(ident["arn"]), "arn:aws:sts::"+b.account+":assumed-role/"); ok && str(ident["type"]) == "AssumedRole" {
		if _, session, slash := strings.Cut(rest, "/"); slash && session != "" {
			b.callerSessions[session] = true
		}
	}
}

// placeScope places a record whose identity is the scope alone (see scopeOnly): the agent's OpenDataChannel on a
// session's data channel, which the agent of an ECS task opens as an instance's does. It names the instance or
// the task by its address alone, and the user agent names the service, as the record came over the channel the
// service opened.
func (b *apiSpecBuilder) placeScope(rec map[string]any, a *specAfter) {
	scope := b.scopeIP[str(rec["sourceIPAddress"])]
	if scope == "" || rec["userAgent"] != str(rec["eventSource"]) {
		b.fail(str(rec["userAgent"]), "record in the scope alone")
		return
	}
	a.Service, a.Identity, a.scope, a.role, a.session = str(rec["eventSource"]), "scope", scope, b.scopeRole[scope], b.ids[scope]
}

// placeServices keys the roles of the account another service assumes once every record is placed. A role's
// records of one eventSource stand under that eventSource (the same role under each service it called), unless a
// service-linked role owns that key, as SSM's own role and the agent of an EC2 instance both call SSM, or
// another role of the account lays claim to it, as the two roles ECS assumes for a task both read SSM: then
// under the service that assumes the role, with source naming the eventSource, and when one service assumes
// several roles the review tells them apart (ecs.amazonaws.com/task-execution-role, ecs.amazonaws.com/task-role).
// The registration of an instance names no role (see placeFunction): it takes the profile's, found by the
// instance. A service whose role acts in several sessions names the session on each of its records; one
// session, and the service's entry alone says it.
func (b *apiSpecBuilder) placeServices(calls []specCall) {
	type claim struct {
		role, src, key string
		entry          specService // the role's entry as it stands under the key
	}
	var claims []claim
	by := map[string]map[string]bool{} // a key -> the roles that would stand under it
	for _, role := range slices.Sorted(maps.Keys(b.functions)) {
		f := b.functions[role]
		for _, src := range slices.Sorted(maps.Keys(f.srcs)) {
			key, entry := src, f.svc
			if _, slr := b.services[src]; slr {
				key, entry.Source = entry.AssumedBy, src
			}
			if by[key] == nil {
				by[key] = map[string]bool{}
			}
			by[key][role] = true
			claims = append(claims, claim{role, src, key, entry})
		}
	}
	keys := map[string]string{} // a role and the eventSource of its records -> the key the role stands under
	for i, c := range claims {
		if len(by[c.key]) > 1 { // two roles behind one key: each stands under the one the review gives it
			c.key, c.entry.Source = b.functions[c.role].key, c.src
			claims[i] = c
		}
		keys[c.role+"\x00"+c.src] = c.key
		if old, placed := b.services[c.key]; placed && old != c.entry {
			b.fail(c.role, "two roles behind "+c.key)
		}
		b.services[c.key] = c.entry
	}
	visit := func(fn func(a *specAfter)) {
		for i := range b.before {
			fn(&b.before[i])
		}
		for i := range calls {
			for j := range calls[i].After {
				fn(&calls[i].After[j])
			}
		}
	}
	forms := map[string]map[string]bool{} // service -> the sessions of its role
	visit(func(a *specAfter) {
		if a.Event != "" {
			return // a service event names the service it acts as
		}
		if a.role != "" || a.scope != "" { // a role of the account another service assumes stands under the service that assumes it
			if a.role == "" {
				if a.role = b.scopeRole[a.scope]; a.role == "" {
					b.fail(a.scope, "scope role")
				}
			}
			a.Service = keys[a.role+"\x00"+a.Service]
		}
		if a.session != "" {
			if forms[a.Service] == nil {
				forms[a.Service] = map[string]bool{}
			}
			forms[a.Service][a.session] = true
		}
	})
	visit(func(a *specAfter) {
		if a.Event == "" && a.Identity == "" && a.session != "" && len(forms[a.Service]) > 1 {
			a.Session = a.session
		}
	})
}

// placeService places a record an AWS service made in the account through its service-linked role: invokedBy, the
// source address and the user agent all name the service, and the session issuer is its role. The role owns the
// key of its eventSource. A session is a constant the review approves, the caller's own (a service may act in a
// session named after the call that brought it about), a name the capture gives it (ECS: six characters) or a
// UUID the run draws; the service's entry keeps the first met, and the record's own is returned for the record.
func (b *apiSpecBuilder) placeService(rec map[string]any, svc string) (key, session string) {
	ident := sub(rec, "userIdentity")
	issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
	role, arn := str(issuer["userName"]), str(issuer["arn"])
	_, captured, _ := strings.Cut(str(ident["principalId"]), ":")
	partition := strings.Join(strings.SplitN(arn, ":", 3)[:2], ":")
	rest := strings.TrimPrefix(arn, partition+":iam::"+b.account+":role/aws-service-role/")
	path, name, slash := strings.Cut(rest, "/")
	if str(ident["type"]) != "AssumedRole" || rec["sourceIPAddress"] != svc || rec["userAgent"] != svc || role == "" || captured == "" ||
		!slash || name != role || !specDNSName.MatchString(path) {
		b.fail(str(ident["arn"]), "service-linked role")
	}
	if !b.literals[role] {
		b.fail(role, "service role")
	}
	s := specService{Role: role}
	if path != svc { // the service's part that acts: KMS's multi-region keys through mrk.kms.amazonaws.com
		s.Path = path
	}
	old, placed := b.services[svc]
	if placed && (old.Role != s.Role || old.Path != s.Path) {
		b.fail(str(ident["arn"]), "two roles behind "+svc)
	}
	switch {
	case !specUUID.MatchString(captured):
		session = captured
		switch {
		case b.callerSessions[captured]:
			session = "{caller-session}" // named after the call's own session
		default:
			if ph, named := b.names[captured]; named {
				session = ph // a name the capture gives it, as ECS does a session of six characters
			} else if !b.literals[captured] {
				b.fail(captured, "service session")
			}
		}
		s.Session = session
		if placed {
			s.Session = old.Session // the first session met names the service
		}
	case placed && strings.HasPrefix(old.Session, "{i"):
		s.Session, session = old.Session, old.Session // the run draws one session a service, whatever sessions the capture saw
	default: // a session named by a UUID is drawn as one
		s.Session = b.bindID(captured, apiSpecID{Kind: "uuid"}, "session")
		session = s.Session
	}
	b.services[svc] = s
	return svc, session
}

// placeFunction places a record a role of the account made that another service assumes: the execution role of a
// function the capture's service invoked (the Lambda function Secrets Manager calls to rotate a secret), the
// profile of an EC2 instance, whose agent reads SSM, or one of the roles ECS assumes for a task, which read SSM.
// invokedBy is absent, and the issuer is a role of the account that is not one of the run's callers; the review
// says which service assumes the role (Roles): a service, or a service and the role's what when it assumes
// several. Until placeServices, the role stands by its name with the eventSources of its records, so the same
// role stands under each service it called. The session is a UUID, a name (a function's session carries its
// name), a constant or an id (an instance's is the instance, a task's the task). A record whose scope names an
// EC2 instance or an ECS task (inScopeOf's issuerType) keeps the scope (InScopeOf), says for an instance how the
// credentials reached it (RoleDelivery), and comes from its address or from AWS's network (Source). The scope
// names the instance or the task, which is the record's session: the same role on a second task (the execution
// role of the two tasks of the ECS capture) is the one role, whose entry keeps the scope as its first record
// bound it, and the engine puts each record's own session in place of the entry's. The instance's registration
// names the pseudo-role aws:ec2-instance as its issuer (Issuer) and no role: its role is the profile's, which
// placeScope finds by the instance. A function's role is scoped to the function too, in the function service's
// own form: not kept.
func (b *apiSpecBuilder) placeFunction(rec map[string]any, a *specAfter) string {
	ident := sub(rec, "userIdentity")
	svc := str(rec["eventSource"])
	issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
	role, arn := str(issuer["userName"]), str(issuer["arn"])
	principal, issuerPID := str(ident["principalId"]), str(issuer["principalId"])
	parts := strings.SplitN(arn, ":", 3)
	if str(ident["type"]) != "AssumedRole" || role == "" || issuerPID == "" || len(parts) != 3 ||
		arn != parts[0]+":"+parts[1]+":iam::"+b.account+":role/"+role {
		b.fail(str(ident["arn"]), "function role")
		return svc
	}
	session, _ := strings.CutPrefix(principal, issuerPID+":") // the session follows the issuer's id: the role's, or the pseudo-role
	pseudo := strings.HasPrefix(issuerPID, b.account+":")
	if session == "" {
		b.fail(str(ident["arn"]), "function role")
		return svc
	}
	delivery := str(sub(ident, "sessionContext")["ec2RoleDelivery"])
	instance := str(sub(ident, "inScopeOf")["issuerType"]) == "AWS::EC2::Instance"
	task := str(sub(ident, "inScopeOf")["issuerType"]) == "AWS::ECS::Task"
	if instance || task { // the credentials were issued to the instance or the task: that is the session
		a.scope = session
		if !pseudo {
			b.scopeRole[session] = role
		}
		if ip := str(rec["sourceIPAddress"]); ip != "AWS Internal" {
			b.scopeIP[ip] = session
		}
	}
	if rec["sourceIPAddress"] == "AWS Internal" {
		if rec["userAgent"] != "AWS Internal" {
			b.fail(str(rec["userAgent"]), "sourceIPAddress")
		}
		a.Source = "AWS Internal"
	}
	if pseudo {
		if t, ok := b.template("issuer", issuerPID); ok {
			a.Issuer = t
		} else {
			b.fail(issuerPID, "issuer")
		}
		if p, isID := wholeID(session); isID {
			a.session = b.bindID(session, p, "session")
		} else {
			b.fail(session, "instance")
		}
		if scope := sub(ident, "inScopeOf"); scope != nil && !b.isLiteral(delivery) {
			b.fail(delivery, "ec2RoleDelivery")
		}
		return svc
	}
	s := specService{}
	s.AssumedBy, _, _ = strings.Cut(b.review.Roles[role], "/")
	if !specDNSName.MatchString(s.AssumedBy) {
		b.fail(role, "role")
	}
	if !b.skipName(role) {
		s.Role = b.bindName(role, apiSpecName{Key: "role"})
	}
	switch {
	case specUUID.MatchString(session):
		s.Session = b.bindID(session, apiSpecID{Kind: "uuid"}, "session")
	case !b.skipName(session):
		s.Session = b.bindName(session, apiSpecName{Key: "session"}) // a Lambda function's session carries its name
	case b.literals[session]:
		s.Session = session
	default:
		if p, isID := wholeID(session); isID {
			s.Session = b.bindID(session, p, "session") // an EC2 instance's session is the instance, an ECS task's the task
		} else {
			b.fail(session, "function session")
		}
	}
	scope := ""
	if instance || task {
		scope = strings.ReplaceAll(fmt.Sprint(sub(ident, "inScopeOf")), session, "{session}") // what the scope says of the instance or the task is the record's session
		if instance || delivery != "" {
			if s.RoleDelivery = delivery; !b.isLiteral(delivery) {
				b.fail(delivery, "ec2RoleDelivery")
			}
		}
	}
	a.role, a.session = role, s.Session
	f, placed := b.functions[role]
	if !placed {
		if instance || task {
			s.InScopeOf = *b.shapeRef(sub(ident, "inScopeOf"), "", "inScopeOf")
		}
		b.functions[role] = &specFunction{svc: s, srcs: map[string]bool{svc: true}, key: b.review.Roles[role], scope: scope}
		return svc
	}
	if f.svc.Role != s.Role || f.svc.AssumedBy != s.AssumedBy || f.svc.RoleDelivery != s.RoleDelivery || f.scope != scope {
		b.fail(str(ident["arn"]), "two roles behind "+role)
	}
	f.srcs[svc] = true
	return svc
}

// placeInternal places a service event: the service's own action after the call (KMS rotating a key on demand,
// Secrets Manager replicating or deleting a secret), logged under no principal. It returns the service the record
// names in eventSource and the name it acts under (userIdentity.invokedBy, the source address and the user agent:
// AWS Internal for KMS, the service's own name for Secrets Manager). What it did is in serviceEventDetails or in
// additionalEventData, and it has a requestID or none: the record's keyset says which. A service event is made by
// no role, so the spec's services (its roles) are left as they are.
func (b *apiSpecBuilder) placeInternal(rec map[string]any) (svc, via string) {
	ident := sub(rec, "userIdentity")
	svc, via = str(rec["eventSource"]), str(ident["invokedBy"])
	if str(rec["eventType"]) != "AwsServiceEvent" || svc == "" || str(ident["type"]) != "" || str(ident["arn"]) != "" ||
		str(ident["accountId"]) != b.account || (via != "AWS Internal" && via != svc) ||
		rec["sourceIPAddress"] != via || rec["userAgent"] != via ||
		(rec["serviceEventDetails"] == nil && rec["additionalEventData"] == nil) {
		b.fail(via, "service event")
	}
	return svc, via
}

// requestID is the template of a requestID a service composed, when the record's is not a UUID (which the run
// draws itself): Secrets Manager names the secret in the requestID of a rotation, a replication or a deletion, and
// gives the children of a batch call the call's own requestID before the secret. call is the requestID of the
// call the record follows: a composed requestID that starts with it names it ({call}), and so does a record that
// carries the call's own requestID, a UUID like the call's (the KMS read EC2 makes for the caller, the network
// interface EC2 deletes after an instance).
func (b *apiSpecBuilder) requestID(rec map[string]any, call string) any {
	rid := str(rec["requestID"])
	if call != "" && rid == call {
		return "{call}"
	}
	if rid == "" || specUUID.MatchString(rid) {
		return nil
	}
	out := rid
	if call != "" && strings.HasPrefix(rid, call) {
		out = "\x00{call}\x00" + strings.TrimPrefix(rid, call)
	}
	out = b.replaceNames(out)
	out = b.replaceCallerSessions(out, "requestID")
	out = specClock.ReplaceAllString(out, "\x00{time}\x00")
	// The ARN is placed whole: its placeholders are protected as the ones above are, and its other words (the
	// partition, the service, the resource type) are the ARN's own.
	out = specARNID.ReplaceAllStringFunc(out, func(a string) string {
		return "\x00" + specBraced.ReplaceAllString(b.arn(a), "\x00$0\x00") + "\x00"
	})
	out = b.replacePrefixedUUIDs(out, "requestID")
	out = specUUIDAny.ReplaceAllStringFunc(out, func(u string) string {
		return "\x00" + b.bindID(u, apiSpecID{Kind: "uuid"}, "requestID") + "\x00"
	})
	out = b.replaceAccounts(out)
	out = b.replaceRegions(out)
	out = b.replacePrefixedIDs(out, "requestID")
	// The words left (Rotation, SecretsManagerDelete, Forced) are the service's constants, for the review to place.
	out = specWord.ReplaceAllStringFunc(out, func(w string) string {
		if w[0] != 0 && !b.isLiteral(w) && !b.structural[strings.ToLower(w)] && !b.types[w] && !b.typeWords[w] && !specNumber.MatchString(w) {
			b.fail(w, "requestID")
		}
		return w
	})
	return strings.ReplaceAll(out, "\x00", "")
}

// mapKey places the key of an entry of the map under member (the label of an encryption context): a reviewed
// replacement, a literal, or a name of the run, bound as the names of the records are. The key of a structure
// is a member name and stays as it is; a key the review must place fails the build, so the leak check refuses
// the capture's own.
func (b *apiSpecBuilder) mapKey(k, member string) string {
	if r, ok := b.review.Text[k]; ok {
		return strings.ReplaceAll(b.placement(r), "\x00", "")
	}
	if b.isLiteral(k) {
		return k
	}
	if b.skipName(k) {
		b.fail(k, member)
		return k
	}
	return b.bindName(k, apiSpecName{Key: member})
}

// shapeRef stores the shape of a request, response or resources block once and returns the id of the shape, or
// nil for a block the record has as null. block is requestParameters or responseElements when the block follows
// the operation's model shape.
func (b *apiSpecBuilder) shapeRef(v any, op, block string) *string {
	if v == nil {
		return nil
	}
	shaped := v
	switch t := v.(type) {
	case map[string]any:
		shaped = b.shape(b.model.cursor(op, block), "", t)
	case []any:
		shaped = b.shape("", "", t)
	}
	raw, err := json.Marshal(shaped)
	if err != nil {
		b.fail(fmt.Sprint(v), "shape")
		return nil
	}
	id, ok := b.shapes[string(raw)]
	if !ok {
		id = fmt.Sprintf("s%d", len(b.shapes)+1)
		b.shapes[string(raw)] = id
	}
	return &id
}

// shape keeps the keys and JSON types of a captured block, with every identifying value replaced: a list keeps
// its first three items. cur is the model shape the block follows and key the member the value sits under; the
// members are visited by name, as the ids a block binds are numbered in the order they are met (two builds of
// one capture give the same spec). The keys of a map are placed too (see mapKey); the member names of a
// structure stay.
func (b *apiSpecBuilder) shape(cur, key string, v any) any {
	switch t := v.(type) {
	case map[string]any:
		entries := b.model.isMap(cur)
		out := make(map[string]any, len(t))
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if entries { // the key of an entry is a value of the capture (see mapKey); the value sits under the member
				member := b.model.entry(cur)
				out[b.mapKey(k, key)] = b.shape(member, key, t[k])
				continue
			}
			member, _ := b.model.member(cur, k)
			out[k] = b.shape(member, k, t[k])
		}
		return out
	case []any:
		entry := b.model.entry(cur)
		n := min(len(t), 3)
		out := make([]any, 0, n)
		for _, x := range t[:n] {
			out = append(out, b.shape(entry, key, x))
		}
		return out
	case json.Number:
		if specEpochMS.MatchString(t.String()) && specTimeKey.MatchString(key) {
			return "{epoch-ms}" // EC2 writes when an instance was launched as a JSON number of milliseconds
		}
		if f, err := t.Float64(); err == nil && (f >= 1e6 || f <= -1e6) && !specSizeKey.MatchString(key) && !b.numbers[t.String()] {
			b.bigNumbers[t.String()] = true
		}
		return t
	case string:
		return b.string(key, t)
	}
	return v
}

// string places one string leaf of a captured block under key.
func (b *apiSpecBuilder) string(key, v string) any {
	switch {
	case v == "":
		return v
	case specTS.MatchString(v):
		return "{time}"
	case specTSMilli.MatchString(v):
		return "{time-ms}"
	case specDate.MatchString(v):
		return "{date}"
	}
	if r, ok := b.review.Text[v]; ok {
		return strings.ReplaceAll(b.placement(r), "\x00", "")
	}
	if id, ok := b.names[v]; ok { // before the constants: an address (172.31.1.93) reads as a version number
		return id
	}
	if b.isLiteral(v) {
		return v
	}
	if specAcct.MatchString(v) {
		return b.accountRef(v)
	}
	if specRegion.MatchString(v) {
		return b.regionRef(v)
	}
	if b.callerARNs[v] {
		return "{caller}" // a response names the caller itself (a launch template's createdBy is its creator's ARN)
	}
	if strings.HasPrefix(v, "arn:") {
		return b.arn(v)
	}
	if s, ok := b.template(key, v); ok {
		return s
	}
	if specFreeKey.MatchString(key) {
		b.freeText[v] = true
	}
	b.fail(v, key)
	return v
}

// placement is a reviewed replacement (see APISpecReview.Text) with the capture's names, accounts and ids it
// still names placed, so a replacement may be written with a captured name or id in it (a metadata document naming
// the provider's host, a service's message naming its deployment's number) and follows the numbering of the build.
// The placeholders come back marked as in template; the other words are tokens.
func (b *apiSpecBuilder) placement(r string) string {
	r = b.replaceNames(r)
	r = b.replaceCallerSessions(r, "text")
	r = b.replaceAccountsAny(r)
	r = b.replaceRegions(r)
	r = b.replacePrefixedIDs(r, "text")
	r = b.replacePrefixedUUIDs(r, "text")
	r = b.replaceTextIDs(r)
	return specUUIDAny.ReplaceAllStringFunc(r, func(u string) string {
		return b.bindID(u, apiSpecID{Kind: "uuid"}, "text")
	})
}

// replaceTextIDs swaps an opaque id a reviewed replacement names (a service's message naming its deployment's
// number) for its placeholder, as template would draw one: a word that is an id is bound unless it is part of an
// encoded text (a word inside a long run of the base64 alphabet belongs to a certificate's line, split at its
// slashes and plus signs) or a word of lowercase letters and digits (22autoscaling, of a percent-encoded policy
// document), which are kept.
func (b *apiSpecBuilder) replaceTextIDs(r string) string {
	locs := specWord.FindAllStringIndex(r, -1)
	if len(locs) == 0 {
		return r
	}
	var sb strings.Builder
	last := 0
	for _, loc := range locs {
		w := r[loc[0]:loc[1]]
		p, isID := wholeID(w)
		if !isID || p.Kind == "b64" || p.Kind == "lower" || inB64Run(r, loc[0], loc[1]) {
			continue
		}
		sb.WriteString(r[last:loc[0]])
		sb.WriteString("\x00" + b.bindID(w, p, "text") + "\x00")
		last = loc[1]
	}
	sb.WriteString(r[last:])
	return sb.String()
}

// inB64Run says whether the word of r from a to z lies inside a run of the base64 alphabet as long as the runs
// longB64 reads: part of an encoded text, and not an id however it looks.
func inB64Run(r string, a, z int) bool {
	isB64 := func(c byte) bool { return isAlnum(c) || c == '/' || c == '+' }
	for a > 0 && isB64(r[a-1]) {
		a--
	}
	for z < len(r) && isB64(r[z]) {
		z++
	}
	return z-a >= 40
}

// replaceAccountsAny is replaceAccounts for an account met here for the first time (a policy document that
// names another account): it is bound as accountRef binds one, in the order of the build.
func (b *apiSpecBuilder) replaceAccountsAny(s string) string {
	locs := specAny12.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var sb strings.Builder
	last := 0
	for _, loc := range locs {
		if !tokenStart(s, loc[0]) || !tokenEnd(s, loc[1]) {
			continue
		}
		sb.WriteString(s[last:loc[0]])
		sb.WriteString("\x00" + b.accountRef(s[loc[0]:loc[1]]) + "\x00")
		last = loc[1]
	}
	sb.WriteString(s[last:])
	return sb.String()
}

// template builds the template of a string made of names, reviewed text, ids and structural tokens, such as a
// DNS name or the resource of an ARN. ok is false when any other token is left.
func (b *apiSpecBuilder) template(key, v string) (string, bool) {
	out := b.replaceCallerSessions(v, key)
	if out == v {
		if specAcct.MatchString(v) {
			return b.accountRef(v), true
		}
		if p, ok := wholeID(v); ok {
			return b.bindID(v, p, key), true
		}
		// The Availability Zones of the capture's region, such as us-east-1b.
		if az, ok := b.az(v); ok {
			return az, true
		}
	}
	out = b.replaceNames(out)
	out = b.replaceText(out)
	out = b.replacePrefixedUUIDs(out, key)
	out = specUUIDAny.ReplaceAllStringFunc(out, func(u string) string {
		return "\x00" + b.bindID(u, apiSpecID{Kind: "uuid"}, key) + "\x00"
	})
	out = b.replaceAccounts(out)
	out = b.replaceRegions(out)
	out = specDateAny.ReplaceAllString(out, "\x00{date}\x00")
	out = b.replaceB64Runs(out, key)
	out = b.replaceB64URLIDs(out, key)
	out = b.replacePrefixedIDs(out, key)
	ok := true
	out = specWord.ReplaceAllStringFunc(out, func(w string) string {
		if w[0] == 0 || b.isLiteral(w) || b.structural[strings.ToLower(w)] || b.types[w] || b.typeWords[w] || b.textWords[w] {
			return w
		}
		if specAcct.MatchString(w) {
			return "\x00" + b.accountRef(w) + "\x00"
		}
		if specRegion.MatchString(w) {
			return "\x00" + b.regionRef(w) + "\x00"
		}
		if p, isID := wholeID(w); isID {
			return "\x00" + b.bindID(w, p, key) + "\x00"
		}
		if specNumber.MatchString(w) { // a version, a port, a year
			return w
		}
		ok = false
		return w
	})
	return strings.ReplaceAll(out, "\x00", ""), ok
}

// bindMessageNames binds, as names, the values the review names that a message holds, no call used, and that
// hold a bound name (a denial naming the role the denied call would have created, named after the run): left
// alone, replaceNames would split them. They are bound whole, longest first, standing between non-alphanumerics.
func (b *apiSpecBuilder) bindMessageNames(s string) string {
	var unbound []string
	for v := range b.review.Names {
		if _, bound := b.names[v]; bound || !strings.Contains(s, v) {
			continue
		}
		if slices.ContainsFunc(b.nameBound, func(n string) bool { return n != v && strings.Contains(v, n) }) {
			unbound = append(unbound, v)
		}
	}
	sort.SliceStable(unbound, func(i, j int) bool { return len(unbound[i]) > len(unbound[j]) })
	for _, v := range unbound {
		s = replaceBound(s, v, "\x00"+b.bindName(v, apiSpecName{Key: "errorMessage"})+"\x00")
	}
	return s
}

// replaceNames swaps every bound name of s for its placeholder, longest first: a name that contains another is
// one name. The match must stand between non-alphanumerics.
func (b *apiSpecBuilder) replaceNames(s string) string {
	for _, n := range b.nameOrder {
		if strings.Contains(s, n) {
			s = replaceBound(s, n, "\x00"+b.names[n]+"\x00")
		}
	}
	return s
}

// replaceText swaps the capture's free text left in a string for its reviewed replacement, once the names are
// placed: a key of one or two letters would match inside words, so those only replace whole values (see string).
// The replacement is placed too, so it may name the capture's names (see placement); its words are tokens.
func (b *apiSpecBuilder) replaceText(s string) string {
	keys := make([]string, 0, len(b.review.Text))
	for k := range b.review.Text {
		if len(k) >= 3 {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, k := range keys {
		s = replaceBound(s, k, "\x00"+b.placement(b.review.Text[k])+"\x00")
	}
	return s
}

// accountRef is the placeholder of a 12-digit account: {account} for the capture's own, {account2}, ... for
// the others it met (a snapshot shared with another account).
func (b *apiSpecBuilder) accountRef(v string) string {
	if v == b.account {
		return "{account}"
	}
	if id, ok := b.accounts[v]; ok {
		return id
	}
	id := fmt.Sprintf("{account%d}", 2+len(b.accounts))
	b.accounts[v] = id
	return id
}

// replaceAccounts swaps every account id of s for its placeholder.
func (b *apiSpecBuilder) replaceAccounts(s string) string {
	s = replaceBound(s, b.account, "\x00{account}\x00")
	accounts := make([]string, 0, len(b.accounts))
	for a := range b.accounts {
		accounts = append(accounts, a)
	}
	sort.Strings(accounts)
	for _, a := range accounts {
		s = replaceBound(s, a, "\x00"+b.accounts[a]+"\x00")
	}
	return s
}

func replaceBound(s, old, new string) string {
	if old == "" {
		return s
	}
	var sb strings.Builder
	for {
		i := strings.Index(s, old)
		if i < 0 {
			break
		}
		end := i + len(old)
		// A token boundary is needed only beside an alphanumeric edge of the key: a path (/ctcov/) is replaced
		// inside an ARN's resource (user/ctcov/name) as well.
		if (!isAlnum(old[0]) || tokenStart(s, i)) && (!isAlnum(old[len(old)-1]) || tokenEnd(s, end)) {
			sb.WriteString(s[:i])
			sb.WriteString(new)
		} else {
			sb.WriteString(s[:end])
		}
		s = s[end:]
	}
	sb.WriteString(s)
	return sb.String()
}

// tokenStart and tokenEnd say whether a token of s may begin at i and end at end: at the string's edge or
// beside a non-alphanumeric, or beside a percent escape (the %3A before the account of a URL-encoded policy
// document ends with a letter).
func tokenStart(s string, i int) bool {
	return i == 0 || !isAlnum(s[i-1]) || escapeEnds(s, i)
}

func tokenEnd(s string, end int) bool {
	return end == len(s) || !isAlnum(s[end]) || escapeStarts(s, end)
}

func escapeEnds(s string, i int) bool {
	return i >= 3 && s[i-3] == '%' && isHexDigit(s[i-2]) && isHexDigit(s[i-1])
}

func escapeStarts(s string, i int) bool {
	return i+2 < len(s) && s[i] == '%' && isHexDigit(s[i+1]) && isHexDigit(s[i+2])
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// replaceCallerSessions swaps the id SSM draws after a caller's session name (the name, a hyphen and a random
// run: a session's id, in a response and in the URL of its stream) for {caller-session}-{iN}: read as one token,
// the run would be the random part of an id prefixed with the name's last word. The name must stand between
// non-alphanumerics, as a word; alone, it is left to the rest (a session's name is never a value of a record).
func (b *apiSpecBuilder) replaceCallerSessions(s, key string) string {
	names := slices.Sorted(maps.Keys(b.callerSessions))
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for _, name := range names {
		if !strings.Contains(s, name) {
			continue
		}
		re := regexp.MustCompile(`(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(name) + `(-[0-9A-Za-z]{12,})([^A-Za-z0-9_]|$)`)
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			g := re.FindStringSubmatch(m)
			if p, isID := wholeID(g[2][1:]); isID && !strings.Contains(g[2], specMarker) {
				return g[1] + "\x00{caller-session}\x00-\x00" + b.bindID(g[2][1:], p, key) + "\x00" + g[3]
			}
			return m
		})
	}
	return s
}

// replaceB64Runs swaps a long run of the base64 alphabet inside s (a session stream's token in the query of its
// URL, the public key of an encryption context) for its placeholder, before the string is read word by word: split
// on its signs, the run would be read as words it is not made of. A run percent-encoded in a URL (%2F for a slash,
// %20 for a space: the cell number in the query of a data channel's stream URL) is read as it decodes, and the
// run drawn for it is plain base64. Only a run idKind would not classify is one (see longB64), so a hex or base32
// id keeps its kind.
func (b *apiSpecBuilder) replaceB64Runs(s, key string) string {
	locs := specB64Run.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var sb strings.Builder
	last := 0
	for _, loc := range locs {
		m := s[loc[0]:loc[1]]
		if d, err := url.PathUnescape(m); err == nil {
			m = strings.ReplaceAll(d, " ", "") // the capture's token holds two spaces among its parts: the run has none
		}
		n, ok := longB64(m)
		if !ok {
			continue
		}
		sb.WriteString(s[last:loc[0]])
		sb.WriteString("\x00" + b.bindID(m[:n], apiSpecID{Kind: "b64", N: n}, key) + "\x00")
		last = loc[1]
	}
	sb.WriteString(s[last:])
	return sb.String()
}

// replacePrefixedIDs swaps every id of s that is a short prefix and a random part, such as sg-0c6fc224bb72c7996 or
// an instance's i-0123456789abcdef0 inside the URL of its control channel, for its placeholder.
func (b *apiSpecBuilder) replacePrefixedIDs(s, key string) string {
	locs := specPrefixed.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var sb strings.Builder
	last := 0
	for _, loc := range locs {
		m := s[loc[0]:loc[1]]
		hy := strings.LastIndexByte(m, '-')
		if (loc[0] > 0 && isAlnum(s[loc[0]-1])) || (loc[1] < len(s) && isAlnum(s[loc[1]])) || !specPrefix.MatchString(m[:hy]) {
			continue
		}
		kind, ok := idKind(m[hy+1:])
		if !ok || strings.Contains(m[:hy], specMarker) {
			continue
		}
		sb.WriteString(s[last:loc[0]])
		sb.WriteString("\x00" + b.bindID(m, apiSpecID{Prefix: m[:hy+1], Kind: kind, N: len(m) - hy - 1}, key) + "\x00")
		last = loc[1]
	}
	sb.WriteString(s[last:])
	return sb.String()
}

// replacePrefixedUUIDs swaps every UUID that stands behind the text naming it, such as the session of ECS's check
// of a task's role (ECSIAMRoleChecker-<uuid>), for one placeholder of the two (see wholeID): a service answers
// with a role's id and such a session, and the run draws both.
func (b *apiSpecBuilder) replacePrefixedUUIDs(s, key string) string {
	locs := specPrefixedUUID.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var sb strings.Builder
	last := 0
	for _, loc := range locs {
		m := s[loc[0]:loc[1]]
		if (loc[0] > 0 && isAlnum(s[loc[0]-1])) || (loc[1] < len(s) && isAlnum(s[loc[1]])) || strings.Contains(m, specMarker) {
			continue
		}
		sb.WriteString(s[last:loc[0]])
		sb.WriteString("\x00" + b.bindID(m, apiSpecID{Prefix: m[:len(m)-36], Kind: "uuid"}, key) + "\x00")
		last = loc[1]
	}
	sb.WriteString(s[last:])
	return sb.String()
}

// replaceB64URLIDs swaps every id of twenty-one characters of the base64url alphabet in mixed case (a service
// deployment's, at the end of its ARN) for its placeholder, before the string is read word by word: its hyphen
// would be read as the sign between two words.
func (b *apiSpecBuilder) replaceB64URLIDs(s, key string) string {
	locs := specB64URL21.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	in := func(c byte) bool { return isAlnum(c) || c == '-' || c == '_' }
	var sb strings.Builder
	last := 0
	for _, loc := range locs {
		m := s[loc[0]:loc[1]]
		if (loc[0] > 0 && in(s[loc[0]-1])) || (loc[1] < len(s) && in(s[loc[1]])) || strings.Contains(m, specMarker) || !mixedB64URL(m) {
			continue
		}
		sb.WriteString(s[last:loc[0]])
		sb.WriteString("\x00" + b.bindID(m, apiSpecID{Kind: "b64url", N: len(m)}, key) + "\x00")
		last = loc[1]
	}
	sb.WriteString(s[last:])
	return sb.String()
}

// mixedB64URL says whether v, a run of the base64url alphabet, holds a capital letter, a small one and a digit: a
// token, and not a word (AWSServiceRoleForECS is twenty-one letters too).
func mixedB64URL(v string) bool {
	return strings.ContainsAny(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") && strings.ContainsAny(v, "abcdefghijklmnopqrstuvwxyz") &&
		strings.ContainsAny(v, "0123456789")
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// wholeID says whether v is an opaque id AWS generates, and how to rebuild one like it.
func wholeID(v string) (apiSpecID, bool) {
	if specUUID.MatchString(v) {
		return apiSpecID{Kind: "uuid"}, true
	}
	if k, ok := idKind(v); ok {
		p := apiSpecID{Kind: k, N: len(v)}
		if k == "base32" && specUpper4.MatchString(v[:4]) {
			// ANPA, AROA, AKIA, AGPA: the type of an IAM id is its first four letters.
			p.Prefix, p.N = v[:4], len(v)-4
		}
		return p, true
	}
	if specB64.MatchString(v) {
		return apiSpecID{Kind: "b64", N: strings.IndexByte(v, '=')}, true // base64 of a digest, padded as it is
	}
	if n, ok := longB64(v); ok {
		return apiSpecID{Kind: "b64", N: n}, true
	}
	if specHexPairs.MatchString(v) {
		// A MAC of EC2 is 02 (locally administered) and five bytes; the MD5 fingerprint of a key pair is sixteen.
		if n := strings.Count(v, ":") + 1; n == 6 && strings.HasPrefix(v, "02:") {
			return apiSpecID{Prefix: "02:", Kind: "hexpairs", N: 5}, true
		} else {
			return apiSpecID{Kind: "hexpairs", N: n}, true
		}
	}
	if specOrgID.MatchString(v) {
		return apiSpecID{Prefix: "o-", Kind: "lower", N: len(v) - 2}, true
	}
	if i := strings.LastIndexByte(v, '-'); i > 0 && i+1 < len(v) && specPrefix.MatchString(v[:i]) && !strings.Contains(v[:i], specMarker) {
		if k, ok := idKind(v[i+1:]); ok {
			return apiSpecID{Prefix: v[:i+1], Kind: k, N: len(v) - i - 1}, true
		}
	}
	// A UUID behind a longer text that says what it names (the session of ECS's check of a task's role): a UUID
	// is never a word, whatever stands before it.
	if loc := specPrefixedUUID.FindStringIndex(v); loc != nil && loc[0] == 0 && loc[1] == len(v) && !strings.Contains(v, specMarker) {
		return apiSpecID{Prefix: v[:len(v)-36], Kind: "uuid"}, true
	}
	// A service deployment's id (ECS): twenty-one characters of the base64url alphabet, a token and never a word.
	if specB64URL21.MatchString(v) && len(v) == 21 && mixedB64URL(v) {
		return apiSpecID{Kind: "b64url", N: len(v)}, true
	}
	return apiSpecID{}, false
}

// longB64 says whether v is a long token of the standard base64 alphabet, and how many characters it holds
// before its padding: a mixed-case run, so no idKind classifies it (a hex or base32 id is one case alone).
func longB64(v string) (int, bool) {
	if !specB64Long.MatchString(v) {
		return 0, false
	}
	n := strings.IndexByte(v, '=')
	if n < 0 {
		n = len(v)
	}
	if _, classified := idKind(v[:n]); classified {
		return 0, false
	}
	// A token of forty characters or more has a capital letter and a digit; a path of lowercase words joined by
	// slashes (servicesetting/ssm/documents/console/public) has neither.
	if !strings.ContainsFunc(v[:n], func(r rune) bool { return r >= 'A' && r <= 'Z' }) || !strings.ContainsFunc(v[:n], func(r rune) bool { return r >= '0' && r <= '9' }) {
		return 0, false
	}
	return n, true
}

// idKind is the alphabet of the random part of an id: hex, base32, digits, or lowercase letters mixed with digits.
func idKind(run string) (string, bool) {
	switch {
	case specDigits.MatchString(run) && len(run) != 12: // twelve digits are an account; more are a counter or a number of the account's own (a deployment's: the account and seven more), drawn as digits
		return "digits", true
	case specHexRun.MatchString(run):
		return "hex", true
	case specBase32.MatchString(run):
		return "base32", true
	case specLower.MatchString(run) && lowerRun(run):
		return "lower", true
	}
	return "", false
}

func lowerRun(s string) bool {
	digits := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			digits++
		}
	}
	return digits >= 1 && digits < len(s) && (digits >= 2 || len(s) == 12)
}

// az is the placeholder of an Availability Zone of the capture's region, such as us-east-1b.
func (b *apiSpecBuilder) az(v string) (string, bool) {
	for _, r := range append([]string{b.region}, slices.Sorted(maps.Keys(b.regions))...) {
		if len(v) == len(r)+1 && strings.HasPrefix(v, r) && v[len(v)-1] >= 'a' && v[len(v)-1] <= 'f' {
			return b.regionRef(r) + v[len(v)-1:], true
		}
	}
	return "", false
}

func (b *apiSpecBuilder) bindID(v string, p apiSpecID, key string) string {
	if id, ok := b.ids[v]; ok {
		return id
	}
	id := fmt.Sprintf("{i%d}", len(b.ids)+1)
	b.ids[v] = id
	b.idPat[v] = p
	b.idKey[v] = key
	b.idOrder = append(b.idOrder, v)
	return id
}

// arn is the template of a captured ARN: the partition, the service and the resource type stay; the region and
// the account become placeholders; the resource is a name, an id or a type.
func (b *apiSpecBuilder) arn(v string) string {
	parts := strings.SplitN(v, ":", 6)
	if len(parts) < 6 {
		b.fail(v, "arn")
		return v
	}
	switch {
	case parts[3] == "":
	case specRegion.MatchString(parts[3]):
		parts[3] = b.regionRef(parts[3])
	default:
		b.fail(v, "arn region")
	}
	switch {
	case specAcct.MatchString(parts[4]):
		parts[4] = b.accountRef(parts[4])
	case parts[4] == "" || parts[4] == "aws":
	default:
		b.fail(v, "arn account")
	}
	if rest := parts[5]; !b.types[rest] {
		// A resource that is an opaque id behind its type (a KMS key: key/<uuid>, an EC2 network interface:
		// network-interface/eni-…) is the type and the id.
		head, tail, slash := strings.Cut(rest, "/")
		typed := slash && !strings.ContainsAny(head, "/:") && specTypeWord.MatchString(head)
		if typed {
			if p, isID := wholeID(tail); isID {
				parts[5] = head + "/" + b.bindID(tail, p, "arn resource")
				return strings.Join(parts, ":")
			}
		}
		t, ok := b.template("arn resource", rest)
		if !ok && typed && (b.enum[head] || b.types[head]) {
			// Behind a type the model knows (key-pair) the resource is placed on its own: in a message a name is
			// placed before the ARN is read, and the type's own words (key, pair) are no constants.
			if behind, placed := b.template("arn resource", tail); placed {
				t, ok = head+"/"+behind, true
			}
		}
		if !ok {
			// A resource the capture only names in a message (the user a denial names) is a name all the same.
			if tail, typ, isName := specARNResource(v); isName && !b.skipName(tail) {
				if inner := strings.Trim(tail, "\x00"); inner != tail && !strings.Contains(inner, "\x00") {
					t, ok = rest, true // a name the message bound before the ARN was read (document/<name of the denied call>)
				} else if !strings.Contains(tail, "\x00") {
					// A resource a message names after a bound name (document/<name of a role the review names>) is
					// placed by the template above or left unplaced: never a name of a placeholder.
					t, ok = strings.TrimSuffix(rest, tail)+b.bindName(tail, apiSpecName{Key: "arn", Type: typ}), true
				}
			}
		}
		if !ok {
			b.fail(v, "arn resource")
		}
		parts[5] = t
	}
	return strings.Join(parts, ":")
}

// message is the template of a captured errorMessage: the caller, the action, the account, ARNs, names and ids
// become placeholders. The rest is the service's own text, and it must be in the reviewed messages.
func (b *apiSpecBuilder) message(msg, caller, op string) string {
	out := msg
	if caller != "" {
		out = replaceBound(out, caller, "\x00{caller}\x00")
	}
	out = replaceBound(out, strings.TrimSuffix(b.source, ".amazonaws.com")+":"+op, "\x00{action}\x00")
	out = b.bindMessageNames(out)                  // before the bound names: a name that holds another (a role named after the run) is one name
	out = specARN.ReplaceAllStringFunc(out, b.arn) // and before them too: an ARN's resource is one name when only a message names it
	out = b.replaceNames(out)
	out = b.replaceCallerSessions(out, "errorMessage")
	out = specB64URL.ReplaceAllStringFunc(out, func(w string) string { // an EC2 denial's encoded authorization failure message
		return "\x00" + b.bindID(w, apiSpecID{Kind: "b64url", N: len(w)}, "errorMessage") + "\x00"
	})
	out = b.replaceText(out)
	// A UUID is bound whole before the accounts are replaced: a service names a resource in a message as a UUID
	// whose last block is an account id (an RDS integration), and it is one id, not an account and a fragment.
	out = b.replacePrefixedUUIDs(out, "errorMessage")
	out = specUUIDAny.ReplaceAllStringFunc(out, func(u string) string {
		return "\x00" + b.bindID(u, apiSpecID{Kind: "uuid"}, "errorMessage") + "\x00"
	})
	out = b.replaceAccounts(out)
	out = b.replaceRegions(out)
	out = b.replacePrefixedIDs(out, "errorMessage")
	out = specWord.ReplaceAllStringFunc(out, func(w string) string {
		if w[0] == 0 {
			return w
		}
		if specAcct.MatchString(w) {
			return "\x00" + b.accountRef(w) + "\x00"
		}
		if p, ok := wholeID(w); ok {
			return "\x00" + b.bindID(w, p, "errorMessage") + "\x00"
		}
		return w
	})
	out = strings.ReplaceAll(out, "\x00", "")
	approved := false
	for _, m := range b.review.Messages {
		if m == out {
			approved = true
			break
		}
	}
	if !approved {
		b.fail(out, "errorMessage")
	}
	if !b.messages[out] {
		b.messages[out] = true
		b.messageOrder = append(b.messageOrder, out)
	}
	return out
}

func (b *apiSpecBuilder) fail(v, key string) {
	if b.unresolved[v] == nil {
		b.unresolved[v] = map[string]bool{}
	}
	b.unresolved[v][key] = true
}

func walkLeaves(v any, fn func(key, s string)) {
	var walk func(v any, key string)
	walk = func(v any, key string) {
		switch t := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(t[k], k)
			}
		case []any:
			for _, x := range t {
				walk(x, key)
			}
		case string:
			fn(key, t)
		}
	}
	walk(v, "")
}

func (b *apiSpecBuilder) report() *APISpecReport {
	r := &APISpecReport{Messages: b.messageOrder, Unlogged: b.unlogged}
	for _, n := range b.nameBound {
		i := b.nameInfo[b.names[n]]
		r.Names = append(r.Names, fmt.Sprintf("%s  type=%s  key=%s  %s", b.names[n], i.Type, i.Key, n))
	}
	for _, v := range b.idOrder {
		p := b.idPat[v]
		r.IDs = append(r.IDs, fmt.Sprintf("%s  %s[%s x%d]  key=%s  %s", b.ids[v], p.Prefix, p.Kind, p.N, b.idKey[v], v))
	}
	var free, other []string
	for v, keys := range b.unresolved {
		ks := make([]string, 0, len(keys))
		for k := range keys {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		if b.freeText[v] {
			free = append(free, fmt.Sprintf("%s  <-  %s", v, strings.Join(ks, ", ")))
			r.Text = append(r.Text, v)
		} else {
			other = append(other, fmt.Sprintf("%s  <-  %s", v, strings.Join(ks, ", ")))
			r.Literals = append(r.Literals, v)
		}
	}
	sort.Strings(free)
	sort.Strings(other)
	r.Unresolved = slices.Concat(other, free)
	sort.Strings(r.Text)
	sort.Strings(r.Literals)
	for n := range b.bigNumbers {
		r.Numbers = append(r.Numbers, n)
	}
	sort.Strings(r.Numbers)
	return r
}

// leak fails when the spec still carries a value of the capture: an account id, a UUID, the harness's marker,
// a captured name or an IAM id (a review that keeps a role's id, with its session name, as a constant).
func (b *apiSpecBuilder) leak(s string) error {
	mask := func(m string) string { return specAny12.ReplaceAllString(m, "<account>") }
	switch {
	case specAny12.MatchString(s):
		return fmt.Errorf("a 12-digit number is left in the spec: %s", mask(context(s, specAny12)))
	case specUUIDAny.MatchString(s):
		return fmt.Errorf("a UUID is left in the spec: %s", context(s, specUUIDAny))
	case specIAMID.MatchString(s):
		return fmt.Errorf("an IAM id is left in the spec: %s", specIAMID.ReplaceAllString(context(s, specIAMID), "<iam-id>"))
	case strings.Contains(s, specMarker):
		return fmt.Errorf("the capture's own marker is left in the spec: %s", context(s, regexp.MustCompile(specMarker)))
	}
	for _, n := range b.nameBound {
		if re := nameWord(n); re.MatchString(s) {
			return fmt.Errorf("a captured name is left in the spec: %s", mask(context(s, re)))
		}
	}
	return nil
}

// nameWord finds a captured name where it stands as a whole word. A short name (the label re of an encryption
// context) is not left in a longer word of the service's own texts (record); glued to other letters or digits
// it would be another name, bound on its own.
func nameWord(n string) *regexp.Regexp {
	return regexp.MustCompile(`(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(n) + `([^A-Za-z0-9_]|$)`)
}

func context(s string, re *regexp.Regexp) string {
	loc := re.FindStringIndex(s)
	if loc == nil {
		return ""
	}
	lo, hi := max(loc[0]-40, 0), min(loc[1]+40, len(s))
	return s[lo:hi]
}

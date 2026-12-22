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
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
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
	Roles    map[string]string `json:"roles"`    // the roles of the account another AWS service assumes to run code of the account's, and that service (the execution role of a rotation function: lambda.amazonaws.com); a service that assumes several roles tells them apart: ecs.amazonaws.com/task-role
	Ignore   []string          `json:"ignore"`   // a service's own internal orchestration, not replayed: the role names (an issuer's userName) and the service principals (an AWSService call's invokedBy) whose records between the calls are dropped, their operations covered by the caller's own calls (CloudFormation's stack-set execution and administration roles, its stack service role, and the AWSService AssumeRole calls it and its hooks make to reach them)
	Callers  map[string]string `json:"callers"`  // the harness's own labels of its sessions, when they are not admin, denied or actor, and the spec's caller each one is: ci or restricted (EC2 Instance Connect's harness names a session after the client it used)
	Setup    []string          `json:"setup"`    // operations of another service the harness called only to set up and tear down what its calls need (a VPC and an instance to push a key to), whose own run replays them: left out of the spec, with their records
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
	Ignored    []string `json:"ignored"`    // "<eventSource> <op>  <-  <role or service principal>" of the records the review's ignore list dropped
}

type apiSpecName struct {
	Key          string `json:"key"`                    // the first member the name was read from
	Type         string `json:"type,omitempty"`         // resource type of its ARN (db, subgrp, role, ...)
	What         string `json:"what,omitempty"`         // what the review says it names
	Domain       string `json:"domain,omitempty"`       // the parent of a name that is a DNS name
	Of           string `json:"of,omitempty"`           // the name this one extends: a secret's name in its ARN is the name asked for, a hyphen and six characters
	Hierarchical bool   `json:"hierarchical,omitempty"` // the name is a path that starts with a slash (an SSM parameter's hierarchical name, whose ARN drops it)
	Mail         string `json:"mail,omitempty"`         // the domain of a name that is an email address (a SAML assertion's NameID)
}

// specUser is a caller other than the job's session and the role without permissions: an IAM user (the
// placeholders of its name and of the ids of the user and its key), the same user with the temporary
// credentials GetSessionToken gave it (kind token), a session of a role the run assumed itself (kind role: the
// role's name and id, the session's name, the session's key and the source identity it carries) or a SAML user
// (kind saml: the NameID and the provider's hash, no key).
type specUser struct {
	Kind           string `json:"kind,omitempty"`
	Name           string `json:"name"`
	ID             string `json:"id"`
	AccessKey      string `json:"accessKey,omitempty"`
	Session        string `json:"session,omitempty"`
	SourceIdentity string `json:"source_identity,omitempty"`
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
	Name       string      `json:"name,omitempty"` // the record's eventName, when it is not the operation's own (Sign-In logs CreateOAuth2TokenWithIAM as CreateOAuth2Token)
	Identity   string      `json:"identity,omitempty"`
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
	Api        string      `json:"api,omitempty"`        // the eventSource of the call's record when it is not the spec's own (S3 logs ListDirectoryBuckets as s3express; IAM Identity Center's API is several: sso, identitystore and sso-oauth)
	Agent      string      `json:"agent,omitempty"`      // the user agent of a client that is no AWS SDK or CLI (curl fetching a presigned URL), as captured
	Host       string      `json:"host,omitempty"`       // the host tlsDetails names when it is not the eventSource's own regional endpoint: its global endpoint (sts.amazonaws.com), a streaming endpoint (Logs' live tail: stream-logs), S3's virtual-hosted bucket or the account's control endpoint, Sign-In's dual-stack and OAuth endpoints (signin.{region}.api.aws); the Region as {region}
	Keys       int         `json:"keys"`                 // index into the spec's keysets: the record's top-level keys
	After      []specAfter `json:"after,omitempty"`
	Data       bool        `json:"data,omitempty"` // a data event: eventCategory Data, managementEvent false (an S3 object read or write)

	requestID string // the call's own requestID, which the records after it may name (not in the file)
}

// specAfter is a record logged between a call and the next one, or before the first call: the caller's own read
// that calls.jsonl does not list (a waiter polling, a look before a change), a read by an AWS service the call
// brought about, the service's own event, a change the service made through the caller's own session, a call the
// caller made itself to another service's API, or a record of a role of the account another service assumes (a
// function's execution role, an instance's profile); a multi-region key's replica is logged in another Region.
type specAfter struct {
	Op         string  `json:"op"`
	Name       string  `json:"name,omitempty"`       // the eventName, when it is not the operation's: Route 53 Domains logs some calls a second time under another name (pushDomain, resendFoaEmail)
	Caller     string  `json:"caller,omitempty"`     // when it is not the call's own caller: another caller of the run
	Service    string  `json:"service,omitempty"`    // the DNS name of the AWS service that made it: a key of the spec's services, or the service a service event names
	Api        string  `json:"api,omitempty"`        // another service's API, used as the record's eventSource
	Session    string  `json:"session,omitempty"`    // the session of the service's role for this record, when the service has several: a constant, {caller-session} or a placeholder
	Identity   string  `json:"identity,omitempty"`   // scope: userIdentity is the type, the account and an empty inScopeOf alone (an instance agent's OpenDataChannel); service: the type AWSService and invokedBy (via) alone (VPC Flow Logs assuming its delivery role)
	Source     string  `json:"source,omitempty"`     // AWS Internal: sourceIPAddress and userAgent, when AWS's network made the call for the role (the agent's CreateControlChannel, a service-linked role's own code)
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
	Agent      string  `json:"agent,omitempty"`  // the user agent of a client that is no AWS SDK or CLI, as captured
	Count      int     `json:"count"`            // times in a row it repeated
	Keys       int     `json:"keys"`
	Data       bool    `json:"data,omitempty"` // a data event: eventCategory Data, managementEvent false (each key of an S3 batch delete)

	role     string // the role of the account that made it, as captured (placeServices keys it)
	session  string // the session of the role for this record, as placed
	instance string // the instance whose profile made it, as captured (its id)
}

// specService is an AWS service that acts in the account through a role: its service-linked role, or a role of the
// account that another service assumes (AssumedBy).
type specService struct {
	Role         string `json:"role"`                    // under aws-service-role/<path>/, or the account's own role under role/
	Session      string `json:"session"`                 // the first session met: its session name, {caller-session}, or the placeholder of the name or id the run draws it as
	Path         string `json:"path,omitempty"`          // when the role is not under aws-service-role/<service>: the service's part that acts (mrk.kms.amazonaws.com)
	AssumedBy    string `json:"assumed_by,omitempty"`    // the service that assumes the role to run code of the account's (a rotation function's execution role: lambda.amazonaws.com)
	Source       string `json:"source,omitempty"`        // the spec's own eventSource, when the key is not it (an EC2 instance's profile, keyed by EC2, whose agent reads SSM)
	InScopeOf    string `json:"in_scope_of,omitempty"`   // the shape of inScopeOf, the instance the credentials were issued to (an instance profile)
	RoleDelivery string `json:"role_delivery,omitempty"` // sessionContext.ec2RoleDelivery, how the credentials reached the instance (2.0)
	scope        string // an ECS task's inScopeOf as captured, the task (the session) left out: the same role on every task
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
	specTSLocal = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$`) // ISO 8601 with no zone (a DynamoDB stream label)
	specTSMilli = regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d+)?$`)
	specDate    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	// specTSOffset is a time with milliseconds and a numeric UTC offset (Lambda's lastModified), specTSText one
	// written out in English (an event source mapping's lastModified: Nov 20, 2026, 10:00:00 AM).
	specTSOffset = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}\+0000$`)
	specTSText   = regexp.MustCompile(`^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{1,2}, \d{4}, \d{1,2}:\d{2}:\d{2} (AM|PM)$`)
	specDateAny  = regexp.MustCompile(`\d{4}-\d{2}-\d{2}`)
	specUUID     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	specUUIDAny  = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	// specClock is an ISO 8601 time inside a longer string (the time in a requestID a service composed).
	specClock = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})`)
	// specClockLocal is the same with no zone, inside a longer string (a DynamoDB stream label in a stream ARN).
	specClockLocal = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?`)
	// specTypeWord is the type of a resource in an ARN before an opaque id (key/<uuid>, network-interface/eni-…).
	specTypeWord = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	// specB64 is the base64 of a digest with its padding: the SHA-256 fingerprint of a key pair (43 characters
	// and an equals sign) or an MD5 one (22 and two); specB64URL is a long base64url token (the encoded
	// authorization failure message of EC2's denials); specHexPairs is a run of colon-separated hex pairs (the
	// MAC of a network interface, the MD5 fingerprint of a key pair); specOrgID is an organization of AWS
	// Organizations (o- and ten to twelve characters: o-exampleorg1 in the documentation).
	// A SHA-1 digest is 27 characters and one equals sign: the hash a SAML provider is named by in a SAMLUser's
	// identityProvider and nameQualifier.
	specB64    = regexp.MustCompile(`^(?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{27}=|[A-Za-z0-9+/]{22}==)$`)
	specB64URL = regexp.MustCompile(`[A-Za-z0-9_-]{64,}`)
	// specB64URLWhole is a string that is one base64url token and nothing else: an encoded authorization failure
	// message passed as a parameter (STS's DecodeAuthorizationMessage), which read word by word would split on
	// its hyphens.
	specB64URLWhole = regexp.MustCompile(`^[A-Za-z0-9_-]{64,}$`)
	// specOtherCaller is a harness label of a caller that is neither the job's session nor the role without
	// permissions: an IAM user (actor-<label>), a session of a role the run assumed (role-<label>), a SAML user.
	specOtherCaller = regexp.MustCompile(`^(?:actor|role|saml)(?:-[a-z0-9]+)*$`)
	// specMail is a name that is an email address (a SAML assertion's NameID): its domain is kept as a DNS name's is.
	specMail = regexp.MustCompile(`^[A-Za-z0-9._+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)$`)
	// specB64Long is a long run of the standard base64 alphabet, padded or not: a token a service issued (a
	// session stream's cell-number), the public key an instance registers, the key of an encryption context
	// (aws-crypto-public-key); specB64Run is such a run inside a longer string (a URL's query).
	specB64Long  = regexp.MustCompile(`^[A-Za-z0-9+/]{40,}={0,2}$`)
	specB64Run   = regexp.MustCompile(`(?:[A-Za-z0-9+/]|%[0-9A-Fa-f]{2}){40,}={0,2}`) // plain, or percent-encoded in a URL (%2F, %20)
	specHexPairs = regexp.MustCompile(`^(?:[0-9a-f]{2}:){2,}[0-9a-f]{2}$`)
	specOrgID    = regexp.MustCompile(`^o-[a-z0-9]{10,12}$`)
	// specDirectoryID is a directory's id: d- and ten hex digits (an Identity Center identity store, d-9067640c3e
	// in the documentation); specPrefixedUUID is a UUID behind a type prefix (a trusted token issuer: tti-; the
	// session of ECS's check of a task's role: ECSIAMRoleChecker-), which names no resource a person chose: its UUID
	// is placed as an id wherever it stands, its prefix kept.
	specDirectoryID  = regexp.MustCompile(`^d-[0-9a-f]{10}$`)
	specCreatorKey   = regexp.MustCompile(`^(?:createdBy|updatedBy|requesterId)$`)
	specPrefixedUUID = regexp.MustCompile(`^(?:[a-z]{1,12}|ECSIAMRoleChecker)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// specEpochMS is a time as a JSON number of milliseconds since the epoch (2001 to 2286), and specEpochS one of
	// seconds, under a member that says when (launchTime, createdAt, lastModifiedDate, the from and to of an
	// export); specPrivateDNS is the name EC2 gives a private address: ip-a-b-c-d under a domain.
	specIPv4         = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)
	specEpochMS      = regexp.MustCompile(`^1[0-9]{12}$`)
	specEpochS       = regexp.MustCompile(`^1[0-9]{9}(\.[0-9]{1,3})?$`)
	specTimeKey      = regexp.MustCompile(`(?i:time)$|^date$|[a-z]Date$|[a-z]At$|^(?:from|to)$`)
	specTimestampKey = regexp.MustCompile(`(?i)timestamp$`)
	// specEpochSExp is a time as a JSON number of seconds since the epoch with its milliseconds as the fraction, in
	// the exponent form the service writes (1.79773480825E9), under a member that says when (createdAt,
	// modifiedAt, activationExpiry): EKS.
	specEpochSExp    = regexp.MustCompile(`^1\.[0-9]{1,12}E9$`)
	specEpochSExpKey = regexp.MustCompile(`(?:At|Expiry)$`)
	specPrivateDNS   = regexp.MustCompile(`^ip-(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})\.`)
	// specARNID is an ARN inside a requestID a service composed: its resource ends before a colon (the time of a
	// deletion follows one) and a hyphenated word (the state of a replication) is part of it.
	specARNID = regexp.MustCompile(`arn:[A-Za-z0-9-]*:[A-Za-z0-9-]*:[A-Za-z0-9-]*:[A-Za-z0-9-]*:[^\s'"),;:]*`)
	// specBraced is a placeholder as the builders write them ({r1}, {account}): protected again after a template
	// was placed inside a string that is still read word by word.
	specBraced = regexp.MustCompile(`\{[^}]*\}`)
	// specSecretSuffix splits the name AWS gives a secret in its ARN: the name asked for, a hyphen and six characters.
	specSecretSuffix = regexp.MustCompile(`^(.+)-[A-Za-z0-9]{6}$`)
	// specDDBRequestID is a DynamoDB CloudTrail requestID: 52 base32hex characters (0-9A-V), not a UUID.
	specDDBRequestID = regexp.MustCompile(`^[0-9A-V]{52}$`)
	specAcct         = regexp.MustCompile(`^[0-9]{12}$`)
	specAny12        = regexp.MustCompile(`[0-9]{12}`)
	specHexRun       = regexp.MustCompile(`^[0-9a-f]{12,}$`)
	specBase32       = regexp.MustCompile(`^[A-Z2-7]{16,}$`)
	specHexUpper     = regexp.MustCompile(`^[0-9A-F]{32}$`)    // an id of 128 bits in upper-case hex: the OIDC id of an EKS cluster, in its endpoint's DNS name and its issuer URL
	specUpper        = regexp.MustCompile(`^[0-9A-Z]{14,32}$`) // Route 53's ids: a hosted zone (Z...), a change (C...), a delegation set (N...)
	specUpper4       = regexp.MustCompile(`^[A-Z]{4}$`)
	specLower        = regexp.MustCompile(`^[a-z0-9]{12,}$`)
	specDigits       = regexp.MustCompile(`^[0-9]{10,}$`)
	specDigitsAll    = regexp.MustCompile(`^[0-9]+$`) // a revision or a counter at the end of an ARN's resource
	specPrefix       = regexp.MustCompile(`^[A-Za-z]{1,12}(-[A-Za-z]{1,12}){0,2}$`)
	specPrefixed     = regexp.MustCompile(`[A-Za-z]{1,12}(-[A-Za-z]{1,12}){0,2}-[0-9A-Za-z]{12,}`)
	// specARNPath is an ARN type whose resource is a path, the name of the resource as it is asked for (an SSM
	// parameter's, an ECR repository's namespace/name).
	specARNPath = map[string]bool{"parameter": true, "repository": true}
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
	// review places it, and the spec never keeps it. A caller the harness ran under a role with a narrower policy
	// than the job's own (CloudFormation's cloudformation:*-only "limited" principal: its calls succeed but its
	// downstream resource writes are denied) is replayed as the job's own session, a stated simplification: its
	// operations and its denied downstream are covered, but not its distinct role.
	specMarker = "ctcov"
	// specSLRSession is the ARN of a role's session: partition, account, role, session.
	specSLRSession = regexp.MustCompile(`^(arn:[a-z-]+):sts::(\d{12}):assumed-role/([A-Za-z0-9+=,.@_-]+)/([A-Za-z0-9+=,.@_-]+)$`)
	// specCallers maps the harness's name of a caller to the spec's: the job's own session, a role without
	// permissions, or an IAM user (see specUsers). The job's own session from another region (admin-w2, west) is
	// the job's own session too (see specCaller). Any other label is unplaced.
	// The later harness names the role without permissions noperm or noperm-role, a request with no credentials
	// anonymous (S3 logs it as the AWSAccount anonymous) and a presigned URL fetched without credentials presigned:
	// the URL carries the job's own signature, so the record names the job's session.
	specCallers = map[string]string{"admin": "ci", "west": "ci", "denied": "restricted", "actor": "user", "limited": "ci",
		"noperm": "restricted", "noperm-role": "restricted", "anonymous": "anonymous", "presigned": "ci"}
	// specRegion is an AWS Region code, as a record's awsRegion and an ARN name it.
	specRegion      = regexp.MustCompile(`^(af|ap|ca|cn|eu|il|me|mx|sa|us)(-(gov|iso[a-z]))?-[a-z]+-[1-9]$`)
	specRoleCallers = map[string]bool{"ci": true, "restricted": true, "anonymous": true} // callers that are no IAM user
	// specHostDomain is a domain AWS's endpoints are under: amazonaws.com, and api.aws and signin.aws, the
	// dual-stack endpoints and the sign-in service's OAuth endpoint (signin.<region>.api.aws, <region>.oauth.signin.aws).
	specHostDomain = regexp.MustCompile(`\.(?:amazonaws\.com|api\.aws|signin\.aws)$`)
	specDNSName    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	specAboutText  = "API run spec: the calls of one coverage run of a test account, in order, with the shape of each call's CloudTrail record. Derived data built by corpus-tools api-spec; see corpus/SOURCES.md."
)

var (
	// specS3RequestID is the request id S3 returns (x-amz-request-id) and logs as requestID: 16 uppercase letters
	// and digits. The run draws one as the source draws S3's own.
	// S3 Express (s3express, its directory buckets' control endpoint) returns 40 uppercase hex digits.
	specS3RequestID = regexp.MustCompile(`^(?:[0-9A-Z]{16}|[0-9A-F]{40})$`)
	// specToken is an opaque token S3 issues under a member that says it is an id: an upload's id, an object
	// version's id, x-amz-id-2. Its alphabet mixes cases, digits and . _ - + / =, so idKind classifies none.
	specToken    = regexp.MustCompile(`^[A-Za-z0-9._+/=-]{10,}$`)
	specTokenKey = regexp.MustCompile(`(?i)(id|-id-2)$`)
	// specEpochKey is a member that says when a string of seconds since the epoch (specEpochS) is: the Expires of a
	// presigned URL.
	specEpochKey = regexp.MustCompile(`(?i)(time|expires)$`)
)

type apiSpecBuilder struct {
	service, source, region, account string
	now                              float64 // the eventTime of the record being shaped (Unix seconds), for a time it names relative to it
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
	functions                        map[string]specService     // the roles another service assumes, by the eventSource of their records until placeServices
	before                           []specAfter                // the records logged before the first call
	callerSessions                   map[string]bool            // the session names of the callers (never placed, never kept)
	instanceRole                     map[string]string          // an EC2 instance's or an ECS task's id -> the role its credentials were issued to
	instanceIP                       map[string]string          // an instance's or a task's source address -> its id
	regional                         map[string]bool            // the eventSources whose records name a regional endpoint in tlsDetails: for them, the bare DNS name is the global endpoint
	users                            map[string]specUser        // the IAM users among the callers, by caller
	principals                       map[string]string          // session issuer of the capture's callers -> ci or restricted
	callerARNs                       map[string]bool            // the assumed-role ARNs of the capture's callers: a record that names one (createdBy) names the caller
	callerIDs                        map[string]bool            // the principalIds of the callers' sessions (<role id>:<session>): a record that names one names the caller
	assumed                          map[string]bool            // the assumed-role ARNs of service-linked roles an AssumeRole of the run returned: its response names the session it made, never the caller
	unresolved                       map[string]map[string]bool // value -> keys
	bigNumbers                       map[string]bool
	unlogged                         []string
	otherCalls                       map[string]bool // the requestIDs of the calls to another service the run covered (SNS's in a run that covers SQS too)
	otherSources                     map[string]bool // the eventSources of the other services the run covered: their records are their own specs'
	named                            map[string]bool // the captured values the review binds as names
	textWords                        map[string]bool // every word of a reviewed replacement: a token template accepts
	ignore                           map[string]bool // the roles and service principals whose records are not replayed (review.Ignore)
	ignored                          []string        // the records the ignore list dropped, for the report
	callRID                          string          // the requestID of the call whose record is being placed after it: a body that names it says {call}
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
		callerARNs: map[string]bool{}, callerIDs: map[string]bool{}, assumed: map[string]bool{}, functions: map[string]specService{}, callerSessions: map[string]bool{},
		instanceRole: map[string]string{}, instanceIP: map[string]string{}, regional: map[string]bool{},
		unresolved: map[string]map[string]bool{}, bigNumbers: map[string]bool{}, named: map[string]bool{},
		textWords: map[string]bool{}, ignore: map[string]bool{},
	}
	for k := range specStructural {
		b.structural[k] = true
	}
	return b
}

// BuildAPISpec derives the API run spec of service from capture, the folder of one coverage run, and botocore,
// the botocore data directory, the service's model being the botocore folder of its name and the spec's eventSource
// the first record's. See BuildAPISpecFrom.
func (c *Config) BuildAPISpec(capture, botocore, service, reviewFile, reportFile, out string) error {
	return c.BuildAPISpecFrom(APISpecInput{Capture: capture, Botocore: botocore, Service: service, Review: reviewFile, Report: reportFile, Out: out})
}

// APISpecInput is what one build of an API run spec reads and writes.
type APISpecInput struct {
	Capture, Botocore, Service string
	// Models are the botocore folders whose models the shapes rest on, when the service's API is several (IAM
	// Identity Center: sso-admin, identitystore and sso-oidc); none means the folder of the service's name.
	Models []string
	// Source is the spec's own eventSource, when the capture's calls name several (sso.amazonaws.com); none means
	// the first record's. A call whose record names another carries it as its api.
	Source string
	// Review holds the reviewed decisions (it may be missing on a first pass); Report receives what the builder
	// saw; Out is written only when every string and number of the capture is placed and nothing identifying is
	// left in the result.
	Review, Report, Out string
}

// BuildAPISpecFrom derives the API run spec of in.Service from in.Capture, the folder of one coverage run, and
// the botocore models of in.Models under in.Botocore.
func (c *Config) BuildAPISpecFrom(in APISpecInput) error {
	c.defaults()
	capture, botocore, service, reviewFile, reportFile, out := in.Capture, in.Botocore, in.Service, in.Review, in.Report, in.Out
	b := newAPISpecBuilder(service)
	b.source = in.Source
	models := in.Models
	if len(models) == 0 {
		models = []string{service}
	}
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
	for _, v := range b.review.Ignore {
		b.ignore[v] = true
	}
	for captured, r := range b.review.Text {
		for _, w := range specWord.FindAllString(r, -1) {
			if _, isID := b.keptTextID(captured, r, w); !isID { // an id is drawn (see placement), not a token
				b.textWords[w] = true
			}
		}
	}
	version, err := b.loadModels(botocore, models)
	if err != nil {
		return err
	}
	if err := b.checkReview(); err != nil {
		return fmt.Errorf("review file: %w", err)
	}
	ops, opNames, err := readSpecOps(filepath.Join(capture, "operations.csv"), service)
	if err != nil {
		return err
	}
	calls, match, err := readSpecRun(capture, opNames)
	if err != nil {
		return err
	}
	// The harness's own setup and teardown (another service's operations, which that service's run replays) are
	// left out: its calls here, its records in loadRecords.
	calls = slices.DeleteFunc(calls, func(c specRawCall) bool { return slices.Contains(b.review.Setup, c.Op) })
	if len(calls) == 0 {
		return fmt.Errorf("%s: every call is the harness's setup", capture)
	}
	if err != nil {
		return err
	}
	// One run may cover two APIs of a service (ECR's private and public registries); its calls and their records
	// name the API, and the spec keeps the one it is built for.
	// A run may also cover several services (SNS and SQS: a notification SNS publishes is delivered to a
	// subscribed queue): the records another service logs on its own are that service's too.
	calls, b.otherCalls, b.otherSources = specOwnCalls(calls, append([]string{service}, in.Models...))
	if len(calls) == 0 {
		return fmt.Errorf("%s: no calls of %s", capture, service)
	}
	if err != nil {
		return err
	}
	b.ops = ops
	records, events, err := b.loadRecords(filepath.Join(capture, "cloudtrail"), calls, match)
	if err != nil {
		return err
	}
	// The callers' principals, from their own calls' records, before the records of other principals are added.
	callerPrincipals := map[string]bool{}
	for _, rec := range records {
		if principal := specPrincipal(rec); principal != "" {
			callerPrincipals[principal] = true
		}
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
	// user, a resource like another. A record of another principal is not a caller's: a service role's session ARN
	// (AWS Config's recorder role, which the service assumes itself) names the session the service created.
	for i, rec := range records {
		if rec == nil || !callerPrincipals[specPrincipal(rec)] {
			continue
		}
		if i < len(calls) && !specRoleCallers[b.caller(calls[i].Who)] {
			// A session the run assumed itself (role-<label>) is a resource of the run: the AssumeRole that made it
			// names it in its response, where it is not the caller of that call.
			continue
		}
		if arn := str(sub(rec, "userIdentity")["arn"]); strings.Contains(arn, ":assumed-role/") {
			b.callerARNs[arn] = true
		}
	}
	// The principalIds of the callers' sessions, from their calls' own records: the role's id and the session's
	// name, which a response may name (Identity Center's createdBy and updatedBy) as it names the caller.
	for _, rec := range records[:len(calls)] {
		if ident := sub(rec, "userIdentity"); strings.Contains(str(ident["arn"]), ":assumed-role/") {
			b.callerIDs[str(ident["principalId"])] = true
		}
	}
	// A service-linked role's session that an AssumeRole in the run returned (EC2 Instance Connect's
	// CreateCustomerENI-<endpoint>) is never the caller: the response names the role, AWS's own constant name, and
	// the session it made.
	for _, e := range events {
		if arn := str(sub(sub(e.rec, "responseElements"), "assumedRoleUser")["arn"]); strings.Contains(arn, ":assumed-role/AWSServiceRoleFor") {
			b.assumed[arn] = true
		}
	}
	b.collectNames(records)
	specCalls := b.buildCalls(events, calls)
	for _, sc := range specCalls {
		if _, ok := ops[sc.Op]; !ok {
			b.fail(sc.Op, "operations.csv")
		}
	}
	if len(b.ignored) > 0 {
		_, _ = fmt.Fprintf(c.Log, "api-spec %s: %d records of the service's own internal orchestration not replayed (review.ignore); see the report\n", service, len(b.ignored))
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
		About: specAboutText, Service: service, Source: b.source, Model: version,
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
	Operations map[string]apiSpecOperation `json:"operations"`
	Shapes     map[string]apiSpecShape     `json:"shapes"`
}

// apiSpecOperation is one operation of the model: the shapes of its input and its output.
type apiSpecOperation struct {
	Input  apiSpecRef `json:"input"`
	Output apiSpecRef `json:"output"`
}

// apiSpecRef names a shape of the model.
type apiSpecRef struct {
	Shape string `json:"shape"`
}

// apiSpecShape is one shape of the model.
type apiSpecShape struct {
	Type    string                `json:"type"`
	Enum    []any                 `json:"enum"`
	Members map[string]apiSpecRef `json:"members"`
	Key     apiSpecRef            `json:"key"`
	Value   apiSpecRef            `json:"value"`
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

// loadModels reads the newest botocore model of each of the service's models into one: the enum values, the
// names of the endpoints and the shapes of every operation. It returns the spec's model: <folder>/<version> of
// each, the folder being the service's own name when the model is (one model of the service's name), joined by
// a space. Two models name their shapes alike (ValidationException, Name): with more than one, each shape is
// qualified by its model's folder, so an operation's members are read in its own model.
func (b *apiSpecBuilder) loadModels(dir string, folders []string) (string, error) {
	merged := &apiSpecModel{Operations: map[string]apiSpecOperation{}, Shapes: map[string]apiSpecShape{}}
	var versions []string
	for _, folder := range folders {
		model, latest, err := loadSpecModel(dir, folder)
		if err != nil {
			return "", err
		}
		if len(folders) > 1 {
			model.qualify(folder)
		}
		versions = append(versions, folder+"/"+latest)
		for name, op := range model.Operations {
			if _, dup := merged.Operations[name]; dup {
				return "", fmt.Errorf("botocore data: two models have the operation %s", name)
			}
			merged.Operations[name] = op
		}
		maps.Copy(merged.Shapes, model.Shapes)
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
	}
	b.model = merged
	return strings.Join(versions, " "), nil
}

// loadSpecModel reads the newest botocore model under dir/folder and its version.
func loadSpecModel(dir, folder string) (*apiSpecModel, string, error) {
	versions, err := os.ReadDir(filepath.Join(dir, folder))
	if err != nil {
		return nil, "", fmt.Errorf("botocore data: %w", err)
	}
	var latest string
	for _, v := range versions {
		if v.IsDir() && v.Name() > latest {
			latest = v.Name()
		}
	}
	if latest == "" {
		return nil, "", fmt.Errorf("botocore data: no %s model under %s", folder, dir)
	}
	f, err := os.Open(filepath.Join(dir, folder, latest, "service-2.json.gz"))
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, "", err
	}
	var model apiSpecModel
	if err := json.NewDecoder(zr).Decode(&model); err != nil {
		return nil, "", err
	}
	return &model, latest, nil
}

// qualify names every shape of the model <folder>#<shape>, and every reference to one so.
func (m *apiSpecModel) qualify(folder string) {
	q := func(name string) string {
		if name == "" {
			return ""
		}
		return folder + "#" + name
	}
	shapes := make(map[string]apiSpecShape, len(m.Shapes))
	for name, s := range m.Shapes {
		members := make(map[string]apiSpecRef, len(s.Members))
		for k, mm := range s.Members {
			members[k] = apiSpecRef{Shape: q(mm.Shape)}
		}
		s.Members = members
		s.Key.Shape, s.Value.Shape = q(s.Key.Shape), q(s.Value.Shape)
		shapes[q(name)] = s
	}
	m.Shapes = shapes
	for name, op := range m.Operations {
		op.Input.Shape, op.Output.Shape = q(op.Input.Shape), q(op.Output.Shape)
		m.Operations[name] = op
	}
}

type specRawCall struct {
	Service string `json:"service"` // the API or service the call went to, when one run covers two (ecr and ecr-public, sns and sqs)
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

// specFoldedClients are SDK clients whose API logs under another service's eventSource: their calls are that
// service's own (DynamoDB Streams' dynamodbstreams client logs under dynamodb.amazonaws.com).
var specFoldedClients = map[string]string{"dynamodbstreams": "dynamodb"}

// specOwnCalls keeps the calls of the service when calls.jsonl names the API of each (a run that covers several),
// and returns the requestIDs of the others and their services' eventSources: their records are not the service's.
// services are the service's name and the botocore models of its API (Identity Center's run names its clients
// sso-admin, identitystore and sso-oidc).
func specOwnCalls(calls []specRawCall, services []string) ([]specRawCall, map[string]bool, map[string]bool) {
	other, sources := map[string]bool{}, map[string]bool{}
	own := calls[:0:0]
	for _, c := range calls {
		if c.Service != "" && !slices.Contains(services, c.Service) && !slices.Contains(services, specFoldedClients[c.Service]) {
			if c.Request != "" {
				other[c.Request] = true
			}
			sources[c.Service+".amazonaws.com"] = true
			continue
		}
		own = append(own, c)
	}
	return own, other, sources
}

// readSpecRun reads the calls of a capture and what it says of their records. A capture of the first harness
// lists its calls in raw/calls.jsonl and matches them to records in raw/calls-vs-cloudtrail.csv; one of the later
// harness (S3, CloudTrail, EventBridge, Lambda) lists them in runlog.jsonl and matches them in .matches.json. names
// maps an operation as the capture names it (s3control:PutPublicAccessBlock for a second client's) to the spec's.
func readSpecRun(capture string, names map[string]string) ([]specRawCall, map[string]specMatch, error) {
	runlog := filepath.Join(capture, "runlog.jsonl")
	if _, err := os.Stat(filepath.Join(capture, "raw", "calls.jsonl")); err != nil {
		if _, rerr := os.Stat(runlog); rerr == nil {
			return readSpecRunlog(runlog, filepath.Join(capture, ".matches.json"), names)
		}
	}
	calls, err := readSpecCalls(filepath.Join(capture, "raw", "calls.jsonl"))
	if err != nil {
		return nil, nil, err
	}
	for i := range calls {
		if n, ok := names[calls[i].Op]; ok {
			calls[i].Op = n
		}
	}
	match, err := readSpecMatch(filepath.Join(capture, "raw", "calls-vs-cloudtrail.csv"))
	return calls, match, err
}

// specRunlogCall is one line of runlog.jsonl: the operation as its client names it, the client (service), the
// harness's caller, the HTTP status and the error code the API returned, and the request id.
type specRunlogCall struct {
	Op        string `json:"op"`
	Variant   string `json:"variant"`
	Service   string `json:"service"`
	Principal string `json:"principal"`
	Region    string `json:"region"`
	Status    any    `json:"status"` // a number, or its text for a call the harness made with curl
	Error     string `json:"error"`
	Request   string `json:"request_id"`
}

// readSpecRunlog reads a capture of the later harness. A call is named by the operation of operations.csv it is
// (its client's name and the operation, else the operation alone); a call operations.csv does not list is the
// harness's own setup through another service's API (the throwaway trail that records the data events), not a call
// of the run, and is left out. .matches.json lists the records of each request id: a call with none left no record.
func readSpecRunlog(path, matches string, names map[string]string) ([]specRawCall, map[string]specMatch, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	var out []specRawCall
	dec := json.NewDecoder(f)
	for {
		var c specRunlogCall
		if err := dec.Decode(&c); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
		op, ok := names[c.Service+":"+c.Op]
		if !ok {
			op, ok = names[c.Op]
		}
		if !ok {
			continue
		}
		status, _ := strconv.Atoi(strings.TrimSpace(fmt.Sprint(c.Status)))
		outcome := "success"
		if status >= 400 || c.Error != "" {
			outcome = "error"
		}
		out = append(out, specRawCall{Op: op, Variant: c.Variant, Who: c.Principal, Region: c.Region, Outcome: outcome, Request: c.Request})
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("%s: no calls", path)
	}
	raw, err := os.ReadFile(matches)
	if err != nil {
		return nil, nil, err
	}
	var listed map[string][]struct {
		EventID string `json:"eventID"`
	}
	if err := json.Unmarshal(raw, &listed); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", matches, err)
	}
	match := map[string]specMatch{}
	for rid, recs := range listed {
		ids := make([]string, 0, len(recs))
		for _, r := range recs {
			ids = append(ids, r.EventID)
		}
		if len(ids) > 0 {
			match[rid] = specMatch{Logged: "yes", EventIDs: strings.Join(ids, "|")}
		}
	}
	return out, match, nil
}

// readSpecOps reads operations.csv: the operations the capture called, by the eventName CloudTrail logs them
// under when the row names one alone (S3 logs PutBucketLifecycleConfiguration as PutBucketLifecycle, and its
// ListObjectsV2 and ListObjects as ListObjects: one operation of the spec), else by the operation. names maps every
// called operation as the capture names it to its key in the spec. A capture that covers two APIs names each
// row's in a service column; the rows of another API are skipped.
func readSpecOps(path, service string) (map[string]specOp, map[string]string, error) {
	rows, err := readSpecCSV(path)
	if err != nil {
		return nil, nil, err
	}
	out := map[string]specOp{}
	names := map[string]string{}
	// The columns say yes, partial (at times with a note) or no; the earlier captures capitalise True and
	// count the calls after yes.
	// A capture that prefixes its own rows with the service (sqs:CreateQueue) names every service it covers so.
	ownPrefixed := false
	for _, r := range rows {
		ownPrefixed = ownPrefixed || strings.HasPrefix(r["operation"], service+":")
	}
	for _, r := range rows {
		if r["service"] != "" && r["service"] != service {
			continue
		}
		// A prefix that names another service (sns:CreateTopic beside SQS, its records logged under that service's
		// own eventSource, or in a capture whose rows all name their service) is a row of that service's spec; a
		// second client of this service (s3control:PutPublicAccessBlock, DynamoDB Streams' streams:GetRecords)
		// logs under this service's eventSource and is kept.
		if svc, _, prefixed := strings.Cut(r["operation"], ":"); prefixed && svc != service &&
			(r["event_source"] == svc+".amazonaws.com" || r["event_source"] == "" && ownPrefixed) {
			continue
		}
		if !strings.HasPrefix(r["called"], "yes") {
			continue
		}
		name := r["operation"]
		if _, bare, client := strings.Cut(name, ":"); client {
			name = bare // a second client of the service (s3control) logs under the service's own eventSource
		}
		if ev := r["event_name"]; ev != "" && !strings.ContainsAny(ev, ";|, ") {
			name = ev
		}
		names[r["operation"]] = name
		o := out[name]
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
		out[name] = o
	}
	return out, names, nil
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
	named := b.source != "" // the build named the spec's own eventSource (see APISpecInput.Source)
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
	sources := map[string]int{}
	for id, path := range files {
		rec, err := readSpecRecord(path)
		if err != nil {
			return nil, nil, err
		}
		if b.otherCalls[str(rec["requestID"])] || b.otherSources[str(rec["eventSource"])] {
			continue // the record of a call to another API or service the run covered, or one that service logged on its own
		}
		if slices.Contains(b.review.Setup, str(rec["eventName"])) {
			continue // the harness's own setup and teardown, or what AWS logged of it (see APISpecReview.Setup)
		}
		at, err := time.Parse(time.RFC3339, str(rec["eventTime"]))
		if err != nil {
			return nil, nil, fmt.Errorf("%s: eventTime: %w", path, err)
		}
		all = append(all, loaded{id, float64(at.UnixMilli()) / 1000, rec})
		src := str(rec["eventSource"])
		if str(sub(rec, "tlsDetails")["clientProvidedHostHeader"]) == strings.TrimSuffix(src, ".amazonaws.com")+"."+str(rec["awsRegion"])+".amazonaws.com" {
			b.regional[src] = true
		}
		sources[str(rec["eventSource"])]++
	}
	// The later harness keeps the records no call's request id names in unmatched/: the children of a batch call,
	// the reads S3 makes for a copy, replication, the harness's own listing before a cleanup, and whatever else the
	// throwaway trail recorded meanwhile. Only the service's own records are the run's: the service is the
	// eventSource most of the matched records name.
	var own string
	for src, n := range sources {
		if n > sources[own] || (n == sources[own] && src < own) {
			own = src
		}
	}
	extra, err := os.ReadDir(filepath.Join(dir, "unmatched"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	for _, e := range extra {
		n := strings.TrimSuffix(e.Name(), ".json")
		if len(n) <= 36 || n[len(n)-37] != '-' {
			continue
		}
		path := filepath.Join(dir, "unmatched", e.Name())
		rec, err := readSpecRecord(path)
		if err != nil {
			return nil, nil, err
		}
		if str(rec["eventSource"]) != own {
			continue
		}
		at, err := time.Parse(time.RFC3339, str(rec["eventTime"]))
		if err != nil {
			return nil, nil, fmt.Errorf("%s: eventTime: %w", path, err)
		}
		all = append(all, loaded{n[len(n)-36:], float64(at.UnixMilli()) / 1000, rec})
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
	// The service's own records name the run's service, Region and account: the first of them, when the capture
	// holds one (a run that calls another service's API too may log one of those first), else the first record.
	ownSource := ""
	if b.model != nil && b.model.Metadata.EndpointPrefix != "" {
		ownSource = b.model.Metadata.EndpointPrefix + ".amazonaws.com"
	}
	for _, r := range all {
		if str(r.rec["eventSource"]) == ownSource {
			b.source, b.region, b.account = ownSource, str(r.rec["awsRegion"]), str(r.rec["recipientAccountId"])
			break
		}
	}
	events := make([]specEvent, len(all))
	for i, r := range all {
		events[i] = specEvent{rec: r.rec, call: -1, follows: -1, order: len(calls), at: r.at}
		if c, ok := owner[r.id]; ok {
			events[i].call, events[i].order = c, c
			out[c] = r.rec
			if b.source == "" {
				// The service, the region and the account come from a call's own record, not from the first record in
				// time: the caller may make a call to another service's API before its first call to this service (the
				// CI job creates its roles through IAM before its first CloudFormation call), and that record's
				// eventSource is not this service's.
				b.source, _ = r.rec["eventSource"].(string)
				b.region, _ = r.rec["awsRegion"].(string)
				b.account, _ = r.rec["recipientAccountId"].(string)
			}
		} else if c, ok := follows[r.id]; ok {
			events[i].order, events[i].follows = c, c
		} else if c, ok := byCall[str(r.rec["requestID"])]; ok {
			// A record no row lists that carries a call's requestID follows that call, not the one whose record
			// comes before it in time: EC2 has KMS describe the EBS key under the caller's request id.
			events[i].order, events[i].follows = c, c
		} else if c, ok := byCall[str(sub(r.rec, "additionalEventData")["parentRequestID"])]; ok {
			// A record that names a call as its parent follows it: S3 logs each key of a batch delete with the
			// call's requestID as additionalEventData.parentRequestID, and none of its own.
			events[i].order, events[i].follows = c, c
		}
	}
	// The capture's own service, Region and account are those of its first logged call's own record, when there is
	// one: records of one second sort by event id, and the first of them may be a call the run made to another
	// Region's endpoint (STS's us-west-2 endpoint, called in the same second as the run's own). The build may name
	// the service's own eventSource itself, when its API is several (IAM Identity Center).
	for _, rec := range out {
		if rec != nil {
			if !named {
				b.source, _ = rec["eventSource"].(string)
			}
			b.region, _ = rec["awsRegion"].(string)
			b.account, _ = rec["recipientAccountId"].(string)
			break
		}
	}
	if b.source == "" || b.region == "" || !specAcct.MatchString(b.account) {
		return nil, nil, fmt.Errorf("%s: no record names the service, the region and the account", dir)
	}
	// The data events of the service's own service-linked role that no call of the run lists are its background
	// traffic (DynamoDB global-table replication polls a replica's stream thousands of times a minute, from
	// AWSServiceRoleForDynamoDBReplication): a run replays the calls of the coverage run and the records services
	// log for them, not a replica's continuous stream polling, whose per-poll shard iterators never recur. They
	// are dropped here; the operations they log (GetRecords, GetShardIterator) stay covered by the run's own calls.
	// Another service's role reading this one (AWS Resource Explorer reading SQS queues) is kept.
	kept := events[:0]
	for _, e := range events {
		issuer := str(sub(sub(sub(e.rec, "userIdentity"), "sessionContext"), "sessionIssuer")["userName"])
		if e.call < 0 && e.follows < 0 && dataEvent(e.rec) && serviceLinked(e.rec, b.account) &&
			strings.Contains(strings.ToLower(issuer), strings.ToLower(b.service)) {
			continue
		}
		kept = append(kept, e)
	}
	events = kept
	if !slices.ContainsFunc(events, func(e specEvent) bool { return e.call >= 0 && str(e.rec["eventSource"]) == b.source }) {
		return nil, nil, fmt.Errorf("%s: no call's record names the eventSource %s", dir, b.source)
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
// another one, as admin-w2, or over another client, as admin-stream: Logs' live tail), a role without permissions
// (denied, denied-stream likewise), or an IAM user. Any other label is unplaced.
func specCaller(who string) string {
	if c, ok := specCallers[who]; ok {
		return c
	}
	if base, _, ok := strings.Cut(who, "-"); ok && (base == "admin" || base == "denied") {
		return specCallers[base]
	}
	if specOtherCaller.MatchString(who) {
		// Another caller of the run, named by the harness: an IAM user (actor-<label>, with its key or with the
		// temporary credentials GetSessionToken gave it), a session of a role the run assumed itself (role-<label>)
		// or a SAML user (saml). What it is comes from its records (see placeUser).
		return who
	}
	return ""
}

// caller is the spec's caller of a harness label: the one the review names for a label of the harness's own
// (checkReview allows ci or restricted alone), else specCaller's, else a bundled capture's service label.
func (b *apiSpecBuilder) caller(who string) string {
	if c, ok := b.review.Callers[who]; ok {
		return c
	}
	if c := specCaller(who); c != "" {
		return c
	}
	// A capture that bundles several services labels a caller by the service it drove (sns, sqs for the job's
	// own session; dsns, dsqs for the role without permissions): the build's own service is ci, and that service
	// with a d prefix is restricted.
	switch who {
	case b.service:
		return "ci"
	case "d" + b.service:
		return "restricted"
	}
	return ""
}

// checkReview refuses a review decision the builder would otherwise apply wrongly without a word: a caller label
// mapped to anything but ci or restricted (a misspelt "CI" would leave the label unplaced), and a setup entry
// that names an operation of the service's own API (its calls and records would vanish from the spec).
func (b *apiSpecBuilder) checkReview() error {
	var errs []string
	for _, label := range slices.Sorted(maps.Keys(b.review.Callers)) {
		if c := b.review.Callers[label]; !specRoleCallers[c] {
			errs = append(errs, fmt.Sprintf("callers: %q is %q, not ci or restricted", label, c))
		}
	}
	for _, op := range b.review.Setup {
		if _, own := b.model.Operations[op]; own {
			errs = append(errs, fmt.Sprintf("setup: %s is an operation of %s's own API", op, b.service))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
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

// dataEvent says whether a record is a data event: eventCategory Data, managementEvent false (an S3 object read
// or write). Every record of the earlier captures is a management event.
func dataEvent(rec map[string]any) bool {
	return str(rec["eventCategory"]) == "Data" && rec["managementEvent"] == false
}

// specSDKAgents are the user agents of the clients the run replays as the engine's own SDK: the harness's AWS SDK
// for Python and the AWS CLI.
var specSDKAgents = []string{"Boto3/", "Botocore/", "aws-cli/", "aws-sdk-"}

// agent is the user agent of a call made with a client that is no AWS SDK or CLI (curl fetching an object, signed by
// a presigned URL or anonymous), as captured without the brackets S3 writes around it; it must be a reviewed
// literal. A call with an SDK or the CLI, or one an AWS service made, has none: the run writes its own.
func (b *apiSpecBuilder) agent(rec map[string]any) string {
	ua := strings.TrimSuffix(strings.TrimPrefix(str(rec["userAgent"]), "["), "]")
	if ua == "" || ua == apispec.AWSInternal || specDNSName.MatchString(ua) {
		return ""
	}
	for _, p := range specSDKAgents {
		if strings.HasPrefix(ua, p) {
			return ""
		}
	}
	if !b.literals[ua] {
		b.fail(ua, "userAgent")
	}
	return ua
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
				reviewed := b.reviewedPath(s) // the review places it: an S3 object's ARN reads bucket/key as type/name
				switch {
				case strings.HasPrefix(s, "arn:") && !reviewed:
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
	// A flat ARN that is only a type (arn:aws:rds:us-east-1:A:db) names no resource. A token that is a resource of
	// its own elsewhere is a name, never a type: an SNS subscription ARN (topic:subscription-id) carries the topic
	// name in the type's place, and the topic is a resource in its own topic ARN.
	for _, a := range arns {
		if _, typ, _ := specARNTail(a); typ != "" && !strings.ContainsAny(typ, "/:") && !tails[typ] {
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
					if b.reviewedPath(s) {
						return // the review places it, with the names in it
					}
					t, ty, ok := specARNResource(s)
					if !ok || (ty == "" && b.types[t]) || b.callerARNs[s] {
						return
					}
					// A resource that is a public constant behind its type (a foundation-model id:
					// foundation-model/amazon.nova-micro-v1:0, whose colons specARNTail would split into the
					// fragment "0") names no bound name: it is the same literal the review approves.
					if ps := strings.SplitN(s, ":", 6); len(ps) == 6 {
						if behind := strings.TrimPrefix(ps[5], ty+"/"); ty != "" && behind != ps[5] && b.isLiteral(behind) {
							return
						}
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
				if b.named[key] {
					key = "value" // the value of a map entry keyed by a name of the run (a tag the run keyed with its label): not a member
				}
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
	// A name the review lists that a record writes only in its additionalEventData (S3 names the access point a
	// control call made there alone): bound after the others, so the earlier specs keep their numbering.
	for _, rec := range records {
		walkLeaves(rec["additionalEventData"], func(key, s string) {
			if b.named[s] && !seen[s] {
				seen[s] = true
				order = append(order, s)
				info[s] = apiSpecName{Key: key}
			}
		})
	}
	for _, v := range order {
		if b.skipName(v) {
			continue
		}
		if i := info[v]; i.Key == "" {
			i.Key = "value" // met only under map keys that are names: a tag's value
			info[v] = i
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
	if m := specMail.FindStringSubmatch(v); m != nil { // an email address (a SAML NameID): the domain stays, as a DNS name's parent does
		for _, label := range strings.Split(m[1], ".") {
			if !b.isLiteral(label) && !b.structural[label] {
				b.fail(m[1], "name domain")
			}
		}
		i.Mail = m[1]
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
	if parts[2] == "s3" && parts[3] == "" && parts[4] == "" {
		// An S3 ARN names a bucket, or an object by its bucket and its key: the key is one name, slashes and all,
		// and the bucket is a name of its own (its ARN names it alone). A key that ends in a slash is a prefix (a
		// CloudTrail event selector's startsWith names a bucket's folder), not an object of the run.
		if _, key, object := strings.Cut(rest, "/"); object {
			return key, "object", key != "" && !strings.HasSuffix(key, "/")
		}
		return rest, "", rest != ""
	}
	typ, tail = "", rest
	if i := strings.LastIndexAny(rest, "/:"); i >= 0 {
		typ, tail = rest[:i], rest[i+1:]
	}
	if specDigitsAll.MatchString(tail) { // a revision (a task definition's family:1) or a counter (/0) is no name: the name is before it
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
	if v == "" || text || az || b.isLiteral(v) || v == b.account || v == b.region || specRegion.MatchString(v) || specTS.MatchString(v) || specDate.MatchString(v) ||
		specPrefixedUUID.MatchString(v) {
		return true
	}
	_, isID := b.wholeID(v)
	return isID
}

func (b *apiSpecBuilder) isLiteral(v string) bool {
	return v == specHidden || specVersion.MatchString(v) || b.literals[v] || b.enum[v]
}

// buildCalls turns the records of the capture, in time order, into the spec: each logged call with the records
// that follow it before the next call. A record that follows a call by name (a child of the call, or one carrying
// its requestID) goes to that call although other calls' records come before it in time: EC2 deletes the
// instance's network interface fifteen seconds after the TerminateInstances call, under its request id.
func (b *apiSpecBuilder) buildCalls(events []specEvent, calls []specRawCall) []specCall {
	out := make([]specCall, 0, len(calls))
	pos := map[int]int{} // a call -> its place in out
	var last float64
	// Register the callers' principals before any record is placed, so a caller's own record that precedes the
	// first call (the CI job creating its roles before its first call to the service) is read as the caller's
	// own, not taken for a role another service assumes. buildCalls registers each again as it meets the call.
	for _, e := range events {
		if e.call >= 0 {
			if who := b.caller(calls[e.call].Who); who != "" {
				b.principals[specPrincipal(e.rec)] = who
			}
		}
	}
	for _, e := range events {
		if e.call < 0 {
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
		sc := specCall{Op: calls[e.call].Op, Caller: b.caller(calls[e.call].Who), Keys: b.keyset(rec), Region: b.stepRegion(rec),
			Api: b.otherAPI(rec), Data: dataEvent(rec), Agent: b.agent(rec)}
		if name := str(rec["eventName"]); name != sc.Op {
			sc.Name = name
		}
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
		b.now = e.at
		b.checkSession(rec)
		sc.Params, sc.Response, sc.Resources = b.shapeRef(rec["requestParameters"], sc.Op, "requestParameters"),
			b.shapeRef(rec["responseElements"], sc.Op, "responseElements"), b.shapeRef(rec["resources"], sc.Op, "resources")
		sc.Message = b.recordMessage(rec, true, sc.Op)
		sc.Host = b.tlsHost(rec)
		sc.Additional = b.shapeRef(rec["additionalEventData"], sc.Op, "additionalEventData")
		sc.Host = b.tlsHost(rec) // after the blocks: a bucket's name is bound where the request names it (S3's bucket host, DynamoDB's account endpoint)
		if via := str(sub(rec, "userIdentity")["invokedBy"]); via != "" {
			if rec["sourceIPAddress"] != via || rec["userAgent"] != via {
				b.fail(via, "invokedBy")
			}
			sc.Via = via
			if awsService(sub(rec, "userIdentity")) {
				sc.Identity = "service" // the service logs the call as its own: Lambda's InvokeExecution for an InvokeAsync
			}
		}
		if !awsService(sub(rec, "userIdentity")) {
			b.principals[specPrincipal(rec)] = sc.Caller
		}
		if p := specPrincipal(rec); p != "" { // an anonymous request names no principal
			b.principals[p] = sc.Caller
		}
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
	var u specUser
	switch str(ident["type"]) {
	case "AssumedRole":
		u = b.placeRoleSession(arn, ident)
	case "SAMLUser":
		u = b.placeSAMLUser(ident)
	default:
		if name, ok := strings.CutPrefix(arn, "arn:aws:iam::"+b.account+":user/"); ok && name != "" && !strings.Contains(name, "/") {
			u.Name = b.callerName(name, "userName", "user")
		} else {
			b.fail(arn, "user arn")
		}
		u.ID = b.identityID(str(ident["principalId"]), "principalId")
		u.AccessKey = b.identityID(str(ident["accessKeyId"]), "accessKeyId")
		if ctx := sub(ident, "sessionContext"); ctx != nil {
			// The user's temporary credentials from GetSessionToken: the same user, an ASIA key, and a session
			// that says when it began and that it was made without MFA (the run makes it so).
			u.Kind = "token"
			if len(ctx) != 1 || str(sub(ctx, "attributes")["mfaAuthenticated"]) != "false" || !strings.HasPrefix(str(ident["accessKeyId"]), "ASIA") {
				b.fail(arn, "user session")
			}
		}
		if str(ident["type"]) != "IAMUser" || str(ident["accountId"]) != b.account || u.Name == "" {
			b.fail(arn, "user identity")
		}
	}
	if old, ok := b.users[caller]; ok && old != u {
		b.fail(arn, "two users behind "+caller)
	}
	b.users[caller] = u
}

// callerName is the placeholder of a name a caller's identity holds: bound when a record named it before (the
// role the run assumed, the session name it asked for), else bound here.
func (b *apiSpecBuilder) callerName(v, key, typ string) string {
	if id, bound := b.names[v]; bound {
		return id
	}
	if b.skipName(v) {
		b.fail(v, key)
		return ""
	}
	return b.bindName(v, apiSpecName{Key: key, Type: typ})
}

// placeRoleSession places a caller that is a session of a role of the account the run assumed itself (STS's
// chains: a user assumes role A, role A's session assumes role B): the role and its id, the session's name and
// key, and the source identity the session carries from its first hop. The identity holds nothing else.
func (b *apiSpecBuilder) placeRoleSession(arn string, ident map[string]any) specUser {
	u := specUser{Kind: "role"}
	rest, ok := strings.CutPrefix(arn, "arn:aws:sts::"+b.account+":assumed-role/")
	role, session, _ := strings.Cut(rest, "/")
	if !ok || role == "" || session == "" || strings.Contains(session, "/") {
		b.fail(arn, "role session arn")
		return u
	}
	ctx := sub(ident, "sessionContext")
	issuer := sub(ctx, "sessionIssuer")
	rid, _, _ := strings.Cut(str(ident["principalId"]), ":")
	u.Name = b.callerName(role, "roleName", "role")
	u.Session = b.callerName(session, "roleSessionName", "")
	u.ID = b.identityID(rid, "principalId")
	u.AccessKey = b.identityID(str(ident["accessKeyId"]), "accessKeyId")
	if si := str(ctx["sourceIdentity"]); si != "" {
		u.SourceIdentity = b.callerName(si, "sourceIdentity", "")
	}
	for k := range ctx {
		if k != "sessionIssuer" && k != "attributes" && k != "sourceIdentity" {
			b.fail(arn, "role session context "+k)
		}
	}
	if len(ident) != 6 || str(ident["principalId"]) != rid+":"+session || str(issuer["principalId"]) != rid ||
		str(issuer["arn"]) != "arn:aws:iam::"+b.account+":role/"+role || str(sub(ctx, "attributes")["mfaAuthenticated"]) != "false" ||
		str(ident["accountId"]) != b.account {
		b.fail(arn, "role session identity")
	}
	return u
}

// placeSAMLUser places a SAML user, the caller of AssumeRoleWithSAML: the assertion's NameID and the hash that
// names the provider (identityProvider), as STS logs them, with no ARN and no key.
func (b *apiSpecBuilder) placeSAMLUser(ident map[string]any) specUser {
	u := specUser{Kind: "saml"}
	name, provider := str(ident["userName"]), str(ident["identityProvider"])
	if name == "" || provider == "" || len(ident) != 4 || str(ident["principalId"]) != provider+":"+name {
		b.fail(str(ident["principalId"]), "saml identity")
		return u
	}
	u.Name = b.callerName(name, "userName", "")
	u.ID = b.identityID(provider, "identityProvider")
	return u
}

// identityID is the placeholder of an id of a caller's identity, which must look the way AWS builds one.
func (b *apiSpecBuilder) identityID(v, key string) string {
	if p, ok := b.wholeID(v); ok {
		return b.bindID(v, p, key)
	}
	b.fail(v, key)
	return ""
}

// recordMessage is the template of the record's errorMessage, if it has one. The action a denial names is the
// logged eventName, not the operation called: Sign-In denies CreateOAuth2TokenWithIAM as signin:CreateOAuth2Token.
// A call's own record names its action by the API it went to (Identity Center's identitystore:CreateGroup); a
// record after a call keeps the spec's own service as the action's, so a reviewed message of another API's call
// (CloudFormation's caller reading an SSM parameter) keeps that action as its text. A record logged again under
// another name names the operation's own action: Route 53 Domains logs a denied DeleteDomain a second time as
// deleteDomain, and its message names route53domains:DeleteDomain.
func (b *apiSpecBuilder) recordMessage(rec map[string]any, call bool, op string) string {
	msg := str(rec["errorMessage"])
	if msg == "" {
		return ""
	}
	api := b.source
	if call {
		api = str(rec["eventSource"])
	}
	prefix := strings.TrimSuffix(api, ".amazonaws.com") + ":"
	action := prefix + str(rec["eventName"])
	if op != "" && !strings.Contains(msg, action) && strings.Contains(msg, prefix+op) {
		action = prefix + op
	}
	return b.message(msg, str(sub(rec, "userIdentity")["arn"]), action)
}

// after adds to list a record that follows call sc (nil: one logged before the first call): the caller's own
// read (merged with the same read before it), a read by an AWS service through its service-linked role, a change
// the service made through the caller's own session (IAM deleting the role a DeleteServiceLinkedRole asked for),
// a call the caller made itself to another service's API (the key it made for its parameters), a child of the
// call that carries its requestID (the KMS read EC2 makes for the caller, the network interface EC2 deletes after
// an instance), or a record a role of the account made that another service assumes (a function's execution
// role, an instance's profile).
func (b *apiSpecBuilder) after(sc *specCall, e specEvent, last float64, list *[]specAfter) {
	rec := e.rec
	ident := sub(rec, "userIdentity")
	// A service's own internal orchestration is not replayed (review.Ignore): a record a role of the account the
	// service assumes made (an issuer the review names: CloudFormation's stack-set execution and administration
	// roles, its stack service role), or an AWSService call the service makes to reach such a role (invokedBy the
	// review names: CloudFormation and its hooks assuming a role). The operation is covered by the caller's own
	// calls; dropping the record keeps the builder's one-role-per-eventSource model and is recorded in the report.
	if issuer := str(sub(sub(ident, "sessionContext"), "sessionIssuer")["userName"]); b.ignore[issuer] ||
		(str(ident["type"]) == "AWSService" && b.ignore[str(ident["invokedBy"])]) {
		who := issuer
		if who == "" {
			who = str(ident["invokedBy"])
		}
		b.ignored = append(b.ignored, fmt.Sprintf("%s %s  <-  %s", str(rec["eventSource"]), str(rec["eventName"]), who))
		return
	}
	// A caller's own role assumption (sts AssumeRole*) is the run's session machinery, not a replayed call: the
	// engine establishes the OIDC session and the assumption of the role without permissions itself, and no other
	// AssumeRole belongs in the stream. The operation is an STS one, so dropping it loses no coverage of this
	// service's API; it is recorded in the report like the ignored orchestration.
	// AWS Config assuming the role it records with is the service acting as itself (AWSService), not a caller: it is
	// replayed.
	// So is an AWS service assuming a role under its own identity (VPC Flow Logs, its delivery role) is no caller's.
	if str(rec["eventSource"]) == "sts.amazonaws.com" && strings.HasPrefix(str(rec["eventName"]), "AssumeRole") && !awsService(ident) {
		b.ignored = append(b.ignored, fmt.Sprintf("%s %s  <-  the run's own session", str(rec["eventSource"]), str(rec["eventName"])))
		return
	}
	a := specAfter{Op: str(rec["eventName"]), Keys: b.keyset(rec), Count: 1, Region: b.stepRegion(rec), Data: dataEvent(rec)}
	if last > 0 {
		a.Pause = specPause(e.at - last)
	}
	var callID, caller, after string
	if sc != nil {
		callID, caller, after = sc.requestID, sc.Caller, " after "+sc.Op
		// The call's own request logged a second time by the service under another event name (Route 53 Domains:
		// PushDomain again as pushDomain, ResendOperationAuthorization as resendFoaEmail) is the call's operation.
		if _, own := b.ops[a.Op]; !own && callID != "" && str(rec["requestID"]) == callID && str(rec["eventSource"]) == b.source &&
			str(rec["eventType"]) == "AwsApiCall" && str(ident["invokedBy"]) == "" { // not the service's own event (EC2 deleting an interface)
			a.Op, a.Name = sc.Op, a.Op
		}
	}
	// A record of a call's own making may name the call's requestID inside its body (the child of an S3 batch delete
	// names it as additionalEventData.parentRequestID): {call}, as in a composed requestID.
	b.callRID = callID
	defer func() { b.callRID = "" }()
	a.Error = str(rec["errorCode"])
	b.now = e.at
	b.checkSession(rec)
	a.Params, a.Response, a.Resources = b.shapeRef(rec["requestParameters"], a.Op, "requestParameters"),
		b.shapeRef(rec["responseElements"], a.Op, "responseElements"), b.shapeRef(rec["resources"], a.Op, "resources")
	a.Message = b.recordMessage(rec, false, a.Op)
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
		case awsService(ident):
			// A service under its own identity: acting as itself on this API (Logs creating a log stream to check
			// a delivery it validates), or on another's (VPC Flow Logs assuming its delivery role through STS).
			if rec["sourceIPAddress"] != svc || rec["userAgent"] != svc {
				b.fail(svc, "invokedBy")
			}
			a.Identity, a.Via, a.Api = "service", svc, b.otherAPI(rec) // or another service's API: AWS Config assuming the role it records with
			// The engine writes such a record without the host a client named (log delivery reading a bucket's ACL
			// over its virtual host): the service's own endpoint, a stated simplification.
			a.Host = ""
		case str(ident["type"]) == "": // the service's own event: no principal, the service's name alone
			a.Service, a.Via = b.placeInternal(rec)
			a.Api = b.otherAPI(rec) // a service event may be another service's (EC2's, in the ECS capture)
			a.Event = str(rec["eventType"])
			a.Details = b.shapeRef(rec["serviceEventDetails"], a.Op, "serviceEventDetails")
		case rec["sourceIPAddress"] != svc || rec["userAgent"] != svc:
			b.fail(svc, "invokedBy")
		case p != "":
			a.Via, a.Caller, a.Api = svc, p, b.otherAPI(rec)
			if p == caller {
				a.Caller = ""
			}
			b.noteSession(ident)
		case serviceLinked(rec, b.account):
			a.Service, a.session = b.placeService(rec, svc, false)
			a.Api = b.otherAPI(rec) // a service-linked role may call another service's API: AWS Config's conformance packs create stacks
		default:
			a.Via, a.Service = svc, b.placeFunction(rec, &a) // the service made the call for a role of the account
		}
	case p != "":
		a.Caller, a.Api = p, b.otherAPI(rec) // the caller's own read, or its call to another service's API (the key it made for a parameter)
		if _, own := b.ops[a.Op]; a.Api == "" && !own && str(rec["eventType"]) == "AwsApiCall" {
			// An operation of the spec's own API that the spec does not list: the VPC run's caller reading EC2's
			// subnets before it deletes its VPC (VPC's operations are a part of EC2's API). It names the API as
			// its own event source.
			a.Api = b.source
		}
		if p == caller {
			a.Caller = ""
		}
		a.Agent = b.agent(rec)
		if str(rec["eventType"]) == "AwsServiceEvent" {
			// The service's own action in the caller's session: S3 logs each key of a batch delete as a DeleteObject
			// of the caller's, a service event with no requestID and no parameters.
			a.Event = "AwsServiceEvent"
		}
		b.noteSession(ident)
	case scopeOnly(ident):
		b.placeScope(rec, &a)
	case serviceLinked(rec, b.account):
		// The service's own code calls with its service-linked role, from AWS's network and with its own SDK,
		// not through the service (no invokedBy): EC2 Instance Connect deleting its endpoint's network interface.
		// The run writes AWS Internal as the source and the user agent (a stated simplification).
		path, _, _ := strings.Cut(strings.TrimPrefix(str(sub(sub(ident, "sessionContext"), "sessionIssuer")["arn"]),
			arnPartition(str(ident["arn"]))+":iam::"+b.account+":role/aws-service-role/"), "/")
		a.Service, a.session = b.placeService(rec, path, true)
		a.Source = "AWS Internal"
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
	return p.Op != a.Op || p.Name != a.Name || p.Service != a.Service || p.Api != a.Api || p.Via != a.Via || p.Endpoint != a.Endpoint || p.Error != a.Error || p.Message != a.Message ||
		p.Data != a.Data || p.Agent != a.Agent || p.Event != a.Event || p.Caller != a.Caller ||
		fmt.Sprint(p.RequestID) != fmt.Sprint(a.RequestID) || fmt.Sprint(p.Issuer) != fmt.Sprint(a.Issuer) ||
		p.Identity != a.Identity || p.Data != a.Data || p.Source != a.Source || p.Host != a.Host || p.session != a.session || p.role != a.role ||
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
	case v != svc && v != "AWS Internal" && (!specDNSName.MatchString(v) || !strings.HasSuffix(v, ".amazonaws.com")):
		// AWS Internal (EC2's frontend), or an AWS host the service carried the request over: S3 replicating an
		// object logs transport.amazonaws.com.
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
	if host == own || (host == str(rec["eventSource"]) && !b.regional[host]) {
		return "" // the service's own endpoint: its Region's, or its only one (IAM's is global)
	}
	if host == str(rec["eventSource"]) {
		return host // the global endpoint of a service whose other records name its regional ones (STS)
	}
	if !specDNSName.MatchString(host) || !specHostDomain.MatchString(host) {
		b.fail(host, "clientProvidedHostHeader")
		return ""
	}
	out := strings.ReplaceAll(b.replaceRegions(host), "\x00", "") // a plain string of the file, not a shape: the placeholder bare
	if !strings.ContainsAny(b.replaceNames(host), "\x00") && !specAny12.MatchString(host) {
		return out
	}
	// A host that names a resource of the run or the account: S3's virtual-hosted bucket
	// (<bucket>.s3.amazonaws.com) and its control endpoint (<account>.s3-control.<region>.amazonaws.com); DynamoDB's account endpoint
	// (<account>.ddb.<region>.amazonaws.com, and streams-ddb for its streams).
	t, ok := b.template("clientProvidedHostHeader", host)
	if !ok {
		b.fail(host, "clientProvidedHostHeader")
	}
	return t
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

// awsService says whether a record's identity is an AWS service acting as itself: the type AWSService and
// invokedBy alone, no principal, no session (Logs creating the log stream that validates a delivery).
func awsService(ident map[string]any) bool {
	return str(ident["type"]) == "AWSService" && str(ident["invokedBy"]) != "" && len(ident) == 2
}

// arnPartition is arn:<partition> of an ARN, "" when the string is not one (an AWS service's own identity names
// no role).
func arnPartition(arn string) string {
	parts := strings.SplitN(arn, ":", 3)
	if len(parts) < 3 || parts[0] != "arn" {
		return ""
	}
	return parts[0] + ":" + parts[1]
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
// session's data channel. It names the instance by its address alone, and the user agent names the service, as
// the record came over the channel the service opened.
func (b *apiSpecBuilder) placeScope(rec map[string]any, a *specAfter) {
	inst := b.instanceIP[str(rec["sourceIPAddress"])]
	if inst == "" || rec["userAgent"] != str(rec["eventSource"]) {
		b.fail(str(rec["userAgent"]), "record in the scope alone")
		return
	}
	a.Service, a.Identity, a.instance, a.role, a.session = str(rec["eventSource"]), "scope", inst, b.instanceRole[inst], b.ids[inst]
}

// placeServices keys the roles of the account another service assumes once every record is placed: a role stands
// under the eventSource of its records (the same role under each service it called), unless a service-linked role
// owns that key, as SSM's own role and the agent of an EC2 instance both call SSM: then under the service that
// assumes the role, with source naming the eventSource. The registration of an instance names no role (see
// placeFunction): it takes the profile's, found by the instance. A service whose role acts in several sessions
// names the session on each of its records; one session, and the service's entry alone says it.
func (b *apiSpecBuilder) placeServices(calls []specCall) {
	keys := map[string]string{} // the eventSource of a role's records -> the key the role stands under
	for _, svc := range slices.Sorted(maps.Keys(b.functions)) {
		f := b.functions[svc]
		keys[svc] = svc
		if _, slr := b.services[svc]; slr {
			keys[svc], f.Source = f.AssumedBy, svc
		}
		if old, placed := b.services[keys[svc]]; placed && old != f {
			b.fail(f.Role, "two roles behind "+keys[svc])
		}
		b.services[keys[svc]] = f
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
		if a.role != "" || a.instance != "" { // a role of the account another service assumes stands under the service that assumes it
			if a.role == "" {
				a.role = b.instanceRole[a.instance]
			}
			if k := b.review.Roles[a.role]; strings.Contains(k, "/") {
				a.Service = k // one of the roles ECS assumes for a task, its data channel's records too
			} else {
				a.Service = keys[a.Service]
			}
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
// source address and the user agent all name the service, and the session issuer is its role; direct, the
// service's own code made the call from AWS's network without invokedBy. The role owns the key of its
// eventSource. A session is a constant the review approves, the caller's own (a service may act in a session
// named after the call that brought it about), a UUID the run draws, or a constant the review approves, a hyphen
// and an id of the run (EC2 Instance Connect's CreateCustomerENI-<endpoint>); the service's entry keeps the first
// met, and the record's own is returned for the record.
func (b *apiSpecBuilder) placeService(rec map[string]any, svc string, direct bool) (key, session string) {
	ident := sub(rec, "userIdentity")
	issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
	role, arn := str(issuer["userName"]), str(issuer["arn"])
	_, captured, _ := strings.Cut(str(ident["principalId"]), ":")
	partition := arnPartition(arn)
	rest := strings.TrimPrefix(arn, partition+":iam::"+b.account+":role/aws-service-role/")
	path, name, slash := strings.Cut(rest, "/")
	if str(ident["type"]) != "AssumedRole" || (!direct && (rec["sourceIPAddress"] != svc || rec["userAgent"] != svc)) || role == "" || captured == "" ||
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
	idLike, isID := b.wholeID(captured)
	switch {
	case isID && !specUUID.MatchString(captured) && !b.callerSessions[captured] && !b.literals[captured]:
		// A session an SDK names with a random number (ECR's pull-through cache: aws-go-sdk-<digits>) is drawn as an
		// id of its shape, one a service as a UUID is. Its number is digits, though hex would read it too.
		if idLike.Kind == "hex" && strings.Trim(captured[len(idLike.Prefix):], "0123456789") == "" {
			idLike.Kind = "digits"
		}
		if placed && strings.HasPrefix(old.Session, "{i") {
			s.Session, session = old.Session, old.Session
		} else {
			s.Session = b.bindID(captured, idLike, "session")
			session = s.Session
		}
	case !specUUID.MatchString(captured):
		session = captured
		word, id, _ := strings.Cut(captured, "-")
		p, isID := wholeID(id)
		switch {
		case b.callerSessions[captured]:
			session = "{caller-session}" // named after the call's own session
		case b.literals[captured]:
		case b.literals[word] && isID:
			// A constant, a hyphen and the id of the resource the service acts for: EC2 Instance Connect's
			// CreateCustomerENI-<endpoint>, the endpoint's id as the run draws it.
			session = word + "-" + b.bindID(id, p, "session")
		default:
			b.fail(captured, "service session")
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
// function the capture's service invoked (the Lambda function Secrets Manager calls to rotate a secret), or the
// profile of an EC2 instance, whose agent reads SSM. invokedBy is absent, and the issuer is a role of the account
// that is not one of the run's callers; the review says which service assumes the role (Roles). Until
// placeServices, the role stands under the eventSource of its records, so the same role stands under each service
// it called. The session is a UUID, a name (a function's session carries its name), a constant or an id (an
// instance's is the instance). A record whose scope names an EC2 instance (inScopeOf's issuerType) says which
// instance the credentials were issued to (InScopeOf) and how they reached it (RoleDelivery), and comes from the
// instance's address or from AWS's network (Source); the instance's registration names the pseudo-role
// aws:ec2-instance as its issuer (Issuer) and no role: its role is the profile's, which placeServices finds by the
// instance. A function's role is scoped to the function too, in the function service's own form: not kept.
func (b *apiSpecBuilder) placeFunction(rec map[string]any, a *specAfter) string {
	ident := sub(rec, "userIdentity")
	svc := str(rec["eventSource"])
	issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
	role, arn := str(issuer["userName"]), str(issuer["arn"])
	principal, issuerPID := str(ident["principalId"]), str(issuer["principalId"])
	partition := arnPartition(arn)
	if str(ident["type"]) != "AssumedRole" || role == "" || issuerPID == "" || arn != partition+":iam::"+b.account+":role/"+role {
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
	if instance || task { // the credentials were issued to the instance or the task: its session is the instance or the task
		a.instance = session
		if !pseudo {
			b.instanceRole[session] = role
		}
		if ip := str(rec["sourceIPAddress"]); ip != "AWS Internal" {
			b.instanceIP[ip] = session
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
		if p, isID := b.wholeID(session); isID {
			a.session = b.bindID(session, p, "session")
		} else {
			b.fail(session, "instance")
		}
		if scope := sub(ident, "inScopeOf"); scope != nil && !b.isLiteral(delivery) {
			b.fail(delivery, "ec2RoleDelivery")
		}
		return svc
	}
	s := specService{AssumedBy: b.review.Roles[role]}
	key := svc
	if by, _, several := strings.Cut(s.AssumedBy, "/"); several { // one of the roles ECS assumes for a task: keyed by the review
		key, s.AssumedBy, s.Source = b.review.Roles[role], by, svc
	}
	if s.AssumedBy == "" {
		b.fail(role, "role")
	}
	if !b.skipName(role) {
		s.Role = b.bindName(role, apiSpecName{Key: "role"})
	}
	switch {
	case specUUID.MatchString(session):
		s.Session = b.bindID(session, apiSpecID{Kind: "uuid"}, "session")
	case strings.Contains(session, b.account):
		// A session named after the account (VPC Flow Logs' delivery role: vpc-flow-logging+<account>).
		if t, ok := b.template("session", session); ok && strings.Count(t, "{") == 1 {
			s.Session = t
		} else {
			b.fail(session, "function session")
		}
	case !b.skipName(session):
		s.Session = b.bindName(session, apiSpecName{Key: "session"}) // a Lambda function's session carries its name
	case b.literals[session]:
		s.Session = session
	default:
		if p, isID := b.wholeID(session); isID {
			s.Session = b.bindID(session, p, "session") // an EC2 instance's session is the instance, an ECS task's the task
		} else {
			b.fail(session, "function session")
		}
	}
	if instance {
		s.InScopeOf = *b.shapeRef(sub(ident, "inScopeOf"), "", "inScopeOf")
		if s.RoleDelivery = delivery; !b.isLiteral(delivery) {
			b.fail(delivery, "ec2RoleDelivery")
		}
	}
	old, placed := b.functions[key]
	if task { // a second task is the same role in another session: its entry keeps the first task's scope
		s.scope = strings.ReplaceAll(fmt.Sprint(sub(ident, "inScopeOf")), session, "{session}")
		if !placed {
			s.InScopeOf = *b.shapeRef(sub(ident, "inScopeOf"), "", "inScopeOf")
		} else if old.scope == s.scope {
			s.InScopeOf = old.InScopeOf
		}
	}
	if placed {
		if old.Role != s.Role || old.AssumedBy != s.AssumedBy || old.Source != s.Source {
			b.fail(str(ident["arn"]), "two roles behind "+key)
		}
		if old.InScopeOf != s.InScopeOf || old.RoleDelivery != s.RoleDelivery {
			b.fail(str(ident["arn"]), "two scopes behind "+key)
		}
		a.role, a.session = role, old.Session
		if task {
			a.session = s.Session // a task's own session (the entry keeps the first)
		}
		return key
	}
	b.functions[key] = s
	a.role, a.session = role, s.Session
	return key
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
	if rid == "" || specUUID.MatchString(rid) || (strings.HasPrefix(str(rec["eventSource"]), "s3") && specS3RequestID.MatchString(rid)) {
		return nil // the run draws one as the source draws the service's own
	}
	if b.source == "dynamodb.amazonaws.com" && specDDBRequestID.MatchString(rid) {
		return nil // DynamoDB logs a 52-character base32hex requestID (not a UUID); the engine draws one of the same form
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

// Credentials last from 15 minutes (AssumeRole's least) to 36 hours (GetSessionToken's most): an expiration that
// many whole seconds after its record is the record's time and the credentials' lifetime.
const specMinLifetime, specMaxLifetime = 900, 36 * 3600

// specSessionLifetime is how long an STS session's credentials last by the API's default, when the request names no
// durationSeconds: an hour for a role, twelve hours for a user's session token or a federation token.
var specSessionLifetime = map[string]int64{"AssumeRole": 3600, "AssumeRoleWithSAML": 3600, "AssumeRoleWithWebIdentity": 3600,
	"GetSessionToken": 43200, "GetFederationToken": 43200}

// checkSession holds an STS session a caller asked for to the lifetime it asked for: the credentials its response
// returns expire durationSeconds after the record, else the API's default, and timeAt places that expiration as
// {time+N}. A capture whose expiration is anything else would be placed as {time}, credentials that expired as they
// were issued, so the build fails on it instead. A service's own AssumeRole (ECS Tasks' six hours, named nowhere in
// the request) and a failed call are not held to it.
func (b *apiSpecBuilder) checkSession(rec map[string]any) {
	exp := str(sub(sub(rec, "responseElements"), "credentials")["expiration"])
	if str(rec["eventSource"]) != "sts.amazonaws.com" || exp == "" || rec["errorCode"] != nil ||
		str(sub(rec, "userIdentity")["type"]) == "AWSService" {
		return
	}
	want, ok := specSessionLifetime[str(rec["eventName"])]
	switch d := sub(rec, "requestParameters")["durationSeconds"].(type) {
	case json.Number:
		n, err := d.Int64()
		want, ok = n, err == nil
	case float64:
		want, ok = int64(d), true
	}
	at, err1 := time.Parse(time.RFC3339, str(rec["eventTime"]))
	end, err2 := time.Parse(time.RFC3339, exp)
	if !ok || err1 != nil || err2 != nil || end.Sub(at) != time.Duration(want)*time.Second ||
		want < specMinLifetime || want > specMaxLifetime {
		b.fail(exp, "session expiration")
	}
}

// timeAt places a time of the capture: {time}, a moment the run draws, or, for the expiration of credentials a
// call returned, {time+N}, N seconds after the record (an AssumeRole's durationSeconds, or the lifetime the
// service asked for without naming it: ECS Tasks' six hours).
func (b *apiSpecBuilder) timeAt(key, v string) string {
	at, err := time.Parse(time.RFC3339, v)
	if key != "expiration" || err != nil || b.now == 0 {
		return "{time}"
	}
	off := float64(at.UnixMilli())/1000 - b.now
	if off < specMinLifetime || off > specMaxLifetime || off != math.Trunc(off) {
		return "{time}"
	}
	return fmt.Sprintf("{time+%d}", int(off))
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
			if _, reviewed := b.review.Text[k]; cur == "" && (reviewed || b.names[k] != "") {
				// outside the model (another service's record) a key the run named is a map's: the tags of a log group
				out[b.mapKey(k, key)] = b.shape("", key, t[k])
				continue
			}
			member, known := b.model.member(cur, k)
			if !known && b.named[k] {
				// A block the model does not describe, keyed by a value the review names: STS logs a session's tags
				// as a map of the tag keys (incomingNonTransitiveTags), which the model lists as Key and Value pairs.
				out[b.mapKey(k, key)] = b.shape(member, key, t[k])
				continue
			}
			if id, named := b.names[k]; named && cur == "" { // a block no model describes keys a map by a name of the run: the tag key of another service's tags map (Logs' CreateLogGroup)
				out[id] = b.shape(member, k, t[k])
				continue
			}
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
		if specEpochS.MatchString(t.String()) && (specTimeKey.MatchString(key) || specTimestampKey.MatchString(key)) {
			return "{epoch-s}" // Logs writes the window of an Insights query as JSON numbers of seconds
		}
		if specEpochSExp.MatchString(t.String()) && specEpochSExpKey.MatchString(key) {
			return "{epoch-s-exp}" // EKS writes when an access entry was created as a JSON number of seconds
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
		return b.timeAt(key, v)
	case specTSLocal.MatchString(v):
		return "{time-local}"
	case specTSMilli.MatchString(v):
		return "{time-ms}"
	case specTSOffset.MatchString(v):
		return "{time-offset}"
	case specTSText.MatchString(v):
		return "{time-text}"
	case specDate.MatchString(v):
		return "{date}"
	case b.callRID != "" && v == b.callRID:
		return "{call}" // the requestID of the call the record follows, named in its body
	case specEpochS.MatchString(v) && specEpochKey.MatchString(key):
		return "{epoch}"
	}
	if r, ok := b.review.Text[v]; ok {
		return strings.ReplaceAll(b.placement(r), "\x00", "")
	}
	if id, ok := b.names[v]; ok { // before the constants: an address (172.31.1.93) reads as a version number
		return id
	}
	if specPrefixedUUID.MatchString(v) {
		// A UUID behind a type prefix (a trusted token issuer's tti-): the UUID is an id and the prefix a constant
		// for the review, so the review is asked about the prefix alone and never keeps the UUID as a literal.
		i := strings.IndexByte(v, '-')
		if !b.isLiteral(v[:i]) {
			b.fail(v[:i], key)
		}
		return v[:i+1] + b.bindID(v[i+1:], apiSpecID{Kind: "uuid"}, key)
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
	if b.callerARNs[v] && !b.assumed[v] {
		return "{caller}" // a response names the caller itself (a launch template's createdBy is its creator's ARN)
	}
	if b.callerIDs[v] && specCreatorKey.MatchString(key) {
		// or the principalId of its session, under a member that says who made the resource (who created a group of
		// Identity Center's store, who requested an EC2 Instance Connect Endpoint's network interface in VPC's
		// run); elsewhere (STS's GetCallerIdentity UserId) the principalId stays an id.
		return "{caller-id}"
	}
	if m := specSLRSession.FindStringSubmatch(v); m != nil && b.isLiteral(m[3]) {
		// The session of a service-linked role (AWS's own role name, a constant) that an AssumeRole returns: the
		// session is placed as the role's session is (EC2 Instance Connect's CreateCustomerENI-<endpoint>).
		if sess, ok := b.string("roleSessionName", m[4]).(string); ok {
			return m[1] + ":sts::" + b.accountRef(m[2]) + ":assumed-role/" + m[3] + "/" + sess
		}
	}
	if strings.HasPrefix(v, "arn:") {
		return b.arn(v)
	}
	if dec := strings.ReplaceAll(v, "%3A", ":"); strings.HasPrefix(v, "arn%3A") && !strings.Contains(dec, "%") {
		// An ARN in a path parameter, its colons URL-encoded as Security Hub logs it: placed as the ARN it is.
		return strings.ReplaceAll(b.arn(dec), ":", "%3A")
	}
	bound := len(b.idOrder)
	if s, ok := b.template(key, v); ok {
		return s
	}
	b.unbindIDs(bound) // a template that failed binds nothing: the parts of an S3 upload id are no ids of the run
	if specTokenKey.MatchString(key) && specToken.MatchString(v) && strings.ContainsAny(v, "0123456789") &&
		strings.ContainsFunc(v, func(r rune) bool { return r >= 'A' && r <= 'Z' }) && strings.ContainsFunc(v, func(r rune) bool { return r >= 'a' && r <= 'z' }) {
		return b.bindID(v, apiSpecID{Kind: "token", N: len(v)}, key)
	}
	if specFreeKey.MatchString(key) {
		b.freeText[v] = true
	}
	b.fail(v, key)
	return v
}

// placement is a reviewed replacement (see APISpecReview.Text) with the capture's names, accounts and ids it
// still names placed, so a replacement may be written with a captured name in it (a metadata document naming
// the provider's host) and follows the numbering of the build. The placeholders come back marked as in template.
func (b *apiSpecBuilder) placement(r string) string {
	kept := r // the replacement as the review wrote it
	r = b.replaceNames(r)
	r = b.replaceCallerSessions(r, "text")
	r = b.replaceAccountsAny(r)
	r = b.replaceRegions(r)
	r = b.replacePrefixedIDs(r, "text")
	r = specWord.ReplaceAllStringFunc(r, func(w string) string {
		if p, isID := b.keptTextID(kept, kept, w); isID {
			return "\x00" + b.bindID(w, p, "text") + "\x00"
		}
		return w
	})
	return specUUIDAny.ReplaceAllStringFunc(r, func(u string) string {
		return b.bindID(u, apiSpecID{Kind: "uuid"}, "text")
	})
}

// keptTextID says whether the word w of the reviewed replacement r of captured is an id the run draws: a text the
// review keeps as captured vouches for its words, not for the long hex and digit ids it names (ECS's events naming
// a deployment's number and a task's id), which are drawn as they are anywhere else. A word of twelve characters
// or fewer stays a token: an account and a UUID's last group have their own placement.
func (b *apiSpecBuilder) keptTextID(captured, r, w string) (apiSpecID, bool) {
	p, isID := b.wholeID(w)
	if captured != r || b.review.Text[captured] != r || len(w) <= 12 || !isID || p.Prefix != "" || (p.Kind != "hex" && p.Kind != "digits") {
		return apiSpecID{}, false
	}
	return p, true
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
	out := b.replaceCallerARNs(v) // before the sessions: a caller's ARN ends with its session's name
	out = b.replaceCallerSessions(out, key)
	if out == v {
		if specAcct.MatchString(v) {
			return b.accountRef(v), true
		}
		if p, ok := b.wholeID(v); ok {
			return b.bindID(v, p, key), true
		}
		if specB64URLWhole.MatchString(v) && strings.ContainsAny(v, "-_") && mixedToken(v) {
			// An encoded authorization failure message passed whole as a parameter (DecodeAuthorizationMessage).
			return b.bindID(v, apiSpecID{Kind: "b64url", N: len(v)}, key), true
		}
		// The Availability Zones of the capture's region, such as us-east-1b.
		if az, ok := b.az(v); ok {
			return az, true
		}
	}
	out = b.replaceNames(out)
	out = b.replaceText(out)
	out = specUUIDAny.ReplaceAllStringFunc(out, func(u string) string {
		return "\x00" + b.bindID(u, apiSpecID{Kind: "uuid"}, key) + "\x00"
	})
	out = b.replaceAccounts(out)
	out = b.replaceRegions(out)
	out = replaceLocalClocks(out)
	out = specDateAny.ReplaceAllString(out, "\x00{date}\x00")
	out = b.replaceB64Runs(out, key)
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
		if p, isID := b.wholeID(w); isID {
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

// replaceCallerARNs places the callers' assumed-role ARNs inside a string as {caller}: a service's own text in a
// response that names the caller, as GuardDuty and Security Hub put the denial in responseElements.message.
func (b *apiSpecBuilder) replaceCallerARNs(s string) string {
	if !strings.Contains(s, ":assumed-role/") {
		return s
	}
	arns := make([]string, 0, len(b.callerARNs))
	for arn := range b.callerARNs {
		arns = append(arns, arn)
	}
	sort.Slice(arns, func(i, j int) bool {
		return len(arns[i]) > len(arns[j]) || len(arns[i]) == len(arns[j]) && arns[i] < arns[j]
	})
	for _, arn := range arns {
		s = replaceBound(s, arn, "\x00{caller}\x00")
	}
	return s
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
		if slices.ContainsFunc(b.nameBound, func(n string) bool { return n != v && strings.Contains(n, v) && strings.Contains(s, n) }) {
			continue // a part of a longer name the message holds, already bound (the run's label in a scheduled query's name): replaceNames places it whole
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
			if p, isID := b.wholeID(g[2][1:]); isID && !strings.Contains(g[2], specMarker) {
				return g[1] + "\x00{caller-session}\x00-\x00" + b.bindID(g[2][1:], p, key) + "\x00" + g[3]
			}
			return m
		})
	}
	return s
}

// replaceB64Runs swaps a long run of the base64 alphabet inside s (a session stream's token in the query of its
// URL, the public key of an encryption context) for its placeholder, before the string is read word by word: split
// on its signs, the run would be read as words it is not made of. A run percent-encoded in a URL (the cell number
// in the query of the data channel ECS opens for a task) is read as it decodes, and the run drawn for it is plain
// base64. Only a run idKind would not classify is one (see longB64), so a hex or base32 id keeps its kind.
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
		// A match glued to a word before it (CreateCustomerENI-eice-<hex> matches from ustomerENI) may hold an id
		// after one of its hyphens: the id starts there (EC2 Instance Connect's session names its endpoint).
		for loc[0] > 0 && isAlnum(s[loc[0]-1]) {
			h := strings.IndexByte(s[loc[0]:loc[1]], '-')
			if h < 0 {
				break
			}
			start := loc[0] + h + 1
			l := specPrefixed.FindStringIndex(s[start:loc[1]])
			if l == nil || l[0] != 0 {
				break
			}
			loc = []int{start, start + l[1]}
		}
		m := s[loc[0]:loc[1]]
		hy := strings.LastIndexByte(m, '-')
		if (loc[0] > 0 && isAlnum(s[loc[0]-1])) || (loc[1] < len(s) && isAlnum(s[loc[1]])) || !specPrefix.MatchString(m[:hy]) {
			continue
		}
		kind, ok := idKindOf(m[hy+1:], b.upperIDs())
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

// mixedToken says whether v has a capital letter, a small letter and a digit, as a random token of a large
// alphabet has and a name of words joined by hyphens has not.
func mixedToken(v string) bool {
	return strings.ContainsAny(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") && strings.ContainsAny(v, "abcdefghijklmnopqrstuvwxyz") &&
		strings.ContainsAny(v, "0123456789")
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// wholeID says whether v is an opaque id AWS generates, and how to rebuild one like it.
func wholeID(v string) (apiSpecID, bool) { return wholeIDOf(v, true) }

// wholeID is wholeID for the builder's own service (see idKindOf).
func (b *apiSpecBuilder) wholeID(v string) (apiSpecID, bool) { return wholeIDOf(v, b.upperIDs()) }

// upperIDs says whether the service's ids may be capitals and digits mixed (Route 53's).
func (b *apiSpecBuilder) upperIDs() bool { return b.service == "route53" }

func wholeIDOf(v string, upper bool) (apiSpecID, bool) {
	if specUUID.MatchString(v) {
		return apiSpecID{Kind: "uuid"}, true
	}
	if k, ok := idKindOf(v, upper); ok {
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
	if specDirectoryID.MatchString(v) {
		return apiSpecID{Prefix: "d-", Kind: "hex", N: len(v) - 2}, true
	}
	if i := strings.LastIndexByte(v, '-'); i > 0 && i+1 < len(v) && specPrefix.MatchString(v[:i]) && !strings.Contains(v[:i], specMarker) {
		if k, ok := idKindOf(v[i+1:], upper); ok {
			return apiSpecID{Prefix: v[:i+1], Kind: k, N: len(v) - i - 1}, true
		}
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
	if _, classified := idKindOf(v[:n], false); classified { // a long token is never an upper id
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
func idKind(run string) (string, bool) { return idKindOf(run, true) }

// idKindOf is idKind for one service's builder: upper-case ids (capitals and digits mixed) are Route 53's alone.
// Another service's run of capitals and digits (a request id in a message) stays as the reviewed text has it.
func idKindOf(run string, upper bool) (string, bool) {
	switch {
	case specDigits.MatchString(run) && len(run) != 12 && len(run) <= 20 && run[0] != '0':
		// Digits alone that read as a number (twelve are an account; twenty at most, a 64-bit integer): a revision,
		// not hex. A run of zeros is a made-up id of the service's own alphabet (bgd-0000000000000000), and a longer
		// run a digest that happens to hold no letter.
		return "digits", true
	case specHexRun.MatchString(run):
		return "hex", true
	case specBase32.MatchString(run):
		return "base32", true
	case specHexUpper.MatchString(run):
		return "HEX", true
	case upper && specUpper.MatchString(run) && upperRun(run):
		return "upper", true
	case specDigits.MatchString(run) && len(run) != 12: // twelve digits are an account
		return "digits", true
	case specLower.MatchString(run) && lowerRun(run):
		return "lower", true
	}
	return "", false
}

// upperRun says whether an upper-case run mixes letters and digits, three of each at least, as Route 53's ids
// do: a word in capitals (an enum value) is no id.
func upperRun(s string) bool {
	digits := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			digits++
		}
	}
	return digits >= 3 && len(s)-digits >= 3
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
	// Preserve the type prefix of Route 53 change, delegation set, and hosted zone IDs.
	if b.service == "route53" && p.Kind == "upper" && p.Prefix == "" && strings.ContainsRune("CNZ", rune(v[0])) {
		p.Prefix, p.N = v[:1], p.N-1
	}
	id := fmt.Sprintf("{i%d}", len(b.ids)+1)
	b.ids[v] = id
	b.idPat[v] = p
	b.idKey[v] = key
	b.idOrder = append(b.idOrder, v)
	return id
}

// unbindIDs forgets the ids bound after the first n, in the order of the build.
func (b *apiSpecBuilder) unbindIDs(n int) {
	for _, v := range b.idOrder[n:] {
		delete(b.ids, v)
		delete(b.idPat, v)
		delete(b.idKey, v)
	}
	b.idOrder = b.idOrder[:n]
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
		if typed && b.names[head] == "" && b.isLiteral(tail) {
			// A public constant behind its type (a foundation-model id: foundation-model/amazon.nova-micro-v1:0)
			// is kept whole: its dots and colons would split it into words no single token places, and it is the
			// same constant the review approves wherever else it stands, so it is never a bound name here. A head
			// that is a name of the run is no type (S3's bucket before a literal key prefix, bucket/docs/).
			parts[5] = head + "/" + tail
			return strings.Join(parts, ":")
		}
		if typed {
			if r, reviewed := b.review.Text[tail]; reviewed {
				// A reviewed replacement wins over the shape of an id: the organization an account belongs to is one
				// for every run (AWS Organizations' o-..., replaced by the documentation's example), not an id drawn
				// anew, and the other ARNs that name it inside their path get the same replacement.
				parts[5] = head + "/" + strings.ReplaceAll(b.placement(r), "\x00", "")
				return strings.Join(parts, ":")
			}
			if p, isID := b.wholeID(tail); isID {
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

// message is the template of a captured errorMessage: the caller, the action (<the record's API>:<operation>), the
// account, ARNs, names and ids become placeholders. The rest is the service's own text, and it must be in the
// reviewed messages.
func (b *apiSpecBuilder) message(msg, caller, action string) string {
	out := msg
	if caller != "" {
		out = replaceBound(out, caller, "\x00{caller}\x00")
	}
	out = replaceBound(out, action, "\x00{action}\x00")
	out = b.bindMessageNames(out)                                   // before the bound names: a name that holds another (a role named after the run) is one name
	out = specARN.ReplaceAllStringFunc(out, func(a string) string { // and before them too: an ARN's resource is one name when only a message names it
		// An ARN that ends a sentence is followed by its full stop, which is the message's, not the ARN's.
		t := strings.TrimRight(a, ".")
		return b.arn(t) + a[len(t):]
	})
	out = b.replaceNames(out)
	out = b.replaceCallerSessions(out, "errorMessage")
	out = specB64URL.ReplaceAllStringFunc(out, func(w string) string { // an EC2 denial's encoded authorization failure message
		return "\x00" + b.bindID(w, apiSpecID{Kind: "b64url", N: len(w)}, "errorMessage") + "\x00"
	})
	out = b.replaceText(out)
	// A UUID is bound whole before the accounts are replaced: a service names a resource in a message as a UUID
	// whose last block is an account id (an RDS integration), and it is one id, not an account and a fragment.
	out = specUUIDAny.ReplaceAllStringFunc(out, func(u string) string {
		return "\x00" + b.bindID(u, apiSpecID{Kind: "uuid"}, "errorMessage") + "\x00"
	})
	out = b.replaceAccounts(out)
	out = b.replaceRegions(out)
	out = b.replacePrefixedIDs(out, "errorMessage")
	out = specWord.ReplaceAllStringFunc(out, func(w string) string {
		// A reviewed constant shaped like an id stays (route53resolver, the service in an ARN) in Route 53's messages;
		// Bedrock's made-up probe ids, literals where a record names them whole, are bound as ids in a message.
		if w[0] == 0 || b.isLiteral(w) && strings.HasPrefix(b.service, "route53") {
			return w
		}
		if specAcct.MatchString(w) {
			return "\x00" + b.accountRef(w) + "\x00"
		}
		if p, ok := b.wholeID(w); ok {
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
	r.Ignored = append(r.Ignored, b.ignored...)
	sort.Strings(r.Ignored)
	return r
}

// leak fails when the spec still carries a value of the capture: an account id, a UUID, the harness's marker, an
// address of the internet or a captured name.
func (b *apiSpecBuilder) leak(s string) error {
	mask := func(m string) string { return specAny12.ReplaceAllString(m, "<account>") }
	switch {
	case publicIPv4(s) != "":
		return errors.New("a public address is left in the spec")
	case specAny12.MatchString(s):
		return fmt.Errorf("a 12-digit number is left in the spec: %s", mask(context(s, specAny12)))
	case specUUIDAny.MatchString(s):
		return fmt.Errorf("a UUID is left in the spec: %s", context(s, specUUIDAny))
	case strings.Contains(s, specMarker):
		return fmt.Errorf("the capture's own marker is left in the spec: %s", context(s, regexp.MustCompile(specMarker)))
	case apispec.RoutableAddress(s) != "":
		// An address of the internet (an Elastic IP, an Amazon-provided IPv6 block) is the capture's: the review
		// replaces it with a documentation one. Private, unspecified and documentation addresses stay.
		return fmt.Errorf("an address a network routes is left in the spec: %s",
			mask(context(s, regexp.MustCompile(regexp.QuoteMeta(apispec.RoutableAddress(s))))))
	}
	for _, n := range b.nameBound {
		if re := nameWord(n); re.MatchString(s) {
			return fmt.Errorf("a captured name is left in the spec: %s", mask(context(s, re)))
		}
	}
	return nil
}

// specIPv4Any finds an IPv4 address anywhere, not inside a longer dotted run or after a letter (a version).
var specIPv4Any = regexp.MustCompile(`(?:^|[^0-9A-Za-z.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})`)

// specDocNets are the address blocks reserved for documentation (RFC 5737): what a spec writes for an address.
var specDocNets = []*net.IPNet{
	{IP: net.IPv4(192, 0, 2, 0), Mask: net.CIDRMask(24, 32)},
	{IP: net.IPv4(198, 51, 100, 0), Mask: net.CIDRMask(24, 32)},
	{IP: net.IPv4(203, 0, 113, 0), Mask: net.CIDRMask(24, 32)},
}

// publicIPv4 is the first public IPv4 address in s, or "": a capture's caller address (the harness's own, as an
// EKS cluster's publicAccessCidrs logs it) is no value to keep. Private, loopback, link-local, unspecified and
// documentation addresses are not the capture's.
func publicIPv4(s string) string {
	for _, m := range specIPv4Any.FindAllStringSubmatchIndex(s, -1) {
		start, end := m[2], m[3]
		if end < len(s) && (s[end] == '.' || s[end] >= '0' && s[end] <= '9') {
			continue
		}
		ip := net.ParseIP(s[start:end])
		if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() ||
			slices.ContainsFunc(specDocNets, func(n *net.IPNet) bool { return n.Contains(ip) }) {
			continue
		}
		return s[start:end]
	}
	return ""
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

// replaceLocalClocks places a zone-less ISO 8601 time inside a template (a DynamoDB stream label in a stream ARN)
// as {time-local}. A time with a zone is left as it was before (its date placed alone), and the zone-less pattern
// never cuts it short.
func replaceLocalClocks(s string) string {
	var out strings.Builder
	last := 0
	for _, m := range specClockLocal.FindAllStringIndex(s, -1) {
		if m[1] < len(s) && strings.ContainsRune("Z+-", rune(s[m[1]])) {
			continue
		}
		out.WriteString(s[last:m[0]])
		out.WriteString("\x00{time-local}\x00")
		last = m[1]
	}
	out.WriteString(s[last:])
	return out.String()
}

// reviewedPath says whether the review places an ARN whose resource is a path (an S3 object or prefix, a log
// group, a role under its path) as text: its parts are not names of their own. A reviewed ARN without a path
// (an SNS topic's) still binds its name.
func (b *apiSpecBuilder) reviewedPath(arn string) bool {
	_, reviewed := b.review.Text[arn]
	parts := strings.SplitN(arn, ":", 6)
	return reviewed && len(parts) == 6 && strings.Contains(parts[5], "/")
}

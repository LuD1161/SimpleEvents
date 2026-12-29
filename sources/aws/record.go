package aws

import (
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// resType maps Terraform resource kinds to CloudTrail resource types.
var resType = map[string]string{
	"aws_s3_bucket": "AWS::S3::Bucket", "aws_security_group": "AWS::EC2::SecurityGroup", "aws_iam_role": "AWS::IAM::Role",
	"aws_lambda_function": "AWS::Lambda::Function", "aws_ssm_parameter": "AWS::SSM::Parameter",
	"aws_cloudtrail": "AWS::CloudTrail::Trail", "aws_instance": "AWS::EC2::Instance",
	"aws_states_state_machine": "AWS::StepFunctions::StateMachine",
}

// ErrInfo is an errorCode and errorMessage pair: the call failed. Most services log responseElements as null
// then, so a failed call leaves Response out; KMS names the key it was asked about (CreateAlias:
// AlreadyExistsException), and a record of an API run keeps the response its spec shows. A service event may say
// why it failed with the message alone (Secrets Manager's RotationFailed has no errorCode).
type ErrInfo struct{ Code, Message string }

// Call describes one CloudTrail record and its ground truth, for Event.
type Call struct {
	Source, Name, Region, Account string
	Res                           *sdk.Resource // the resource written to, listed in `resources`; decides managed
	Params, Response              map[string]any
	Resources                     []any // explicit `resources`, used when Res is nil
	ReadOnly                      bool
	Data                          bool // a data event (eventCategory Data, managementEvent false): Lambda's Invoke, as an API run's spec says
	Err                           *ErrInfo
	EventType                     string // AwsApiCall (default), AwsConsoleSignIn or AwsServiceEvent
	Extra                         map[string]any
	RequestID                     string   // a requestID the service composed (a batch call's children carry its own): used as it is; empty, one is drawn
	Keyset                        []string // the keys the captured record had (an API run's spec): the record is shaped to them; nil, as record builds it
	Truth                         bool     // a captured record (Keyset) that still gets its timeline truth from the table (machine noise)
	Endpoint                      string   // the vpcEndpointId and vpcEndpointAccountId a record of an API run logs, when the capture's are not the service it came through (AWS Internal)
	APIVersion                    string   // the apiVersion a record of an API run logs when its keyset has one (CloudWatch Logs: 20140328; EventBridge: 2015-10-07)
	Host                          string   // the clientProvidedHostHeader of a record of an API run when the capture's is not the eventSource's own endpoint (an instance's agent on SSM's message gateway); empty, the service's own
	Scenario, Incident            string
	Story, Person                 string // story events: the story id and the email linking the person across sources
	Detections                    []string
}

// ddbRequestIDAlphabet is the alphabet of a DynamoDB requestID: base32hex (0-9A-V), as DynamoDB's CloudTrail
// records log a 52-character requestID (not a UUID).
const ddbRequestIDAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV"

// requestID returns the record's requestID. Amazon S3 records carry the 16-character uppercase hexadecimal request
// id S3 returns (x-amz-request-id), as in the examples at
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-understanding-s3-entries.html; DynamoDB
// logs a 52-character base32hex id; other services use a UUID. The first branches draw two 64-bit values, so the
// choice never shifts the RNG for later draws, and a record whose requestID the service composed draws one all the same.
func requestID(c *sdk.Ctx, source string) string {
	switch source {
	case "s3.amazonaws.com":
		hi, _ := c.RNG.Uint64(), c.RNG.Uint64()
		return fmt.Sprintf("%016X", hi)
	case "dynamodb.amazonaws.com":
		b := make([]byte, 52)
		for i := range b {
			b[i] = ddbRequestIDAlphabet[c.RNG.IntN(len(ddbRequestIDAlphabet))]
		}
		return string(b)
	}
	return c.UUID()
}

// record builds the CloudTrail record. eventVersion is 1.11, the current version AWS documents (CloudTrail record contents).
func record(c *sdk.Ctx, ts float64, a *Actor, k *Call) map[string]any {
	eventType := k.EventType
	if eventType == "" {
		eventType = "AwsApiCall"
	}
	ident := cloneMap(a.Identity)
	if at := sub(sub(ident, "sessionContext"), "attributes"); at != nil && at["creationDate"] == "" {
		// Real session records always say when the session began. The start is fixed on the actor's first call,
		// minutes to hours before it, and reused for the rest of that session.
		if a.started == "" {
			a.started = sdk.ISO(ts-c.Uniform(300, 4*3600), false)
		}
		at["creationDate"] = a.started
	}
	rec := map[string]any{
		"eventVersion": "1.11", "userIdentity": ident, "eventTime": sdk.ISO(ts, false), "eventSource": k.Source,
		"eventName": k.Name, "awsRegion": k.Region, "sourceIPAddress": a.IP, "userAgent": userAgent(c, a, k.Source, k.Name),
		"requestParameters": nilMap(k.Params), "responseElements": nilMap(k.Response),
		"requestID": requestID(c, k.Source), "eventID": c.UUID(), "readOnly": k.ReadOnly,
		"eventType": eventType, "managementEvent": true, "recipientAccountId": k.Account, "eventCategory": "Management",
	}
	if k.Data {
		rec["managementEvent"], rec["eventCategory"] = false, "Data"
	}
	if k.Err != nil {
		if k.Err.Code != "" {
			rec["errorCode"] = k.Err.Code
		}
		if k.Err.Message != "" {
			rec["errorMessage"] = k.Err.Message // IAM logs GetCredentialReport's CredentialReportNotReadyException with the code alone
		}
	}
	if len(k.Resources) > 0 {
		rec["resources"] = k.Resources
	}
	switch {
	case eventType == "AwsServiceEvent" && k.RequestID == "" && !slices.Contains(k.Keyset, "requestID"):
		delete(rec, "requestID") // the service's own action, not an API request: KMS's RotateKey logs none (EC2's events carry one: the call's own, or a UUID of their own)
	case k.RequestID != "":
		rec["requestID"] = k.RequestID // composed by the service: the children of a batch call carry the call's own, a rotation names the secret
	}
	for ek, v := range k.Extra { // order does not matter: each key is set independently
		rec[ek] = v
	}
	// Console behaviour, from AWS's CloudTrail record contents and console sign-in event docs:
	//   - sign-in records (eventType AwsConsoleSignIn) always carry tlsDetails, with the sign-in host as the host
	//     header, and never carry sessionCredentialFromConsole (that flag marks API calls made from a console session);
	//   - API calls from a console session carry sessionCredentialFromConsole, and tlsDetails only when an external
	//     client made the call. Console-proxied calls omit it, and this generator models only those.
	signIn := eventType == "AwsConsoleSignIn"
	if a.Console && !signIn {
		rec["sessionCredentialFromConsole"] = "true"
	}
	switch {
	case signIn:
		rec["tlsDetails"] = map[string]any{"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256",
			"clientProvidedHostHeader": signInHost}
	case a.Kind != "service" && !a.Console:
		host := apiHost(k.Source, k.Region)
		if k.Host != "" {
			host = k.Host
		}
		rec["tlsDetails"] = map[string]any{"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256", "clientProvidedHostHeader": host}
	}
	addShape(c, ts, a, k, rec)
	if k.Keyset != nil {
		apiRunKeys(c, rec, a, k)
	}
	return rec
}

// apiVersions is the apiVersion a service writes in its records, the version of its API without hyphens: CloudWatch
// Logs logs 20140328 (its API version 2014-03-28) on every call, as the CloudWatch coverage capture shows for the
// log group and scheduled query calls around a log alarm.
var apiVersions = map[string]string{"logs.amazonaws.com": "20140328"}

// apiRunKeys shapes a record of an API run to the keys the captured record had (the spec's keyset): a key of the
// keyset the record lacks is filled here, and a key the record has that the capture's lacked is dropped.
// TestAPIRunKeysets holds the two to each other for every spec, so nothing is dropped in practice.
func apiRunKeys(c *sdk.Ctx, rec map[string]any, a *Actor, k *Call) {
	keys := k.Keyset
	keep := make(map[string]bool, len(keys))
	for _, key := range keys {
		keep[key] = true
		if _, ok := rec[key]; ok {
			continue
		}
		switch key {
		case "sharedEventID":
			rec[key] = c.UUID() // a record that went through a service's endpoint, as the capture shows with vpcEndpointId
		case "apiVersion":
			// The API version the service logs a call under (CloudWatch Logs: 20140328, its model's date): the spec's
			// own API's, else a known one of another service's (Logs' records in CloudWatch's run).
			v := firstNonEmpty(k.APIVersion, apiVersions[k.Source])
			if v == "" {
				panic("aws: " + k.Name + " has apiVersion without its service's model version")
			}
			rec[key] = v
		case "tlsDetails":
			// A service-linked role's own code calling over the service's public endpoint (EC2 Instance Connect
			// with its SDK): the TLS session of any SDK client, to the service's regional endpoint.
			host := apiHost(k.Source, k.Region)
			if k.Host != "" {
				host = k.Host
			}
			rec[key] = map[string]any{"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256", "clientProvidedHostHeader": host}
		case "requestID":
			// A service's own event that names a request of its own, neither the call's nor one it composed (EC2's
			// CreateVpcResourceCreation after a CreateVpc): a UUID drawn for it.
			rec[key] = c.UUID()
		case "vpcEndpointId", "vpcEndpointAccountId":
			// A call to KMS that came through a service: the record names the service as the endpoint the request
			// came through (Secrets Manager), or AWS Internal, as the spec says of a service whose frontend made
			// the call (EC2's).
			via := k.Endpoint
			if via == "" {
				via, _ = a.Identity["invokedBy"].(string)
			}
			if via == "" {
				panic("aws: " + k.Name + " has vpcEndpointId without a service it came through")
			}
			rec[key] = via
		case "errorMessage":
			if k.Err == nil {
				panic("aws: " + k.Name + " has errorMessage without an error")
			}
			if k.Err.Message == "" {
				action := strings.ReplaceAll(hostPrefix(k.Source), "-", "") + ":" + k.Name
				rec[key] = fmt.Sprintf("User: %s is not authorized to perform: %s because no identity-based policy allows the %s action", str(sub(rec, "userIdentity"), "arn"), action, action)
			} else {
				rec[key] = k.Err.Message
			}
		default:
			panic("aws: " + k.Name + " has a key the engine does not fill: " + key)
		}
	}
	for key := range rec {
		if !keep[key] {
			delete(rec, key)
		}
	}
}

// userAgent is the user agent of a's call to source's API name: the client's configured user agent
// (aws.user_agents) plus the part naming the service, in the order each client writes it.
//   - aws-sdk-go-v2 (scripts, workloads, the platform, and Terraform after its APN prefix): os, lang and md
//     metadata, then exec-env/ when AWS_EXECUTION_ENV is set, then api/<service id>#<module version> from the
//     service client (aws/middleware/user_agent.go and each service's api_client.go).
//   - AWS SDK for JavaScript v3: its sections, then api/<service id>#<client version> (util-user-agent-node).
//   - AWS CLI v2: its metadata, then md/command#<command>.<subcommand>, the command lineage
//     (awscli/utils.py add_command_lineage_to_user_agent_extra).
func userAgent(c *sdk.Ctx, a *Actor, source, name string) string {
	u := c.World.AWS.UserAgents
	svc := hostPrefix(source)
	switch a.UA {
	case cliUA:
		cmd := svc
		if svc == "s3" {
			cmd = "s3api" // the S3 API calls (aws s3 is the high-level file commands)
		}
		return u.CLI + " md/command#" + cmd + "." + kebab(apiName(name))
	case sdkUA:
		return goUA(u, a.ExecEnv, svc)
	case tfUA:
		return u.Terraform + " " + goUA(u, "", svc)
	case jsUA:
		v, _, _ := strings.Cut(strings.TrimPrefix(u.SDKJS, "aws-sdk-js/"), " ")
		return u.SDKJS + " api/" + svc + "#" + v
	case consoleUA:
		return u.Console
	}
	return a.UA
}

// goUA is the aws-sdk-go-v2 user agent of a call to svc.
func goUA(u cfg.AWSUserAgents, execEnv, svc string) string {
	ua := u.SDKGo
	if execEnv != "" {
		ua += " exec-env/" + execEnv
	}
	for _, m := range u.SDKGoModules {
		if m.Service == svc {
			return ua + " api/" + m.API + "#" + m.Version
		}
	}
	return ua
}

// apiName is an event name without the API version suffix some services log (Lambda's ListFunctions20150331,
// GetFunction20150331v2): the operation's name.
func apiName(name string) string {
	if i := strings.IndexAny(name, "0123456789"); i > 0 {
		return name[:i]
	}
	return name
}

// kebab turns an operation name into the CLI's subcommand (DescribeInstances: describe-instances, ListMFADevices:
// list-mfa-devices), the way botocore's xform_name does.
func kebab(s string) string {
	r := []rune(s)
	var b strings.Builder
	for i, ch := range r {
		if i > 0 && unicode.IsUpper(ch) && (unicode.IsLower(r[i-1]) || unicode.IsDigit(r[i-1]) ||
			(unicode.IsUpper(r[i-1]) && i+1 < len(r) && unicode.IsLower(r[i+1]))) {
			b.WriteByte('-')
		}
		b.WriteRune(unicode.ToLower(ch))
	}
	return b.String()
}

// signInHost is the Host header on global console sign-in records in the AWS documentation examples.
const signInHost = "signin.aws.amazon.com"

func hostPrefix(src string) string {
	prefix, _, _ := strings.Cut(src, ".")
	return prefix
}

// nilMap keeps an absent block as a JSON null instead of a typed nil map.
func nilMap(m map[string]any) any {
	if m == nil {
		return nil
	}
	return m
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if sub, ok := v.(map[string]any); ok {
			v = cloneMap(sub)
		}
		out[k] = v
	}
	return out
}

// Event builds one CloudTrail record and its ground-truth label.
func Event(c *sdk.Ctx, ts float64, a *Actor, k Call) sdk.Ev {
	if k.Res != nil {
		k.Resources = []any{map[string]any{"accountId": k.Account, "type": resType[k.Res.Kind], "ARN": k.Res.ARN}}
	}
	rec := record(c, ts, a, &k)
	write := !k.ReadOnly && k.Err == nil && k.EventType != "AwsConsoleSignIn" // a sign-in is not a change; a service event (a key rotated) is
	var det []string
	if write || k.EventType == "AwsConsoleSignIn" {
		det = k.Detections
	}
	lab := sdk.NewLabel(rec["eventID"].(string), Kind, sdk.LabelOpts{
		Scenario: k.Scenario, Incident: k.Incident, Write: write, Attribution: a.Attribution,
		Story: k.Story, Person: k.Person,
		Managed: k.Res != nil && k.Res.Managed, CI: a.Kind == "ci", Console: a.Console, Platform: a.Kind == "platform", Detections: det})
	e := sdk.Ev{TS: ts, Source: Kind, Record: rec, Label: lab, Account: k.Account, Region: k.Region}
	// Every successful write carries its timeline truth (truth.go). A writer that knows more (a change story, the
	// credential plan, a scenario file) sets Ev.Changes itself afterwards. An API run's writes are not covered yet:
	// their records replay captures whose entities the table does not read (docs/timeline-truth.md). Machine
	// noise replays captured records too, of calls the table reads (Truth).
	if write && (k.Keyset == nil || k.Truth) {
		e.Changes = autoChanges(c, a, &k, rec["eventID"].(string))
	}
	return e
}

func consoleLogin(c *sdk.Ctx, ts float64, a *Actor, account, scenario, incident string, det ...string) sdk.Ev {
	return Event(c, ts, a, Call{Source: "signin.amazonaws.com", Name: "ConsoleLogin", Region: "us-east-1", Account: account,
		Response: map[string]any{"ConsoleLogin": "Success"}, EventType: "AwsConsoleSignIn",
		Extra:    map[string]any{"additionalEventData": map[string]any{"MobileVersion": "No", "MFAUsed": "Yes"}},
		Scenario: scenario, Incident: incident, Detections: det})
}

// apiHost is the endpoint host a client calls for source in region. IAM is a global service with the single
// endpoint iam.amazonaws.com (the IAM CloudTrail examples show it as clientProvidedHostHeader:
// https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html). Route 53 also uses a global
// endpoint (https://docs.aws.amazon.com/general/latest/gr/r53.html). Other services use regional endpoints.
func apiHost(source, region string) string {
	if source == "iam.amazonaws.com" || source == "route53.amazonaws.com" {
		return source
	}
	return hostPrefix(source) + "." + region + ".amazonaws.com"
}

// apiVersionDashed are the services whose records write their API version as the model's date with its hyphens
// (EventBridge: 2015-10-07, DynamoDB: 2012-08-10, Route 53: 2013-04-01); the others drop them (CloudWatch Logs: 20140328).
var apiVersionDashed = map[string]bool{"events.amazonaws.com": true, "dynamodb.amazonaws.com": true, "route53.amazonaws.com": true}

package aws

import (
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// resType maps Terraform resource kinds to CloudTrail resource types.
var resType = map[string]string{
	"aws_s3_bucket": "AWS::S3::Bucket", "aws_security_group": "AWS::EC2::SecurityGroup", "aws_iam_role": "AWS::IAM::Role",
	"aws_lambda_function": "AWS::Lambda::Function", "aws_ssm_parameter": "AWS::SSM::Parameter",
	"aws_cloudtrail": "AWS::CloudTrail::Trail", "aws_instance": "AWS::EC2::Instance",
}

// ErrInfo is an errorCode and errorMessage pair: the call failed and has no responseElements.
type ErrInfo struct{ Code, Message string }

// Call describes one CloudTrail record and its ground truth, for Event.
type Call struct {
	Source, Name, Region, Account string
	Res                           *world.Resource // the resource written to, listed in `resources`; decides managed
	Params, Response              map[string]any
	Resources                     []any // explicit `resources`, used when Res is nil
	ReadOnly                      bool
	Err                           *ErrInfo
	EventType                     string // AwsApiCall (default) or AwsConsoleSignIn
	Extra                         map[string]any
	Scenario, Incident            string
	Story, Person                 string // story events: the story id and the email linking the person across sources
	Detections                    []string
}

// record builds the CloudTrail record. eventVersion is 1.10, as in recent real records.
func record(c *core.Ctx, ts float64, a *Actor, k *Call) map[string]any {
	eventType := k.EventType
	if eventType == "" {
		eventType = "AwsApiCall"
	}
	ident := cloneMap(a.Identity)
	if at := sub(sub(ident, "sessionContext"), "attributes"); at != nil && at["creationDate"] == "" {
		// Real session records always say when the session began. The start is fixed on the actor's first call,
		// minutes to hours before it, and reused for the rest of that session.
		if a.started == "" {
			a.started = core.ISO(ts-c.Uniform(300, 4*3600), false)
		}
		at["creationDate"] = a.started
	}
	rec := map[string]any{
		"eventVersion": "1.10", "userIdentity": ident, "eventTime": core.ISO(ts, false), "eventSource": k.Source,
		"eventName": k.Name, "awsRegion": k.Region, "sourceIPAddress": a.IP, "userAgent": a.UA,
		"requestParameters": nilMap(k.Params), "responseElements": nilMap(k.Response),
		"requestID": c.UUID(), "eventID": c.UUID(), "readOnly": k.ReadOnly,
		"eventType": eventType, "managementEvent": true, "recipientAccountId": k.Account, "eventCategory": "Management",
	}
	if k.Err != nil {
		rec["errorCode"], rec["errorMessage"], rec["responseElements"] = k.Err.Code, k.Err.Message, nil
	}
	if len(k.Resources) > 0 {
		rec["resources"] = k.Resources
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
		rec["tlsDetails"] = map[string]any{"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256",
			"clientProvidedHostHeader": hostPrefix(k.Source) + "." + k.Region + ".amazonaws.com"}
	}
	return rec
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
func Event(c *core.Ctx, ts float64, a *Actor, k Call) core.Ev {
	if k.Res != nil {
		k.Resources = []any{map[string]any{"accountId": k.Account, "type": resType[k.Res.Kind], "ARN": k.Res.ARN}}
	}
	rec := record(c, ts, a, &k)
	write := !k.ReadOnly && k.Err == nil && (k.EventType == "" || k.EventType == "AwsApiCall") // a sign-in is not a change
	var det []string
	if write || k.EventType == "AwsConsoleSignIn" {
		det = k.Detections
	}
	lab := core.NewLabel(rec["eventID"].(string), Kind, core.LabelOpts{
		Scenario: k.Scenario, Incident: k.Incident, Write: write, Attribution: a.Attribution,
		Story: k.Story, Person: k.Person,
		Managed: k.Res != nil && k.Res.Managed, CI: a.Kind == "ci", Console: a.Console, Platform: a.Kind == "platform", Detections: det})
	return core.Ev{TS: ts, Source: Kind, Record: rec, Label: lab, Account: k.Account, Region: k.Region}
}

func consoleLogin(c *core.Ctx, ts float64, a *Actor, account, scenario, incident string, det ...string) core.Ev {
	return Event(c, ts, a, Call{Source: "signin.amazonaws.com", Name: "ConsoleLogin", Region: "us-east-1", Account: account,
		Response: map[string]any{"ConsoleLogin": "Success"}, EventType: "AwsConsoleSignIn",
		Extra:    map[string]any{"additionalEventData": map[string]any{"MobileVersion": "No", "MFAUsed": "Yes"}},
		Scenario: scenario, Incident: incident, Detections: det})
}

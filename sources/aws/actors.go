package aws

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Client kinds of an Actor's UA. record builds the user agent of each call from aws.user_agents in the
// configuration, because SDK and CLI user agents name the service called (see userAgent). Any other UA value (an
// AWS service's DNS name) is used as it is.
const (
	cliUA     = "aws-cli"
	tfUA      = "terraform"
	consoleUA = "console"
	sdkUA     = "aws-sdk-go-v2"
	jsUA      = "aws-sdk-js"
)

// Actor is who makes an API call: the userIdentity block, where the call comes from and what a perfect system
// would conclude about who it was.
type Actor struct {
	Kind        string // sso | ci | iam_user | service | platform | root | assumed | saml | saml_session | federated | iam_session
	Identity    map[string]any
	IP, UA      string // UA: a client kind (cliUA, sdkUA, ...) or a literal user agent
	ExecEnv     string // aws-sdk-go-v2 callers: the AWS_EXECUTION_ENV the SDK reports (exec-env/), "" for none
	Attribution sdk.Attribution
	Console     bool // a console session: API calls get sessionCredentialFromConsole and no tlsDetails; sign-in records get tlsDetails (see record)
	AccessKey   string
	started     string    // when the session began; stamped on first use when the identity has no creationDate yet
	account     string    // the account a caller works in when its identity names none (a SAML user of an API run, a service acting as itself)
	dead        deadState // why the key is not active (credential plan), credValid when it is: a dead call leaves no record
	named       bool      // a CI session whose name follows the gha@<owner>@<repo>@<commit> convention (githubSessionName)
	// workload is the Kubernetes service account a pod's session belongs to, when session, the event id of the
	// AssumeRoleWithWebIdentity record that issued its key, is in the log; both "" otherwise (eks.go).
	workload, session string
}

// key returns a visibly fake access key id. AWS's documented example keys use the same EXAMPLE marker.
func key(c *sdk.Ctx, temp bool) string {
	prefix := "AKIA"
	if temp {
		prefix = "ASIA"
	}
	return prefix + "EXAMPLE" + c.B32(9)
}

func roleID(c *sdk.Ctx) string { return "AROA" + "EXAMPLE" + c.B32(10) }

func attrs(creation, mfa string) map[string]any {
	return map[string]any{"creationDate": creation, "mfaAuthenticated": mfa}
}

func issuer(typ, principalID, arn, account, name string) map[string]any {
	return map[string]any{"type": typ, "principalId": principalID, "arn": arn, "accountId": account, "userName": name}
}

// SSO is a person signed in through IAM Identity Center with a permission set, in a fresh session from a fresh
// address: what scenarios use. console selects the browser session (API calls: sessionCredentialFromConsole, no
// tlsDetails) over the CLI. Baseline traffic uses baselineSSO.
func SSO(c *sdk.Ctx, person sdk.Person, account, permset string, console bool) *Actor {
	rid, k := roleID(c), key(c, true)
	return ssoActor(person, account, permset, console, rid, k, c.IPIn(c.World.Net.People), c.World.PermissionSets[permset])
}

// baselineSSO is a person's everyday IAM Identity Center session. The role id belongs to the role and never
// changes; the access key lasts one session (aws.baseline.session_hours, offset per person so sessions do not
// all roll over at once), and the address is the person's address of the day (sdk.HomeIP). So routine traffic
// does not look like a new key or a new address every call.
func baselineSSO(c *sdk.Ctx, ts float64, person sdk.Person, account, permset string, console bool) *Actor {
	role := ssoRole(c, permset)
	length := c.World.AWSBaseline.SessionHours * 3600
	offset := float64(c.Stable("sso-offset", person.Handle) % uint64(length))
	n := math.Floor((ts + offset) / length)
	mode := "cli"
	if console {
		mode = "console"
	}
	rid := "AROA" + "EXAMPLE" + c.StableB32(10, "role-id", account, role)
	k := "ASIA" + "EXAMPLE" + c.StableB32(9, "sso-key", person.Handle, account, permset, mode, strconv.FormatFloat(n, 'f', 0, 64))
	a := ssoActor(person, account, permset, console, rid, k, sdk.HomeIP(c, person, ts), c.World.PermissionSets[permset])
	a.started = sdk.ISO(n*length-offset, false)
	return a
}

func ssoRole(c *sdk.Ctx, permset string) string {
	return "AWSReservedSSO_" + permset + "_" + c.World.PermissionSets[permset]
}

func ssoActor(person sdk.Person, account, permset string, console bool, rid, k, ip, setID string) *Actor {
	role := "AWSReservedSSO_" + permset + "_" + setID
	ident := map[string]any{
		"type": "AssumedRole", "principalId": rid + ":" + person.Email(),
		"arn":       "arn:aws:sts::" + account + ":assumed-role/" + role + "/" + person.Email(),
		"accountId": account, "accessKeyId": k,
		"sessionContext": map[string]any{
			"sessionIssuer": issuer("Role", rid, "arn:aws:iam::"+account+":role/aws-reserved/sso.amazonaws.com/"+role, account, role),
			"attributes":    attrs("", "false"),
		},
	}
	ua := cliUA
	if console {
		ua = consoleUA
	}
	return &Actor{Kind: "sso", Identity: ident, IP: ip, UA: ua, Console: console, AccessKey: k,
		Attribution: sdk.Attribution{Kind: "person", Value: person.Email(), Confidence: "high"}}
}

// ciSession is a GitHub Actions OIDC session lasting seconds: the AssumeRoleWithWebIdentity record plus the actor
// that follows it. Every later call by the actor carries the access key the record's response minted.
func ciSession(c *sdk.Ctx, ts float64, account string, repo sdk.CIRepo, seconds float64) (map[string]any, *Actor) {
	return webIdentitySession(c, ts, account, c.World.CIRole, repo, seconds, "")
}

// webIdentitySession is an OIDC session for a repository assuming roleName. Most generated CI uses the world CI
// role through ciSession; scenario files can name a role explicitly and use this constructor directly. A non-empty
// sessionName overrides the default GitHubActions / gha@<owner>@<repo>@<commit> session name.
func webIdentitySession(c *sdk.Ctx, ts float64, account, roleName string, repo sdk.CIRepo, seconds float64, sessionName string) (map[string]any, *Actor) {
	sub := sdk.GitHubSubject(c, repo) // plain or immutable per repository; the label keeps owner/name
	provider := "arn:aws:iam::" + account + ":oidc-provider/token.actions.githubusercontent.com"
	rid, k := roleID(c), key(c, true)
	// GitHubActions is the session name aws-actions/configure-aws-credentials sets unless the workflow names one.
	session, named := githubSessionName(c, repo.Repo)
	if sessionName != "" {
		session, named = sessionName, false
	} else if !named {
		session = "GitHubActions"
	}
	roleARN := "arn:aws:iam::" + account + ":role/" + roleName
	sessionARN := "arn:aws:sts::" + account + ":assumed-role/" + roleName + "/" + session
	attr := sdk.Attribution{Kind: "repo", Value: repo.Repo + "@" + repo.Ref, Confidence: "high"}
	ip := c.IPIn(c.World.Net.CI)
	assume := &Actor{Kind: "ci", IP: ip, UA: jsUA, Attribution: attr, Identity: map[string]any{
		"type": "WebIdentityUser", "principalId": provider + ":sts.amazonaws.com:" + sub, "userName": sub, "identityProvider": provider}}
	rec := record(c, ts, assume, &Call{Source: "sts.amazonaws.com", Name: "AssumeRoleWithWebIdentity", Region: "us-east-1", Account: account,
		Params: map[string]any{"webIdentityTokenId": c.UUID(), "roleArn": roleARN, "roleSessionName": session, "durationSeconds": int(seconds)},
		Response: map[string]any{
			"credentials":                 map[string]any{"accessKeyId": k, "expiration": sdk.ISO(ts+seconds, false)},
			"subjectFromWebIdentityToken": sub, "provider": provider, "audience": "sts.amazonaws.com",
			"assumedRoleUser": map[string]any{"assumedRoleId": rid + ":" + session, "arn": sessionARN}},
		Resources: []any{roleResource(account, roleARN)}, ReadOnly: true})
	actor := &Actor{Kind: "ci", IP: ip, UA: tfUA, Attribution: attr, AccessKey: k, named: named, Identity: map[string]any{
		"type": "AssumedRole", "principalId": rid + ":" + session, "arn": sessionARN, "accountId": account, "accessKeyId": k,
		"sessionContext": map[string]any{
			"sessionIssuer":       issuer("Role", rid, roleARN, account, roleName),
			"webIdFederationData": map[string]any{"federatedProvider": provider, "attributes": map[string]any{}},
			"attributes":          attrs(sdk.ISO(ts, false), "false"),
		}}}
	return rec, actor
}

// samlSession is a person's AssumeRoleWithSAML sign-in: the SAMLUser record (the IdP asserts the email) and the
// assumed-role actor whose calls follow. callerIP is the address the person signed in from.
func samlSession(c *sdk.Ctx, ts float64, account, roleName, email, sessionName string, seconds float64, callerIP string) (map[string]any, *Actor) {
	provider := "arn:aws:iam::" + account + ":saml-provider/ExampleIdP"
	rid, k := roleID(c), key(c, true)
	roleARN := "arn:aws:iam::" + account + ":role/" + roleName
	sessionARN := "arn:aws:sts::" + account + ":assumed-role/" + roleName + "/" + sessionName
	attr := sdk.Attribution{Kind: "person", Value: email, Confidence: "high"}
	caller := &Actor{Kind: "saml", IP: callerIP, UA: consoleUA, Attribution: attr, Identity: map[string]any{
		"type": "SAMLUser", "principalId": samlProviderID + ":" + email, "userName": email, "identityProvider": samlProviderID}}
	creds := sessionCreds(c, ts, k)
	creds["expiration"] = sdk.ISO(ts+seconds, false)
	rec := record(c, ts, caller, &Call{Source: "sts.amazonaws.com", Name: "AssumeRoleWithSAML", Region: "us-east-1", Account: account,
		Params: map[string]any{"roleArn": roleARN, "principalArn": provider, "samlAssertionID": "_" + c.Hex(32), "durationSeconds": int(seconds)},
		Response: map[string]any{"credentials": creds,
			"assumedRoleUser": map[string]any{"assumedRoleId": rid + ":" + sessionName, "arn": sessionARN},
			"subject":         email, "subjectType": "persistent", "issuer": "https://idp.example.com/saml",
			"audience": "https://signin.aws.amazon.com/saml", "nameQualifier": c.B32(28)},
		Resources: []any{roleResource(account, roleARN)}, ReadOnly: true})
	actor := &Actor{Kind: "saml_session", IP: callerIP, UA: cliUA, Attribution: attr, AccessKey: k, Identity: map[string]any{
		"type": "AssumedRole", "principalId": rid + ":" + sessionName, "arn": sessionARN, "accountId": account, "accessKeyId": k,
		"sessionContext": map[string]any{"sessionIssuer": issuer("Role", rid, roleARN, account, roleName),
			"attributes": attrs(sdk.ISO(ts, false), "false")}}}
	return rec, actor
}

// baselineIAMUser is the everyday caller behind a long-lived IAM user: one access key and one user id for the
// whole run, from one of identities.ips_per_iam_user addresses in networks.servers.
//
// With a credential plan (identities.lifecycle) the key is the one the plan says the caller (one address) holds at
// ts, and the actor may be dead: see signedUser.
func baselineIAMUser(c *sdk.Ctx, ts float64, user sdk.IamUser, account string) *Actor {
	n := uint64(max(1, c.World.Identities.IAMUserIPs))
	caller := c.Intn(int(n))
	if l := c.Lifecycle; l != nil {
		if a, ok := signedUser(c, l, user, account, caller, ts); ok {
			return a
		}
	}
	k := "AKIA" + "EXAMPLE" + c.StableB32(9, "iam-key", user.Name)
	i := strconv.FormatUint(uint64(caller), 10)
	return iamUserActor(user, account, k, c.StableIPIn(c.World.Net.Servers, "iam-ip", user.Name, i),
		"AIDA"+"EXAMPLE"+c.StableB32(10, "iam-user-id", user.Name))
}

func iamUserActor(user sdk.IamUser, account, k, ip, userID string) *Actor {
	attr := sdk.Attribution{Kind: "none", Confidence: "none"}
	if user.Owner != "" {
		attr = sdk.Attribution{Kind: "person", Value: user.Owner, Confidence: "low"}
	}
	return &Actor{Kind: "iam_user", IP: ip, UA: sdkUA, Attribution: attr, AccessKey: k, Identity: map[string]any{
		"type": "IAMUser", "principalId": userID, "arn": "arn:aws:iam::" + account + ":user/" + user.Name,
		"accountId": account, "accessKeyId": k, "userName": user.Name}}
}

// Service is an AWS service calling on a customer's behalf (invokedBy).
func Service(svc string) *Actor {
	return &Actor{Kind: "service", Identity: map[string]any{"type": "AWSService", "invokedBy": svc}, IP: svc, UA: svc,
		Attribution: sdk.Attribution{Kind: "aws_service", Value: svc, Confidence: "high"}}
}

// platform is the remediation tool under test, acting through its own role: it must never raise alerts.
func platform(c *sdk.Ctx, account string) *Actor {
	rid, k := roleID(c), key(c, true)
	return &Actor{Kind: "platform", IP: c.IPIn(c.World.Net.Platform), UA: sdkUA, AccessKey: k,
		Attribution: sdk.Attribution{Kind: "platform", Value: c.World.RemediationRole, Confidence: "high"},
		Identity: map[string]any{
			"type": "AssumedRole", "principalId": rid + ":remediation-bot",
			"arn":       "arn:aws:sts::" + account + ":assumed-role/" + c.World.RemediationRole + "/remediation-bot",
			"accountId": account, "accessKeyId": k,
			"sessionContext": map[string]any{
				"sessionIssuer": issuer("Role", rid, "arn:aws:iam::"+account+":role/"+c.World.RemediationRole, account, c.World.RemediationRole),
				"attributes":    attrs("", "false")}}}
}

func root(c *sdk.Ctx, account string) *Actor {
	return &Actor{Kind: "root", IP: c.IPIn(c.World.Net.People), UA: consoleUA, Console: true,
		Attribution: sdk.Attribution{Kind: "root", Value: account, Confidence: "high"},
		Identity:    map[string]any{"type": "Root", "principalId": account, "arn": "arn:aws:iam::" + account + ":root", "accountId": account}}
}

func roleResource(account, arn string) map[string]any {
	return map[string]any{"accountId": account, "type": "AWS::IAM::Role", "ARN": arn}
}

// autoScalingRole is the service-linked role Auto Scaling assumes in the customer's account. Its path and name
// are in "Service-linked roles for Amazon EC2 Auto Scaling":
// https://docs.aws.amazon.com/autoscaling/ec2/userguide/autoscaling-service-linked-role.html
// ("named AWSServiceRoleForAutoScaling"; ARN path /aws-service-role/autoscaling.amazonaws.com/; only
// autoscaling.amazonaws.com can assume it). The same page says service-linked roles make all of Auto Scaling's
// API calls visible in CloudTrail.
const autoScalingRole = "AWSServiceRoleForAutoScaling"

// AutoScaling is Amazon EC2 Auto Scaling calling EC2 on a customer's behalf (a scale-out is RunInstances).
//
// What the AWS documentation says about such a record (CloudTrail "userIdentity element" and "record contents",
// https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html and
// https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html):
//   - userIdentity.invokedBy is "the name of the AWS service that made the request ... such as Amazon EC2 Auto
//     Scaling", and covers requests made through service-linked roles.
//   - sourceIPAddress: "For services in AWS, only the DNS name is displayed".
//   - userAgent: "For events originated by AWS, if CloudTrail knows which AWS service made the call, this field
//     is the event source of the calling service". For Auto Scaling that is autoscaling.amazonaws.com.
//   - tlsDetails "is not present if the API call was made by an AWS service on your behalf".
//
// What the documentation does not say, and public sources show instead: the identity type. The AWS pages do not
// give an example record for an Auto Scaling launch. The type is AssumedRole, with the service-linked role as
// the session issuer and the session named AutoScaling, as in a RunInstances record posted in
// https://discuss.hashicorp.com/t/issues-with-resource-aws-eks-node-group-ec2-instance-not-launching/68455
// (arn ...:assumed-role/AWSServiceRoleForAutoScaling/AutoScaling, invokedBy, sourceIPAddress and userAgent all
// autoscaling.amazonaws.com, no tlsDetails), and as the Suzaku detection rules match it
// (https://github.com/Yamato-Security/suzaku-rules/pull/88: type AssumedRole, invokedBy autoscaling.amazonaws.com,
// issuer type Role with the service-linked-role ARN). This contradicts the type AWSService that issue
// suggested as one option; the corpus agrees with AssumedRole, whose real records carry invokedBy. The session
// name is the one part resting on that single community record alone.
func AutoScaling(c *sdk.Ctx, account string) *Actor {
	// The service-linked role's id belongs to the role, so it is the same in every call; each launch is its own
	// short session with its own key.
	rid, k := "AROA"+"EXAMPLE"+c.StableB32(10, "role-id", account, autoScalingRole), key(c, true)
	const svc = "autoscaling.amazonaws.com"
	return &Actor{Kind: "service", IP: svc, UA: svc, AccessKey: k,
		Attribution: sdk.Attribution{Kind: "aws_service", Value: svc, Confidence: "high"},
		Identity: map[string]any{
			"type": "AssumedRole", "principalId": rid + ":AutoScaling",
			"arn":       "arn:aws:sts::" + account + ":assumed-role/" + autoScalingRole + "/AutoScaling",
			"accountId": account, "accessKeyId": k,
			"sessionContext": map[string]any{
				"sessionIssuer": issuer("Role", rid, "arn:aws:iam::"+account+":role/aws-service-role/"+svc+"/"+autoScalingRole, account, autoScalingRole),
				"attributes":    attrs("", "false")},
			"invokedBy": svc}}
}

// ecsExecEnv is the AWS_EXECUTION_ENV of an ECS task on Fargate, which the SDK reports as exec-env/. Lambda
// functions here are Go on an OS-only runtime, where Lambda does not set the variable: "This environment variable
// is not defined for OS-only runtimes (the provided runtime family)"
// (https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html), so they report none.
const ecsExecEnv = "AWS_ECS_FARGATE"

// workload is code running in a Lambda function or an ECS task, calling with the role it runs with. The AWS
// documentation (CloudTrail "userIdentity element",
// https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) says a
// request made with temporary credentials from a role is type AssumedRole, with the session name in principalId
// and the ARN (assumed-role/<role>/<session>) and the role in sessionContext.sessionIssuer; AWSService is for an
// AWS account owned by a service assuming a role, which is not what function or task code does. The ECS task role
// page (https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html) says task credentials
// carry the task ARN, "so CloudTrail logs show which task the role credentials were vended for". So both are
// AssumedRole sessions of their configured role (aws.baseline.workloads), with no invokedBy (the service did not
// make the call; the customer's code did). The session name is the function name for Lambda and the task id for
// ECS; neither page fixes the session name, see docs/decisions.md. The address is a stable one in networks.servers
// per function or task (their egress), and the credentials rotate every credential_hours.
func workload(c *sdk.Ctx, ts float64, svc, account string) *Actor {
	wl := c.World.AWS.Baseline.Workloads
	role, session, env := wl.ECSTaskRole, "", ecsExecEnv
	if roles := c.World.AWSWorkloadRoles[account]; len(roles) > 0 {
		// aws.workload_roles: one of many workloads, each with its own role. A Lambda session is the role's
		// function (the role name less its -role-<suffix>); an ECS task's id is stable per role and task.
		role = roles[skewIndex(c, len(roles))]
		if svc == "lambda" {
			env, session = "", role[:strings.LastIndex(role, "-role-")]
		} else {
			task := strconv.Itoa(c.Intn(max(1, wl.ECSTasks)))
			session = fmt.Sprintf("%016x%016x", c.Stable("ecs-task", account, role, task), c.Stable("ecs-task-2", account, role, task))
		}
	} else if svc == "lambda" {
		role, env = wl.LambdaRole, ""
		session = resName(c, "aws_lambda_function", account, "app")
	} else {
		task := c.Intn(max(1, wl.ECSTasks))
		session = fmt.Sprintf("%016x%016x", c.Stable("ecs-task", account, strconv.Itoa(task)), c.Stable("ecs-task-2", account, strconv.Itoa(task)))
	}
	hours := wl.CredentialHours * 3600
	n := strconv.FormatFloat(math.Floor(ts/hours), 'f', 0, 64)
	rid := "AROA" + "EXAMPLE" + c.StableB32(10, "role-id", account, role)
	k := "ASIA" + "EXAMPLE" + c.StableB32(9, "workload-key", account, role, session, n)
	roleARN := "arn:aws:iam::" + account + ":role/" + role
	principal := map[string]string{"lambda": "lambda.amazonaws.com"}[svc]
	if principal == "" {
		principal = "ecs-tasks.amazonaws.com"
	}
	a := &Actor{Kind: "workload", IP: c.StableIPIn(c.World.Net.Servers, "workload-ip", account, session), UA: sdkUA, ExecEnv: env, AccessKey: k,
		Attribution: sdk.Attribution{Kind: "aws_service", Value: principal, Confidence: "high"},
		Identity: map[string]any{
			"type": "AssumedRole", "principalId": rid + ":" + session,
			"arn":       "arn:aws:sts::" + account + ":assumed-role/" + role + "/" + session,
			"accountId": account, "accessKeyId": k,
			"sessionContext": map[string]any{
				"sessionIssuer": issuer("Role", rid, roleARN, account, role),
				"attributes":    attrs(sdk.ISO(math.Floor(ts/hours)*hours, false), "false")}}}
	return a
}

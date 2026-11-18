package aws

import (
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// User agents of the callers. Synthetic but shaped like the real ones.
const (
	cliUA     = "aws-cli/2.17.50 md/awscrt#0.21.2 ua/2.0 os/macos#24.1.0 md/arch#arm64 lang/python#3.12.6 md/pyimpl#CPython"
	tfUA      = "APN/1.0 HashiCorp/1.0 Terraform/1.9.8 (+https://www.terraform.io) terraform-provider-aws/5.72.1"
	consoleUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
	sdkUA     = "aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/s3#1.66.0"
	jsUA      = "aws-sdk-js/3.665.0"
)

// Actor is who makes an API call: the userIdentity block, where the call comes from and what a perfect system
// would conclude about who it was.
type Actor struct {
	Kind        string // sso | ci | iam_user | service | platform | root | assumed | saml | saml_session | federated | iam_session
	Identity    map[string]any
	IP, UA      string
	Attribution core.Attribution
	Console     bool // a console session: API calls get sessionCredentialFromConsole and no tlsDetails; sign-in records get tlsDetails (see record)
	AccessKey   string
	started     string // when the session began; stamped on first use when the identity has no creationDate yet
}

// key returns a visibly fake access key id. AWS's documented example keys use the same EXAMPLE marker.
func key(c *core.Ctx, temp bool) string {
	prefix := "AKIA"
	if temp {
		prefix = "ASIA"
	}
	return prefix + "EXAMPLE" + c.B32(9)
}

func roleID(c *core.Ctx) string { return "AROA" + "EXAMPLE" + c.B32(10) }

func attrs(creation, mfa string) map[string]any {
	return map[string]any{"creationDate": creation, "mfaAuthenticated": mfa}
}

func issuer(typ, principalID, arn, account, name string) map[string]any {
	return map[string]any{"type": typ, "principalId": principalID, "arn": arn, "accountId": account, "userName": name}
}

// SSO is a person signed in through IAM Identity Center with a permission set. console selects the browser
// session (API calls: sessionCredentialFromConsole, no tlsDetails) over the CLI.
func SSO(c *core.Ctx, person world.Person, account, permset string, console bool) *Actor {
	role := "AWSReservedSSO_" + permset + "_" + world.PermissionSets[permset]
	rid, k := roleID(c), key(c, true)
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
	return &Actor{Kind: "sso", Identity: ident, IP: c.IP("203.0.113"), UA: ua, Console: console, AccessKey: k,
		Attribution: core.Attribution{Kind: "person", Value: person.Email(), Confidence: "high"}}
}

// ciSession is a GitHub Actions OIDC session: the AssumeRoleWithWebIdentity record plus the actor that follows
// it. Every later call by the actor carries the access key the record's response minted.
func ciSession(c *core.Ctx, ts float64, account string, repo world.CIRepo) (map[string]any, *Actor) {
	sub := "repo:" + repo.Repo + ":ref:" + repo.Ref
	provider := "arn:aws:iam::" + account + ":oidc-provider/token.actions.githubusercontent.com"
	rid, k := roleID(c), key(c, true)
	roleARN := "arn:aws:iam::" + account + ":role/" + world.CIRole
	sessionARN := "arn:aws:sts::" + account + ":assumed-role/" + world.CIRole + "/GitHubActions"
	attr := core.Attribution{Kind: "repo", Value: repo.Repo + "@" + repo.Ref, Confidence: "high"}
	ip := c.IP("198.51.100")
	assume := &Actor{Kind: "ci", IP: ip, UA: jsUA, Attribution: attr, Identity: map[string]any{
		"type": "WebIdentityUser", "principalId": provider + ":sts.amazonaws.com:" + sub, "userName": sub, "identityProvider": provider}}
	rec := record(c, ts, assume, &Call{Source: "sts.amazonaws.com", Name: "AssumeRoleWithWebIdentity", Region: "us-east-1", Account: account,
		Params: map[string]any{"roleArn": roleARN, "roleSessionName": "GitHubActions", "durationSeconds": 3600},
		Response: map[string]any{
			"credentials":                 map[string]any{"accessKeyId": k, "expiration": core.ISO(ts+3600, false)},
			"subjectFromWebIdentityToken": sub, "provider": provider, "audience": "sts.amazonaws.com",
			"assumedRoleUser": map[string]any{"assumedRoleId": rid + ":GitHubActions", "arn": sessionARN}},
		Resources: []any{roleResource(account, roleARN)}, ReadOnly: true})
	actor := &Actor{Kind: "ci", IP: ip, UA: tfUA, Attribution: attr, AccessKey: k, Identity: map[string]any{
		"type": "AssumedRole", "principalId": rid + ":GitHubActions", "arn": sessionARN, "accountId": account, "accessKeyId": k,
		"sessionContext": map[string]any{
			"sessionIssuer":       issuer("Role", rid, roleARN, account, world.CIRole),
			"webIdFederationData": map[string]any{"federatedProvider": provider, "attributes": map[string]any{}},
			"attributes":          attrs(core.ISO(ts, false), "false"),
		}}}
	return rec, actor
}

// IAMUser is a long-lived IAM user with an access key. An owner tag gives low-confidence attribution to a person.
func IAMUser(c *core.Ctx, user world.IamUser, account string) *Actor {
	k := key(c, false)
	attr := core.Attribution{Kind: "none", Confidence: "none"}
	if user.Owner != "" {
		attr = core.Attribution{Kind: "person", Value: user.Owner, Confidence: "low"}
	}
	return &Actor{Kind: "iam_user", IP: c.IP("192.0.2"), UA: sdkUA, Attribution: attr, AccessKey: k, Identity: map[string]any{
		"type": "IAMUser", "principalId": "AIDA" + "EXAMPLE" + c.B32(10), "arn": "arn:aws:iam::" + account + ":user/" + user.Name,
		"accountId": account, "accessKeyId": k, "userName": user.Name}}
}

// Service is an AWS service calling on a customer's behalf (invokedBy).
func Service(svc string) *Actor {
	return &Actor{Kind: "service", Identity: map[string]any{"type": "AWSService", "invokedBy": svc}, IP: svc, UA: svc,
		Attribution: core.Attribution{Kind: "aws_service", Value: svc, Confidence: "high"}}
}

// platform is the platform's own remediation role: it must never raise alerts.
func platform(c *core.Ctx, account string) *Actor {
	rid, k := roleID(c), key(c, true)
	return &Actor{Kind: "platform", IP: c.IP("198.51.100"), UA: sdkUA, AccessKey: k,
		Attribution: core.Attribution{Kind: "platform", Value: world.RemediationRole, Confidence: "high"},
		Identity: map[string]any{
			"type": "AssumedRole", "principalId": rid + ":simplified-respond",
			"arn":       "arn:aws:sts::" + account + ":assumed-role/" + world.RemediationRole + "/simplified-respond",
			"accountId": account, "accessKeyId": k,
			"sessionContext": map[string]any{
				"sessionIssuer": issuer("Role", rid, "arn:aws:iam::"+account+":role/"+world.RemediationRole, account, world.RemediationRole),
				"attributes":    attrs("", "false")}}}
}

func root(c *core.Ctx, account string) *Actor {
	return &Actor{Kind: "root", IP: c.IP("203.0.113"), UA: consoleUA, Console: true,
		Attribution: core.Attribution{Kind: "root", Value: account, Confidence: "high"},
		Identity:    map[string]any{"type": "Root", "principalId": account, "arn": "arn:aws:iam::" + account + ":root", "accountId": account}}
}

func roleResource(account, arn string) map[string]any {
	return map[string]any{"accountId": account, "type": "AWS::IAM::Role", "ARN": arn}
}

package aws

import (
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Roles used by the attribution edge cases.
const (
	chainRoleA      = "ops-entry-role" // role A then role B in a chain
	chainRoleB      = "ops-deploy-role"
	crossRole       = "cross-account-deployer" // lives in the staging account, acts on prod
	federatedRole   = "saml-engineer"          // assumed through the corporate SAML IdP
	supportRole     = "support-ops"            // assumed by hand, session named by username
	samlProviderID  = "SAMLPROVIDEREXAMPLE"
	nameStopLogging = "StopLogging"
	nameDeleteTrail = "DeleteTrail"
)

func sessionCreds(c *core.Ctx, ts float64, k string) map[string]any {
	return map[string]any{"accessKeyId": k, "sessionToken": "EXAMPLE" + c.B32(40), "expiration": core.ISO(ts+3600, false)}
}

func gap(c *core.Ctx, lo, hi float64) float64 { return c.Uniform(lo, hi) }

// assumeRole has caller call sts:AssumeRole. It returns the AssumeRole event and the actor that holds the new
// session. The caller's account can differ from roleAccount (cross-account): CloudTrail then records the
// caller's identity unchanged and the role's account as recipientAccountId. The new session's access key is the
// link: every later call by the session carries responseElements.credentials.accessKeyId.
func assumeRole(c *core.Ctx, ts float64, caller *Actor, roleAccount, roleName, session string, attr core.Attribution, s scn) (core.Ev, *Actor) {
	rid, k := roleID(c), key(c, true)
	roleARN := "arn:aws:iam::" + roleAccount + ":role/" + roleName
	sessionARN := "arn:aws:sts::" + roleAccount + ":assumed-role/" + roleName + "/" + session
	e := Event(c, ts, caller, Call{Source: "sts.amazonaws.com", Name: "AssumeRole", Region: "us-east-1", Account: roleAccount,
		Params:    map[string]any{"roleArn": roleARN, "roleSessionName": session, "durationSeconds": 3600},
		Response:  map[string]any{"credentials": sessionCreds(c, ts, k), "assumedRoleUser": map[string]any{"assumedRoleId": rid + ":" + session, "arn": sessionARN}},
		Resources: []any{roleResource(roleAccount, roleARN)}, ReadOnly: true, Scenario: s.scenario, Incident: s.incident})
	actor := &Actor{Kind: "assumed", IP: caller.IP, UA: caller.UA, Attribution: attr, AccessKey: k, Identity: map[string]any{
		"type": "AssumedRole", "principalId": rid + ":" + session, "arn": sessionARN, "accountId": roleAccount, "accessKeyId": k,
		"sessionContext": map[string]any{
			"sessionIssuer": issuer("Role", rid, roleARN, roleAccount, roleName),
			"attributes":    attrs(core.ISO(ts, false), "false")}}}
	return e, actor
}

func scCIApply(c *core.Ctx, ts float64, inc string) []core.Ev {
	s := scn{"ci_terraform_apply", inc}
	rec, actor := ciSession(c, ts, prod(c), ciRepo(c, 0))
	out := []core.Ev{wrapAssume(rec, actor, ts, prod(c), s)}
	pool := append(c.World.Res("aws_lambda_function", world.Query{Account: prod(c)}),
		c.World.Res("aws_iam_role", world.Query{Account: prod(c), Managed: world.Managed(true)})...)
	for _, i := range c.RNG.Perm(len(pool))[:3] {
		ts += gap(c, 2, 20)
		out = append(out, change(c, ts, actor, pool[i], s))
	}
	return out
}

func scClickops(c *core.Ctx, ts float64, inc string) []core.Ev {
	p := core.Pick(c, c.World.ActivePeople)
	actor := SSO(c, p, prod(c), "AdministratorAccess", true)
	sg := core.Pick(c, c.World.Res("aws_security_group", world.Query{Account: prod(c), Managed: world.Managed(true)}))
	out := []core.Ev{consoleLogin(c, ts, actor, prod(c), "clickops_managed_resource", inc)}
	perm := map[string]any{"items": []any{map[string]any{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
		"ipRanges": map[string]any{"items": []any{map[string]any{"cidrIp": "0.0.0.0/0", "description": "debug"}}}}}}
	return append(out, Event(c, ts+gap(c, 30, 300), actor, Call{Source: "ec2.amazonaws.com", Name: "AuthorizeSecurityGroupIngress",
		Region: sg.Region, Account: prod(c), Res: &sg, Params: map[string]any{"groupId": sg.Name, "ipPermissions": perm},
		Response: map[string]any{"_return": true}, Scenario: "clickops_managed_resource", Incident: inc,
		Detections: []string{"unplanned_change_managed_resource", "security_group_open_world"}}))
}

func scBucketPublic(c *core.Ctx, ts float64, inc string) []core.Ev {
	actor := SSO(c, core.Pick(c, c.World.ActivePeople), prod(c), "AdministratorAccess", false)
	b := core.Pick(c, c.World.Res("aws_s3_bucket", world.Query{Account: prod(c), Managed: world.Managed(false)}))
	host := b.Name + ".s3.amazonaws.com"
	// CloudTrail records the policy as a parsed object, alongside an empty "policy" sub-resource key.
	policy := map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{
		"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::" + b.Name + "/*"}}}
	return []core.Ev{
		Event(c, ts, actor, Call{Source: "s3.amazonaws.com", Name: "DeleteBucketPublicAccessBlock", Region: "us-east-1", Account: prod(c), Res: &b,
			Params: map[string]any{"bucketName": b.Name, "Host": host, "publicAccessBlock": ""}, Scenario: "s3_bucket_made_public", Incident: inc}),
		Event(c, ts+gap(c, 5, 120), actor, Call{Source: "s3.amazonaws.com", Name: "PutBucketPolicy", Region: "us-east-1", Account: prod(c), Res: &b,
			Params:   map[string]any{"bucketName": b.Name, "Host": host, "bucketPolicy": policy, "policy": ""},
			Scenario: "s3_bucket_made_public", Incident: inc, Detections: []string{"s3_bucket_public"}}),
	}
}

func scLoggingDisabled(c *core.Ctx, ts float64, inc string) []core.Ev {
	acct := core.Pick(c, []string{prod(c), staging(c)})
	actor := SSO(c, core.Pick(c, c.World.ActivePeople), acct, "AdministratorAccess", false)
	trail := c.World.Res("aws_cloudtrail", world.Query{Account: acct})[0]
	name := core.Pick(c, []string{nameStopLogging, nameDeleteTrail})
	e := Event(c, ts, actor, Call{Source: "cloudtrail.amazonaws.com", Name: name, Region: "us-east-1", Account: acct, Res: &trail,
		Params: map[string]any{"name": trail.ARN}, Scenario: "cloudtrail_logging_disabled", Incident: inc, Detections: []string{"logging_disabled"}})
	if name == nameDeleteTrail { // the StopLogging mapping is the scenario default; the delete has its own technique
		e.Label.Technique = &core.Technique{Stratus: "aws.defense-evasion.cloudtrail-delete", Attack: "T1562.001"}
	}
	return []core.Ev{e}
}

func scPrivEsc(c *core.Ctx, ts float64, inc string) []core.Ev {
	actor := IAMUser(c, c.World.OwnedIamUser(), prod(c)) // owner-tagged: attribution low
	user := "temp-" + c.Hex(6)
	call := func(name string, params, resp map[string]any, det ...string) Call {
		return Call{Source: "iam.amazonaws.com", Name: name, Region: "us-east-1", Account: prod(c), Params: params, Response: resp,
			Scenario: "iam_privilege_escalation", Incident: inc, Detections: det}
	}
	return []core.Ev{
		Event(c, ts, actor, call("CreateUser", map[string]any{"userName": user},
			map[string]any{"user": map[string]any{"userName": user, "arn": "arn:aws:iam::" + prod(c) + ":user/" + user}})),
		Event(c, ts+gap(c, 1, 10), actor, call("AttachUserPolicy", map[string]any{"userName": user, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, nil, "iam_privilege_escalation")),
		Event(c, ts+gap(c, 10, 30), actor, call("CreateAccessKey", map[string]any{"userName": user},
			map[string]any{"accessKey": map[string]any{"userName": user, "status": "Active", "accessKeyId": key(c, false)}})),
	}
}

func scOffboarded(c *core.Ctx, ts float64, inc string) []core.Ev {
	actor := IAMUser(c, c.World.OffboardedIamUser(), prod(c)) // key owned by an offboarded person
	b := core.Pick(c, c.World.Res("aws_s3_bucket", world.Query{Account: prod(c), Managed: world.Managed(true)}))
	return []core.Ev{
		Event(c, ts, actor, Call{Source: "s3.amazonaws.com", Name: "ListBuckets", Region: "us-east-1", Account: prod(c), ReadOnly: true,
			Scenario: "offboarded_user_active", Incident: inc}),
		Event(c, ts+gap(c, 5, 120), actor, Call{Source: "s3.amazonaws.com", Name: "PutBucketAcl", Region: "us-east-1", Account: prod(c), Res: &b,
			Params: map[string]any{"bucketName": b.Name, "acl": ""}, Scenario: "offboarded_user_active", Incident: inc,
			Detections: []string{"offboarded_still_active"}}),
	}
}

func scUnattributed(c *core.Ctx, ts float64, inc string) []core.Ev {
	acct := core.Pick(c, []string{prod(c), staging(c)})
	actor := IAMUser(c, c.World.UntaggedIamUser(), acct) // no owner tag
	r := core.Pick(c, c.World.Res("aws_ssm_parameter", world.Query{Account: acct}))
	return []core.Ev{change(c, ts, actor, r, scn{"unattributed_change", inc})}
}

func scBurst(c *core.Ctx, ts float64, inc string) []core.Ev {
	s := scn{"change_burst", inc}
	rec, actor := ciSession(c, ts, prod(c), ciRepo(c, 1))
	sg := c.World.Res("aws_security_group", world.Query{Account: prod(c), Managed: world.Managed(true)})[0]
	out := []core.Ev{wrapAssume(rec, actor, ts, prod(c), s)}
	for i := 0; i < 40; i++ {
		ts += c.Uniform(0.2, 2.0)
		out = append(out, change(c, ts, actor, sg, s))
	}
	return out
}

func scPlatform(c *core.Ctx, ts float64, inc string) []core.Ev {
	b := core.Pick(c, c.World.Res("aws_s3_bucket", world.Query{Account: prod(c), Managed: world.Managed(false)}))
	return []core.Ev{Event(c, ts, platform(c, prod(c)), Call{Source: "s3.amazonaws.com", Name: "PutBucketPublicAccessBlock", Region: "us-east-1",
		Account: prod(c), Res: &b, Params: map[string]any{"bucketName": b.Name, "PublicAccessBlockConfiguration": map[string]any{
			"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}},
		Scenario: "platform_remediation", Incident: inc})}
}

func scRoot(c *core.Ctx, ts float64, inc string) []core.Ev {
	acct := core.Pick(c, []string{prod(c), staging(c)})
	actor := root(c, acct)
	return []core.Ev{
		consoleLogin(c, ts, actor, acct, "root_account_used", inc, "root_activity"),
		Event(c, ts+gap(c, 20, 200), actor, Call{Source: "iam.amazonaws.com", Name: "CreateAccessKey", Region: "us-east-1", Account: acct,
			Response: map[string]any{"accessKey": map[string]any{"status": "Active", "accessKeyId": key(c, false)}},
			Scenario: "root_account_used", Incident: inc, Detections: []string{"root_activity"}}),
	}
}

func prodChange(c *core.Ctx, ts float64, a *Actor, s scn) core.Ev {
	return change(c, ts, a, core.Pick(c, c.World.Res("aws_lambda_function", world.Query{Account: prod(c)})), s)
}

// scRoleChaining: SSO person -> role A -> role B -> write. Only role B reaches sessionIssuer; the person survives
// only in the earlier AssumeRole records, hence attribution medium (a walk is needed, and it breaks if those
// records are missing or the session name is rewritten).
func scRoleChaining(c *core.Ctx, ts float64, inc string) []core.Ev {
	s := scn{"role_chaining", inc}
	p := core.Pick(c, c.World.ActivePeople)
	person := SSO(c, p, prod(c), "AdministratorAccess", false)
	chain := core.Attribution{Kind: "person", Value: p.Email(), Confidence: "medium", Via: []string{"role/" + chainRoleA, "role/" + chainRoleB}}
	e1, a := assumeRole(c, ts, person, prod(c), chainRoleA, p.Email(), chain, s)
	ts += gap(c, 2, 20)
	e2, b := assumeRole(c, ts, a, prod(c), chainRoleB, "chained-deploy", chain, s)
	out := []core.Ev{e1, e2}
	for i := 0; i < 2; i++ {
		ts += gap(c, 5, 60)
		out = append(out, prodChange(c, ts, b, s))
	}
	return out
}

// scCrossAccount: an SSO person in prod assumes a role in staging; that role then writes to a prod bucket through
// the bucket policy. userIdentity.accountId (staging) differs from recipientAccountId (prod).
func scCrossAccount(c *core.Ctx, ts float64, inc string) []core.Ev {
	s := scn{"cross_account_role", inc}
	p := core.Pick(c, c.World.ActivePeople)
	person := SSO(c, p, prod(c), "AdministratorAccess", false)
	attr := core.Attribution{Kind: "person", Value: p.Email(), Confidence: "medium", Via: []string{"role/" + crossRole}}
	e1, a := assumeRole(c, ts, person, staging(c), crossRole, p.Email(), attr, s)
	bucket := core.Pick(c, c.World.Res("aws_s3_bucket", world.Query{Account: prod(c), Managed: world.Managed(true)}))
	out := []core.Ev{e1}
	for i := 0; i < 2; i++ {
		ts += gap(c, 5, 60)
		out = append(out, Event(c, ts, a, Call{Source: "s3.amazonaws.com", Name: "PutBucketVersioning", Region: "us-east-1", Account: prod(c), Res: &bucket,
			Params:   map[string]any{"bucketName": bucket.Name, "Host": bucket.Name + ".s3.amazonaws.com", "VersioningConfiguration": map[string]any{"Status": "Enabled"}},
			Scenario: s.scenario, Incident: inc}))
	}
	return out
}

// scSAML: AssumeRoleWithSAML. The IdP asserts the email, which becomes the session name.
func scSAML(c *core.Ctx, ts float64, inc string) []core.Ev {
	s := scn{"saml_federation", inc}
	p := core.Pick(c, c.World.ActivePeople)
	provider := "arn:aws:iam::" + prod(c) + ":saml-provider/ExampleIdP"
	rid, k := roleID(c), key(c, true)
	roleARN := "arn:aws:iam::" + prod(c) + ":role/" + federatedRole
	sessionARN := "arn:aws:sts::" + prod(c) + ":assumed-role/" + federatedRole + "/" + p.Email()
	attr := core.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}
	ip := c.IPIn(c.World.Net.People)
	caller := &Actor{Kind: "saml", IP: ip, UA: consoleUA, Attribution: attr, Identity: map[string]any{
		"type": "SAMLUser", "principalId": samlProviderID + ":" + p.Email(), "userName": p.Email(), "identityProvider": samlProviderID}}
	e1 := Event(c, ts, caller, Call{Source: "sts.amazonaws.com", Name: "AssumeRoleWithSAML", Region: "us-east-1", Account: prod(c),
		Params: map[string]any{"roleArn": roleARN, "principalArn": provider, "samlAssertionID": "_" + c.Hex(32), "durationSeconds": 3600},
		Response: map[string]any{"credentials": sessionCreds(c, ts, k),
			"assumedRoleUser": map[string]any{"assumedRoleId": rid + ":" + p.Email(), "arn": sessionARN},
			"subject":         p.Email(), "subjectType": "persistent", "issuer": "https://idp.example.com/saml",
			"audience": "https://signin.aws.amazon.com/saml", "nameQualifier": c.B32(28)},
		Resources: []any{roleResource(prod(c), roleARN)}, ReadOnly: true, Scenario: s.scenario, Incident: inc})
	actor := &Actor{Kind: "saml_session", IP: ip, UA: cliUA, Attribution: attr, AccessKey: k, Identity: map[string]any{
		"type": "AssumedRole", "principalId": rid + ":" + p.Email(), "arn": sessionARN, "accountId": prod(c), "accessKeyId": k,
		"sessionContext": map[string]any{"sessionIssuer": issuer("Role", rid, roleARN, prod(c), federatedRole),
			"attributes": attrs(core.ISO(ts, false), "false")}}}
	return []core.Ev{e1, prodChange(c, ts+gap(c, 10, 90), actor, s)}
}

// scFederationToken: GetFederationToken by an owner-tagged IAM user. The federated name is free text chosen by
// the caller, so the only evidence is the issuing user's owner tag: low.
func scFederationToken(c *core.Ctx, ts float64, inc string) []core.Ev {
	s := scn{"federation_token", inc}
	user := c.World.OwnedIamUser()
	iss := IAMUser(c, user, prod(c))
	name := "portal-" + c.Hex(6)
	k := key(c, true)
	fedID := prod(c) + ":" + name
	fedARN := "arn:aws:sts::" + prod(c) + ":federated-user/" + name
	e1 := Event(c, ts, iss, Call{Source: "sts.amazonaws.com", Name: "GetFederationToken", Region: "us-east-1", Account: prod(c),
		Params: map[string]any{"name": name, "durationSeconds": 3600},
		Response: map[string]any{"credentials": sessionCreds(c, ts, k),
			"federatedUser": map[string]any{"federatedUserId": fedID, "arn": fedARN}, "packedPolicySize": 0},
		ReadOnly: true, Scenario: s.scenario, Incident: inc})
	actor := &Actor{Kind: "federated", IP: c.IPIn(c.World.Net.Servers), UA: sdkUA, Attribution: iss.Attribution, AccessKey: k, Identity: map[string]any{
		"type": "FederatedUser", "principalId": fedID, "arn": fedARN, "accountId": prod(c), "accessKeyId": k,
		"sessionContext": map[string]any{
			"sessionIssuer": issuer("IAMUser", iss.Identity["principalId"].(string), iss.Identity["arn"].(string), prod(c), user.Name),
			"attributes":    attrs(core.ISO(ts, false), "false")}}}
	return []core.Ev{e1, prodChange(c, ts+gap(c, 10, 90), actor, s)}
}

// scConsoleMFA: console session of an IAM user: GetSessionToken with MFA, then writes with the temporary key. MFA
// proves a second factor, not who the person is, so attribution stays low (owner tag only).
func scConsoleMFA(c *core.Ctx, ts float64, inc string) []core.Ev {
	s := scn{"console_session_mfa", inc}
	user := c.World.OwnedIamUser()
	base := IAMUser(c, user, prod(c))
	k, serial := key(c, true), "arn:aws:iam::"+prod(c)+":mfa/"+user.Name
	e1 := Event(c, ts, base, Call{Source: "sts.amazonaws.com", Name: "GetSessionToken", Region: "us-east-1", Account: prod(c),
		Params:   map[string]any{"serialNumber": serial, "durationSeconds": 3600},
		Response: map[string]any{"credentials": sessionCreds(c, ts, k)}, ReadOnly: true, Scenario: s.scenario, Incident: inc})
	ident := cloneMap(base.Identity)
	ident["accessKeyId"] = k
	ident["sessionContext"] = map[string]any{"attributes": attrs(core.ISO(ts, false), "true")}
	session := &Actor{Kind: "iam_session", Identity: ident, IP: base.IP, UA: consoleUA, Attribution: base.Attribution, Console: true, AccessKey: k}
	out := []core.Ev{e1}
	for i := 0; i < 2; i++ {
		ts += gap(c, 20, 200)
		out = append(out, prodChange(c, ts, session, s))
	}
	return out
}

// scUsernameSession: an assumed-role session named by a username, not an email. A name that matches a person's
// handle is a coincidence, not evidence, and no mapping exists: attribution none.
func scUsernameSession(c *core.Ctx, ts float64, inc string) []core.Ev {
	s := scn{"username_session", inc}
	p := core.Pick(c, c.World.ActivePeople)
	none := core.Attribution{Kind: "none", Confidence: "none", SessionName: p.Handle}
	_, actor := assumeRole(c, ts, platform(c, prod(c)), prod(c), supportRole, p.Handle, none, s)
	ts += gap(c, 10, 90)
	first := prodChange(c, ts, actor, s)
	return []core.Ev{first, prodChange(c, ts+30+gap(c, 0, 30), actor, s)}
}

// scAmbiguousUser: two untagged IAM users carry only a display-name tag, and both names fit one person (the
// default has "Wei Chen" and "Chen Wei", the same name in two orders): never guess which person, or which user.
func scAmbiguousUser(c *core.Ctx, ts float64, inc string) []core.Ev {
	var twins []world.IamUser
	var names []string
	for _, u := range c.World.IamUsers {
		if u.DisplayName != "" {
			twins = append(twins, u)
			names = append(names, u.Name)
		}
	}
	actor := IAMUser(c, core.Pick(c, twins), prod(c))
	actor.Attribution = core.Attribution{Kind: "none", Confidence: "none", AmbiguousBetween: names}
	return []core.Ev{prodChange(c, ts, actor, scn{"ambiguous_iam_user", inc})}
}

func (source) Scenarios() []core.Scenario {
	sc := func(name, summary string, det []string, stratus, attack string, gen func(*core.Ctx, float64, string) []core.Ev) core.Scenario {
		return core.Scenario{Name: name, Source: Kind, Summary: summary, Detections: det, Stratus: stratus, Attack: attack, Gen: gen}
	}
	return []core.Scenario{
		sc("ci_terraform_apply", "GitHub Actions assumes the CI role via OIDC and applies Terraform changes to managed resources (planned in code, attribution high).", nil, "", "", scCIApply),
		sc("clickops_managed_resource", "An engineer signs in to the console and opens SSH to the world on a Terraform-managed security group.",
			[]string{"unplanned_change_managed_resource", "security_group_open_world"}, "", "", scClickops),
		sc("s3_bucket_made_public", "Public access block removed, then a bucket policy with Principal \"*\".", []string{"s3_bucket_public"},
			"aws.exposure.public-bucket", "T1530", scBucketPublic),
		sc("cloudtrail_logging_disabled", "StopLogging or DeleteTrail on the org trail.", []string{"logging_disabled"},
			"aws.defense-evasion.cloudtrail-stop", "T1562.001", scLoggingDisabled),
		sc("iam_privilege_escalation", "A long-lived IAM user key creates a user, attaches AdministratorAccess and mints a key (attribution low, via owner tag).",
			[]string{"iam_privilege_escalation"}, "aws.persistence.iam-create-admin-user", "T1136.003", scPrivEsc),
		sc("offboarded_user_active", "An access key owned by an offboarded person is still used.", []string{"offboarded_still_active"}, "", "T1078.004", scOffboarded),
		sc("unattributed_change", "An untagged service user changes an SSM parameter: nobody to attribute it to.", nil, "", "", scUnattributed),
		sc("change_burst", "40 changes to one security group within about a minute (tests per-entity debounce).", nil, "", "", scBurst),
		sc("platform_remediation", "The platform's own remediation role blocks public access; must be tagged actor_is_platform and never alerted on.", nil, "", "", scPlatform),
		sc("root_account_used", "Root console sign-in followed by root access key creation.", []string{"root_activity"}, "", "T1078.004", scRoot),
		sc("role_chaining", "SSO person assumes role A, then role B, then writes. Only role B is in sessionIssuer; attribution walks the chain: person, medium.", nil, "", "", scRoleChaining),
		sc("cross_account_role", "A staging-account role, assumed by a prod person, writes to a prod bucket (userIdentity.accountId differs from recipientAccountId).", nil, "", "", scCrossAccount),
		sc("saml_federation", "AssumeRoleWithSAML (SAMLUser, email as session name), then a write: person, high.", nil, "", "", scSAML),
		sc("federation_token", "GetFederationToken by an owner-tagged IAM user, then a write as FederatedUser: person via the issuer's owner tag, low.", nil, "", "", scFederationToken),
		sc("console_session_mfa", "Console GetSessionToken with MFA, then ClickOps writes as the IAM user: person low (MFA is not identity).", nil, "", "", scConsoleMFA),
		sc("username_session", "AssumedRole session named by a username, no mapping: attribution none.", nil, "", "", scUsernameSession),
		sc("ambiguous_iam_user", "Two untagged IAM users carry display-name tags that fit the same person (Wei Chen, Chen Wei): attribution none, never guessed.", nil, "", "", scAmbiguousUser),
	}
}

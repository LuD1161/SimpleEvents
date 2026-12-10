package aws

import (
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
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

func sessionCreds(c *sdk.Ctx, ts float64, k string) map[string]any {
	return map[string]any{"accessKeyId": k, "sessionToken": "EXAMPLE" + c.B32(40), "expiration": sdk.ISO(ts+3600, false)}
}

func gap(c *sdk.Ctx, lo, hi float64) float64 { return c.Uniform(lo, hi) }

// assumeRole has caller call sts:AssumeRole. It returns the AssumeRole event and the actor that holds the new
// session. The caller's account can differ from roleAccount (cross-account): CloudTrail then records the
// caller's identity unchanged and the role's account as recipientAccountId. The new session's access key is the
// link: every later call by the session carries responseElements.credentials.accessKeyId.
func assumeRole(c *sdk.Ctx, ts float64, caller *Actor, roleAccount, roleName, session string, attr sdk.Attribution, s scn) (sdk.Ev, *Actor) {
	rid, k := roleID(c), key(c, true)
	roleARN := "arn:aws:iam::" + roleAccount + ":role/" + roleName
	sessionARN := "arn:aws:sts::" + roleAccount + ":assumed-role/" + roleName + "/" + session
	e := Event(c, ts, caller, Call{Source: "sts.amazonaws.com", Name: "AssumeRole", Region: "us-east-1", Account: roleAccount,
		Params:    map[string]any{"roleArn": roleARN, "roleSessionName": session, "durationSeconds": 3600},
		Response:  map[string]any{"credentials": sessionCreds(c, ts, k), "assumedRoleUser": map[string]any{"assumedRoleId": rid + ":" + session, "arn": sessionARN}},
		Resources: []any{roleResource(roleAccount, roleARN)}, ReadOnly: true, Scenario: s.scenario, Incident: s.incident})
	actor := &Actor{Kind: "assumed", IP: caller.IP, UA: caller.UA, ExecEnv: caller.ExecEnv, Attribution: attr, AccessKey: k, Identity: map[string]any{
		"type": "AssumedRole", "principalId": rid + ":" + session, "arn": sessionARN, "accountId": roleAccount, "accessKeyId": k,
		"sessionContext": map[string]any{
			"sessionIssuer": issuer("Role", rid, roleARN, roleAccount, roleName),
			"attributes":    attrs(sdk.ISO(ts, false), "false")}}}
	return e, actor
}

func scCIApply(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	s := scn{"ci_terraform_apply", inc}
	rec, actor := ciSession(c, ts, prod(c), ciRepo(c, 0), 3600)
	out := []sdk.Ev{wrapAssume(rec, actor, ts, prod(c), s)}
	pool := append(c.World.Res("aws_lambda_function", sdk.Query{Account: prod(c)}),
		c.World.Res("aws_iam_role", sdk.Query{Account: prod(c), Managed: sdk.Managed(true)})...)
	for _, i := range c.RNG.Perm(len(pool))[:3] {
		ts += gap(c, 2, 20)
		out = append(out, change(c, ts, actor, pool[i], s))
	}
	return out
}

func scClickops(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	p := sdk.Pick(c, c.World.ActivePeople)
	actor := SSO(c, p, prod(c), "AdministratorAccess", true)
	sg := sdk.Pick(c, c.World.Res("aws_security_group", sdk.Query{Account: prod(c), Managed: sdk.Managed(true)}))
	out := []sdk.Ev{consoleLogin(c, ts, actor, prod(c), "clickops_managed_resource", inc)}
	perm := map[string]any{"items": []any{map[string]any{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
		"ipRanges": map[string]any{"items": []any{map[string]any{"cidrIp": "0.0.0.0/0", "description": "debug"}}}}}}
	return append(out, Event(c, ts+gap(c, 30, 300), actor, Call{Source: "ec2.amazonaws.com", Name: "AuthorizeSecurityGroupIngress",
		Region: sg.Region, Account: prod(c), Res: &sg, Params: map[string]any{"groupId": sg.Name, "ipPermissions": perm},
		Response: authorizeIngressResponse(c, prod(c), sg.Name, 22, "0.0.0.0/0", "debug"), Scenario: "clickops_managed_resource", Incident: inc,
		Detections: []string{"unplanned_change_managed_resource", "security_group_open_world"}}))
}

func scBucketPublic(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	actor := SSO(c, sdk.Pick(c, c.World.ActivePeople), prod(c), "AdministratorAccess", false)
	b := sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{Account: prod(c), Managed: sdk.Managed(false)}))
	host := b.Name + ".s3.amazonaws.com"
	// CloudTrail records the policy as a parsed object, alongside an empty "policy" sub-resource key.
	policy := map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{
		"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::" + b.Name + "/*"}}}
	return []sdk.Ev{
		Event(c, ts, actor, Call{Source: "s3.amazonaws.com", Name: "DeleteBucketPublicAccessBlock", Region: "us-east-1", Account: prod(c), Res: &b,
			Params: map[string]any{"bucketName": b.Name, "Host": host, "publicAccessBlock": ""}, Scenario: "s3_bucket_made_public", Incident: inc}),
		Event(c, ts+gap(c, 5, 120), actor, Call{Source: "s3.amazonaws.com", Name: "PutBucketPolicy", Region: "us-east-1", Account: prod(c), Res: &b,
			Params:   map[string]any{"bucketName": b.Name, "Host": host, "bucketPolicy": policy, "policy": ""},
			Scenario: "s3_bucket_made_public", Incident: inc, Detections: []string{"s3_bucket_public"}}),
	}
}

func scLoggingDisabled(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	acct := sdk.Pick(c, []string{prod(c), staging(c)})
	actor := SSO(c, sdk.Pick(c, c.World.ActivePeople), acct, "AdministratorAccess", false)
	trail := c.World.Res("aws_cloudtrail", sdk.Query{Account: acct})[0]
	name := sdk.Pick(c, []string{nameStopLogging, nameDeleteTrail})
	e := Event(c, ts, actor, Call{Source: "cloudtrail.amazonaws.com", Name: name, Region: "us-east-1", Account: acct, Res: &trail,
		Params: map[string]any{"name": trail.ARN}, Scenario: "cloudtrail_logging_disabled", Incident: inc, Detections: []string{"logging_disabled"}})
	if name == nameDeleteTrail { // the StopLogging mapping is the scenario default; the delete has its own technique
		e.Label.Technique = &sdk.Technique{Stratus: "aws.defense-evasion.cloudtrail-delete", Attack: "T1562.001"}
	}
	return []sdk.Ev{e}
}

func scPrivEsc(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	actor := IAMUser(c, c.World.OwnedIamUser(), prod(c)) // owner-tagged: attribution low
	user := "temp-" + c.Hex(6)
	call := func(name string, params, resp map[string]any, det ...string) Call {
		return Call{Source: "iam.amazonaws.com", Name: name, Region: "us-east-1", Account: prod(c), Params: params, Response: resp,
			Scenario: "iam_privilege_escalation", Incident: inc, Detections: det}
	}
	return []sdk.Ev{
		Event(c, ts, actor, call("CreateUser", map[string]any{"userName": user}, createUserResponse(c, ts, prod(c), user, nil))),
		Event(c, ts+gap(c, 1, 10), actor, call("AttachUserPolicy", map[string]any{"userName": user, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, nil, "iam_privilege_escalation")),
		func() sdk.Ev {
			t := ts + gap(c, 10, 30)
			return Event(c, t, actor, call("CreateAccessKey", map[string]any{"userName": user}, createAccessKeyResponse(c, t, user)))
		}(),
	}
}

func scOffboarded(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	actor := IAMUser(c, c.World.OffboardedIamUser(), prod(c)) // key owned by an offboarded person
	b := sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{Account: prod(c), Managed: sdk.Managed(true)}))
	return []sdk.Ev{
		Event(c, ts, actor, Call{Source: "s3.amazonaws.com", Name: "ListBuckets", Region: "us-east-1", Account: prod(c), ReadOnly: true,
			Params: readParams(c, "s3.amazonaws.com", "ListBuckets", prod(c), "us-east-1"), Scenario: "offboarded_user_active", Incident: inc}),
		Event(c, ts+gap(c, 5, 120), actor, Call{Source: "s3.amazonaws.com", Name: "PutBucketAcl", Region: "us-east-1", Account: prod(c), Res: &b,
			Params: publicReadACL(prod(c), b.Name), Scenario: "offboarded_user_active", Incident: inc,
			Detections: []string{"offboarded_still_active"}}),
	}
}

func scUnattributed(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	acct := sdk.Pick(c, []string{prod(c), staging(c)})
	actor := IAMUser(c, c.World.UntaggedIamUser(), acct) // no owner tag
	r := sdk.Pick(c, c.World.Res("aws_ssm_parameter", sdk.Query{Account: acct}))
	return []sdk.Ev{change(c, ts, actor, r, scn{"unattributed_change", inc})}
}

func scBurst(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	s := scn{"change_burst", inc}
	rec, actor := ciSession(c, ts, prod(c), ciRepo(c, 1), 3600)
	sg := c.World.Res("aws_security_group", sdk.Query{Account: prod(c), Managed: sdk.Managed(true)})[0]
	out := []sdk.Ev{wrapAssume(rec, actor, ts, prod(c), s)}
	for i := 0; i < 40; i++ {
		ts += c.Uniform(0.2, 2.0)
		out = append(out, change(c, ts, actor, sg, s))
	}
	return out
}

func scPlatform(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	b := sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{Account: prod(c), Managed: sdk.Managed(false)}))
	return []sdk.Ev{Event(c, ts, platform(c, prod(c)), Call{Source: "s3.amazonaws.com", Name: "PutBucketPublicAccessBlock", Region: "us-east-1",
		Account: prod(c), Res: &b, Params: map[string]any{"bucketName": b.Name, "PublicAccessBlockConfiguration": map[string]any{
			"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}},
		Scenario: "platform_remediation", Incident: inc})}
}

func scRoot(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	acct := sdk.Pick(c, []string{prod(c), staging(c)})
	actor := root(c, acct)
	t := ts + gap(c, 20, 200)
	return []sdk.Ev{
		consoleLogin(c, ts, actor, acct, "root_account_used", inc, "root_activity"),
		Event(c, t, actor, Call{Source: "iam.amazonaws.com", Name: "CreateAccessKey", Region: "us-east-1", Account: acct,
			Response: createAccessKeyResponse(c, t, ""),
			Scenario: "root_account_used", Incident: inc, Detections: []string{"root_activity"}}),
	}
}

func prodChange(c *sdk.Ctx, ts float64, a *Actor, s scn) sdk.Ev {
	return change(c, ts, a, sdk.Pick(c, c.World.Res("aws_lambda_function", sdk.Query{Account: prod(c)})), s)
}

// scRoleChaining: SSO person -> role A -> role B -> write. Only role B reaches sessionIssuer; the person survives
// only in the earlier AssumeRole records, hence attribution medium (a walk is needed, and it breaks if those
// records are missing or the session name is rewritten).
func scRoleChaining(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	s := scn{"role_chaining", inc}
	p := sdk.Pick(c, c.World.ActivePeople)
	person := SSO(c, p, prod(c), "AdministratorAccess", false)
	chain := sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "medium", Via: []string{"role/" + chainRoleA, "role/" + chainRoleB}}
	e1, a := assumeRole(c, ts, person, prod(c), chainRoleA, p.Email(), chain, s)
	ts += gap(c, 2, 20)
	e2, b := assumeRole(c, ts, a, prod(c), chainRoleB, "chained-deploy", chain, s)
	out := []sdk.Ev{e1, e2}
	for i := 0; i < 2; i++ {
		ts += gap(c, 5, 60)
		out = append(out, prodChange(c, ts, b, s))
	}
	return out
}

// scCrossAccount: an SSO person in prod assumes a role in staging; that role then writes to a prod bucket through
// the bucket policy. userIdentity.accountId (staging) differs from recipientAccountId (prod).
func scCrossAccount(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	s := scn{"cross_account_role", inc}
	p := sdk.Pick(c, c.World.ActivePeople)
	person := SSO(c, p, prod(c), "AdministratorAccess", false)
	attr := sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "medium", Via: []string{"role/" + crossRole}}
	e1, a := assumeRole(c, ts, person, staging(c), crossRole, p.Email(), attr, s)
	bucket := sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{Account: prod(c), Managed: sdk.Managed(true)}))
	out := []sdk.Ev{e1}
	for i := 0; i < 2; i++ {
		ts += gap(c, 5, 60)
		out = append(out, Event(c, ts, a, Call{Source: "s3.amazonaws.com", Name: "PutBucketVersioning", Region: "us-east-1", Account: prod(c), Res: &bucket,
			Params:   map[string]any{"bucketName": bucket.Name, "Host": bucket.Name + ".s3.amazonaws.com", "VersioningConfiguration": map[string]any{"Status": "Enabled"}},
			Scenario: s.scenario, Incident: inc}))
	}
	return out
}

// scSAML: AssumeRoleWithSAML. The IdP asserts the email, which becomes the session name.
func scSAML(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	s := scn{"saml_federation", inc}
	p := sdk.Pick(c, c.World.ActivePeople)
	provider := "arn:aws:iam::" + prod(c) + ":saml-provider/ExampleIdP"
	rid, k := roleID(c), key(c, true)
	roleARN := "arn:aws:iam::" + prod(c) + ":role/" + federatedRole
	sessionARN := "arn:aws:sts::" + prod(c) + ":assumed-role/" + federatedRole + "/" + p.Email()
	attr := sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}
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
			"attributes": attrs(sdk.ISO(ts, false), "false")}}}
	return []sdk.Ev{e1, prodChange(c, ts+gap(c, 10, 90), actor, s)}
}

// scFederationToken: GetFederationToken by an owner-tagged IAM user. The federated name is free text chosen by
// the caller, so the only evidence is the issuing user's owner tag: low.
func scFederationToken(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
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
			"attributes":    attrs(sdk.ISO(ts, false), "false")}}}
	return []sdk.Ev{e1, prodChange(c, ts+gap(c, 10, 90), actor, s)}
}

// scConsoleMFA: console session of an IAM user: GetSessionToken with MFA, then writes with the temporary key. MFA
// proves a second factor, not who the person is, so attribution stays low (owner tag only).
func scConsoleMFA(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	s := scn{"console_session_mfa", inc}
	user := c.World.OwnedIamUser()
	base := IAMUser(c, user, prod(c))
	k, serial := key(c, true), "arn:aws:iam::"+prod(c)+":mfa/"+user.Name
	e1 := Event(c, ts, base, Call{Source: "sts.amazonaws.com", Name: "GetSessionToken", Region: "us-east-1", Account: prod(c),
		Params:   map[string]any{"serialNumber": serial, "durationSeconds": 3600},
		Response: map[string]any{"credentials": sessionCreds(c, ts, k)}, ReadOnly: true, Scenario: s.scenario, Incident: inc})
	ident := cloneMap(base.Identity)
	ident["accessKeyId"] = k
	ident["sessionContext"] = map[string]any{"attributes": attrs(sdk.ISO(ts, false), "true")}
	session := &Actor{Kind: "iam_session", Identity: ident, IP: base.IP, UA: consoleUA, Attribution: base.Attribution, Console: true, AccessKey: k}
	out := []sdk.Ev{e1}
	for i := 0; i < 2; i++ {
		ts += gap(c, 20, 200)
		out = append(out, prodChange(c, ts, session, s))
	}
	return out
}

// scUsernameSession: an assumed-role session named by a username, not an email. A name that matches a person's
// handle is a coincidence, not evidence, and no mapping exists: attribution none.
func scUsernameSession(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	s := scn{"username_session", inc}
	p := sdk.Pick(c, c.World.ActivePeople)
	none := sdk.Attribution{Kind: "none", Confidence: "none", SessionName: p.Handle}
	_, actor := assumeRole(c, ts, platform(c, prod(c)), prod(c), supportRole, p.Handle, none, s)
	ts += gap(c, 10, 90)
	first := prodChange(c, ts, actor, s)
	return []sdk.Ev{first, prodChange(c, ts+30+gap(c, 0, 30), actor, s)}
}

// scAmbiguousUser: two untagged IAM users carry only a display-name tag, and both names fit one person (the
// default has "Wei Chen" and "Chen Wei", the same name in two orders): never guess which person, or which user.
func scAmbiguousUser(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	var twins []sdk.IamUser
	var names []string
	for _, u := range c.World.IamUsers {
		if u.DisplayName != "" {
			twins = append(twins, u)
			names = append(names, u.Name)
		}
	}
	actor := IAMUser(c, sdk.Pick(c, twins), prod(c))
	actor.Attribution = sdk.Attribution{Kind: "none", Confidence: "none", AmbiguousBetween: names}
	return []sdk.Ev{prodChange(c, ts, actor, scn{"ambiguous_iam_user", inc})}
}

// breakGlassRole is the account's break-glass role: an IAM role kept outside Terraform for emergencies. It is the
// unmanaged role whose name says so, else any unmanaged role, else the conventional name.
func breakGlassRole(c *sdk.Ctx, account string) string {
	roles := c.World.Res("aws_iam_role", sdk.Query{Account: account, Managed: sdk.Managed(false)})
	for _, r := range roles {
		if strings.Contains(r.Name, "break-glass") || strings.Contains(r.Name, "breakglass") {
			return r.Name
		}
	}
	if len(roles) > 0 {
		return roles[0].Name
	}
	return "break-glass"
}

// scBreakGlass: a person assumes the break-glass role and changes a production role with it. Break-glass access
// is for emergencies only; every use should page someone, so the first write made with it carries the label.
// The baseline never touches the role.
func scBreakGlass(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	s := scn{"break_glass_used", inc}
	p := sdk.Pick(c, c.World.ActivePeople)
	person := SSO(c, p, prod(c), "AdministratorAccess", false)
	role := breakGlassRole(c, prod(c))
	attr := sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "medium", Via: []string{"role/" + role}}
	e1, a := assumeRole(c, ts, person, prod(c), role, p.Email(), attr, s)
	out := []sdk.Ev{e1}
	target := managedRoleName(c, prod(c))
	ts += gap(c, 20, 180)
	out = append(out, Event(c, ts, a, Call{Source: "iam.amazonaws.com", Name: "AttachRolePolicy", Region: "us-east-1", Account: prod(c),
		Params:   map[string]any{"roleName": target, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
		Scenario: s.scenario, Incident: inc, Detections: []string{"break_glass_used"}}))
	ts += gap(c, 30, 600)
	return append(out, Event(c, ts, a, Call{Source: "iam.amazonaws.com", Name: "DetachRolePolicy", Region: "us-east-1", Account: prod(c),
		Params: map[string]any{"roleName": target, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, Scenario: s.scenario, Incident: inc}))
}

func (source) Scenarios() []sdk.Scenario {
	sc := func(name, summary string, det []string, stratus, attack string, gen func(*sdk.Ctx, float64, string) []sdk.Ev, class string, anchors ...string) sdk.Scenario {
		s := sdk.Scenario{Name: name, Source: Kind, Summary: summary, Detections: det, Stratus: stratus, Attack: attack, Gen: gen, Class: class}
		if len(anchors) > 0 { // extra anchor event names for the scenario's one detection id
			s.Anchors = map[string][]string{det[0]: anchors}
		}
		return s
	}
	return append([]sdk.Scenario{
		sc("ci_terraform_apply", "GitHub Actions assumes the CI role via OIDC and applies Terraform changes to managed resources (planned in code, attribution high).", nil, "", "", scCIApply, sdk.ClassAttributionCase),
		sc("clickops_managed_resource", "An engineer signs in to the console and opens SSH to the world on a Terraform-managed security group.",
			[]string{"unplanned_change_managed_resource", "security_group_open_world"}, "", "", scClickops, sdk.ClassMisconfiguration),
		sc("s3_bucket_made_public", "Public access block removed, then a bucket policy with Principal \"*\".", []string{"s3_bucket_public"},
			"aws.exposure.public-bucket", "T1530", scBucketPublic, sdk.ClassAttack),
		sc("cloudtrail_logging_disabled", "StopLogging or DeleteTrail on the org trail.", []string{"logging_disabled"},
			"aws.defense-evasion.cloudtrail-stop", "T1562.001", scLoggingDisabled, sdk.ClassAttack),
		sc("iam_privilege_escalation", "A long-lived IAM user key creates a user, attaches AdministratorAccess and mints a key (attribution low, via owner tag).",
			[]string{"iam_privilege_escalation"}, "aws.persistence.iam-create-admin-user", "T1136.003", scPrivEsc, sdk.ClassAttack, "AwsApiCall/CreateAccessKey"),
		sc("offboarded_user_active", "An access key owned by an offboarded person is still used.", []string{"offboarded_still_active"}, "", "T1078.004", scOffboarded, sdk.ClassAttack, "AwsApiCall/ListBuckets"),
		sc("unattributed_change", "An untagged service user changes an SSM parameter: nobody to attribute it to.", nil, "", "", scUnattributed, sdk.ClassAttributionCase),
		sc("change_burst", "40 changes to one security group within about a minute (tests per-entity debounce).", nil, "", "", scBurst, sdk.ClassBenignControl),
		sc("platform_remediation", "The remediation tool's own role blocks public access; must be tagged actor_is_platform and never alerted on.", nil, "", "", scPlatform, sdk.ClassBenignControl),
		sc("root_account_used", "Root console sign-in followed by root access key creation.", []string{"root_activity"}, "", "T1078.004", scRoot, sdk.ClassAttack),
		sc("role_chaining", "SSO person assumes role A, then role B, then writes. Only role B is in sessionIssuer; attribution walks the chain: person, medium.", nil, "", "", scRoleChaining, sdk.ClassAttributionCase),
		sc("cross_account_role", "A staging-account role, assumed by a prod person, writes to a prod bucket (userIdentity.accountId differs from recipientAccountId).", nil, "", "", scCrossAccount, sdk.ClassAttributionCase),
		sc("saml_federation", "AssumeRoleWithSAML (SAMLUser, email as session name), then a write: person, high.", nil, "", "", scSAML, sdk.ClassAttributionCase),
		sc("federation_token", "GetFederationToken by an owner-tagged IAM user, then a write as FederatedUser: person via the issuer's owner tag, low.", nil, "", "", scFederationToken, sdk.ClassAttributionCase),
		sc("console_session_mfa", "Console GetSessionToken with MFA, then ClickOps writes as the IAM user: person low (MFA is not identity).", nil, "", "", scConsoleMFA, sdk.ClassAttributionCase),
		sc("username_session", "AssumedRole session named by a username, no mapping: attribution none.", nil, "", "", scUsernameSession, sdk.ClassAttributionCase),
		sc("break_glass_used", "A person assumes the break-glass role (kept outside Terraform for emergencies) and attaches AdministratorAccess to a production role, then detaches it. The baseline never uses the role.",
			[]string{"break_glass_used"}, "", "T1078.004", scBreakGlass, sdk.ClassAttack, "AwsApiCall/AssumeRole", "AwsApiCall/DetachRolePolicy"),
		sc("ambiguous_iam_user", "Two untagged IAM users carry display-name tags that fit the same person (Wei Chen, Chen Wei): attribution none, never guessed.", nil, "", "", scAmbiguousUser, sdk.ClassAttributionCase),
	}, changeScenarios()...)
}

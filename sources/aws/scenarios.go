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

// sgap is a gap inside an incident: drawn at full length and laid down at the slot's scale, so the incident fits
// its slot (Scenario.MaxSpan bounds the sum of the largest gaps).
func sgap(c *sdk.Ctx, sl sdk.Slot, lo, hi float64) float64 { return gap(c, lo, hi) * sl.Scale }

// assumeRole has caller call sts:AssumeRole. It returns the AssumeRole event and the actor that holds the new
// session. The caller's account can differ from roleAccount (cross-account): CloudTrail then records the
// caller's identity unchanged and the role's account as recipientAccountId. The new session's access key is the
// link: every later call by the session carries responseElements.credentials.accessKeyId.
func assumeRole(c *sdk.Ctx, ts float64, caller *Actor, roleAccount, roleName, session string, attr sdk.Attribution, s scn) (sdk.Ev, *Actor) {
	return assumeRoleID(c, ts, caller, roleAccount, roleName, session, attr, s, "")
}

// assumeRoleID is assumeRole into a role whose id is known (an API run's own role, whose CreateRole response
// named it): the session carries that id. An empty id is drawn. The draw is made either way, so the records
// after it come out the same.
func assumeRoleID(c *sdk.Ctx, ts float64, caller *Actor, roleAccount, roleName, session string, attr sdk.Attribution, s scn, id string) (sdk.Ev, *Actor) {
	rid, k := roleID(c), key(c, true)
	if id != "" {
		rid = id
	}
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

func scCIApply(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"ci_terraform_apply", inc}
	rec, actor := ciSession(c, ts, prod(c), ciRepo(c, 0), 3600)
	out := []sdk.Ev{wrapAssume(rec, actor, ts, prod(c), s)}
	pool := append(c.World.Res("aws_lambda_function", sdk.Query{Account: prod(c)}),
		c.World.Res("aws_iam_role", sdk.Query{Account: prod(c), Managed: sdk.Managed(true)})...)
	for _, i := range c.RNG.Perm(len(pool))[:3] {
		ts += sgap(c, sl, 2, 20)
		out = append(out, change(c, ts, actor, pool[i], s))
	}
	return out
}

func scClickops(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	p := sdk.PickPresent(c, c.World.ActivePeople, sl.Until)
	actor := SSO(c, p, prod(c), "AdministratorAccess", true)
	sg := sdk.Pick(c, c.World.Res("aws_security_group", sdk.Query{Account: prod(c), Managed: sdk.Managed(true)}))
	out := []sdk.Ev{consoleLogin(c, ts, actor, prod(c), "clickops_managed_resource", inc)}
	perm := map[string]any{"items": []any{map[string]any{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
		"ipRanges": map[string]any{"items": []any{map[string]any{"cidrIp": "0.0.0.0/0", "description": "debug"}}}}}}
	return append(out, Event(c, ts+sgap(c, sl, 30, 300), actor, Call{Source: "ec2.amazonaws.com", Name: "AuthorizeSecurityGroupIngress",
		Region: sg.Region, Account: prod(c), Res: &sg, Params: map[string]any{"groupId": sg.Name, "ipPermissions": perm},
		Response: authorizeIngressResponse(c, prod(c), sg.Name, 22, "0.0.0.0/0", "debug"), Scenario: "clickops_managed_resource", Incident: inc,
		Detections: []string{"unplanned_change_managed_resource", "security_group_open_world"}}))
}

func scBucketPublic(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	actor := SSO(c, sdk.PickPresent(c, c.World.ActivePeople, sl.Until), prod(c), "AdministratorAccess", false)
	b := sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{Account: prod(c), Managed: sdk.Managed(false)}))
	host := b.Name + ".s3.amazonaws.com"
	// CloudTrail records the policy as a parsed object, alongside an empty "policy" sub-resource key.
	policy := map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{
		"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::" + b.Name + "/*"}}}
	return []sdk.Ev{
		Event(c, ts, actor, Call{Source: "s3.amazonaws.com", Name: "DeleteBucketPublicAccessBlock", Region: "us-east-1", Account: prod(c), Res: &b,
			Params: map[string]any{"bucketName": b.Name, "Host": host, "publicAccessBlock": ""}, Scenario: "s3_bucket_made_public", Incident: inc}),
		Event(c, ts+sgap(c, sl, 5, 120), actor, Call{Source: "s3.amazonaws.com", Name: "PutBucketPolicy", Region: "us-east-1", Account: prod(c), Res: &b,
			Params:   map[string]any{"bucketName": b.Name, "Host": host, "bucketPolicy": policy, "policy": ""},
			Scenario: "s3_bucket_made_public", Incident: inc, Detections: []string{"s3_bucket_public"}}),
	}
}

func scLoggingDisabled(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	acct := sdk.Pick(c, []string{prod(c), staging(c)})
	actor := SSO(c, sdk.PickPresent(c, c.World.ActivePeople, sl.Until), acct, "AdministratorAccess", false)
	trail := c.World.Res("aws_cloudtrail", sdk.Query{Account: acct})[0]
	name := sdk.Pick(c, []string{nameStopLogging, nameDeleteTrail})
	e := Event(c, ts, actor, Call{Source: "cloudtrail.amazonaws.com", Name: name, Region: "us-east-1", Account: acct, Res: &trail,
		Params: map[string]any{"name": trail.ARN}, Scenario: "cloudtrail_logging_disabled", Incident: inc, Detections: []string{"logging_disabled"}})
	if name == nameDeleteTrail { // the StopLogging mapping is the scenario default; the delete has its own technique
		e.Label.Technique = &sdk.Technique{Stratus: "aws.defense-evasion.cloudtrail-delete", Attack: "T1562.001"}
	}
	return []sdk.Ev{e}
}

func scPrivEsc(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	actor := keyedUser(c, h.(BoundKey)) // owner-tagged: attribution low
	return escalation(c, sl, actor, scn{"iam_privilege_escalation", sl.Incident}, "", "", []string{"iam_privilege_escalation"})
}

// escalationSpan bounds escalation: AttachUserPolicy up to 10 s after CreateUser, CreateAccessKey up to 30 s after
// it, and the first use of the new key up to 120 s after that.
const escalationSpan = 30 + 120

// escalation is the privilege escalation both iam_privilege_escalation and the Okta-admin story plant: actor
// creates a user, attaches AdministratorAccess to it and mints its key, and the new key is then used, from the
// same address, to check what it can do. story and person are "" outside a story; dets ride AttachUserPolicy.
func escalation(c *sdk.Ctx, sl sdk.Slot, actor *Actor, s scn, story, person string, dets []string) []sdk.Ev {
	ts := sl.At
	user := "temp-" + c.Hex(6)
	call := func(name string, params, resp map[string]any, det ...string) Call {
		return Call{Source: "iam.amazonaws.com", Name: name, Region: "us-east-1", Account: prod(c), Params: params, Response: resp,
			Scenario: s.scenario, Incident: s.incident, Story: story, Person: person, Detections: det}
	}
	created := createUserResponse(c, ts, prod(c), user, nil)
	out := []sdk.Ev{
		Event(c, ts, actor, call("CreateUser", map[string]any{"userName": user}, created)),
		Event(c, ts+sgap(c, sl, 1, 10), actor, call("AttachUserPolicy", map[string]any{"userName": user, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, nil, dets...)),
	}
	t := ts + sgap(c, sl, 10, 30)
	key := createAccessKeyResponse(c, t, user)
	out = append(out, Event(c, t, actor, call("CreateAccessKey", map[string]any{"userName": user}, key)))
	// The minted key is used: the new admin user lists the account's roles.
	newKey, _ := key["accessKey"].(map[string]any)["accessKeyId"].(string)
	id, _ := created["user"].(map[string]any)["userId"].(string)
	admin := iamUserActor(sdk.IamUser{Name: user}, prod(c), newKey, actor.IP, id)
	admin.Attribution = actor.Attribution // the same hands as the key that created it
	k := Call{Source: "iam.amazonaws.com", Name: "ListRoles", Region: "us-east-1", Account: prod(c), ReadOnly: true,
		Params: readParams(c, "iam.amazonaws.com", "ListRoles", prod(c), "us-east-1"), Scenario: s.scenario, Incident: s.incident, Story: story, Person: person}
	return append(out, Event(c, t+sgap(c, sl, 10, 120), admin, k))
}

func scOffboarded(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	actor := keyedUser(c, h.(BoundKey)) // key owned by an offboarded person
	b := sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{Account: prod(c), Managed: sdk.Managed(true)}))
	return []sdk.Ev{
		Event(c, ts, actor, Call{Source: "s3.amazonaws.com", Name: "ListBuckets", Region: "us-east-1", Account: prod(c), ReadOnly: true,
			Params: readParams(c, "s3.amazonaws.com", "ListBuckets", prod(c), "us-east-1"), Scenario: "offboarded_user_active", Incident: inc}),
		Event(c, ts+sgap(c, sl, 5, 120), actor, Call{Source: "s3.amazonaws.com", Name: "PutBucketAcl", Region: "us-east-1", Account: prod(c), Res: &b,
			Params: publicReadACL(prod(c), b.Name), Scenario: "offboarded_user_active", Incident: inc,
			Detections: []string{"offboarded_still_active"}}),
	}
}

func scUnattributed(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	k := h.(BoundKey)
	acct, actor := k.account, keyedUser(c, k) // no owner tag
	r := sdk.Pick(c, c.World.Res("aws_ssm_parameter", sdk.Query{Account: acct}))
	return []sdk.Ev{change(c, ts, actor, r, scn{"unattributed_change", inc})}
}

func scBurst(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"change_burst", inc}
	rec, actor := ciSession(c, ts, prod(c), ciRepo(c, 1), 3600)
	sg := c.World.Res("aws_security_group", sdk.Query{Account: prod(c), Managed: sdk.Managed(true)})[0]
	out := []sdk.Ev{wrapAssume(rec, actor, ts, prod(c), s)}
	for i := 0; i < 40; i++ {
		ts += c.Uniform(0.2, 2.0) * sl.Scale
		out = append(out, change(c, ts, actor, sg, s))
	}
	return out
}

func scPlatform(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	b := sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{Account: prod(c), Managed: sdk.Managed(false)}))
	return []sdk.Ev{Event(c, ts, platform(c, prod(c)), Call{Source: "s3.amazonaws.com", Name: "PutBucketPublicAccessBlock", Region: "us-east-1",
		Account: prod(c), Res: &b, Params: map[string]any{"bucketName": b.Name, "PublicAccessBlockConfiguration": map[string]any{
			"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}},
		Scenario: "platform_remediation", Incident: inc})}
}

func scRoot(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	acct := sdk.Pick(c, []string{prod(c), staging(c)})
	actor := root(c, acct)
	t := ts + sgap(c, sl, 20, 200)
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
func scRoleChaining(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"role_chaining", inc}
	p := sdk.PickPresent(c, c.World.ActivePeople, sl.Until)
	person := SSO(c, p, prod(c), "AdministratorAccess", false)
	chain := sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "medium", Via: []string{"role/" + chainRoleA, "role/" + chainRoleB}}
	e1, a := assumeRole(c, ts, person, prod(c), chainRoleA, p.Email(), chain, s)
	ts += sgap(c, sl, 2, 20)
	e2, b := assumeRole(c, ts, a, prod(c), chainRoleB, "chained-deploy", chain, s)
	out := []sdk.Ev{e1, e2}
	for i := 0; i < 2; i++ {
		ts += sgap(c, sl, 5, 60)
		out = append(out, prodChange(c, ts, b, s))
	}
	return out
}

// scCrossAccount: an SSO person in prod assumes a role in staging; that role then writes to a prod bucket through
// the bucket policy. userIdentity.accountId (staging) differs from recipientAccountId (prod).
func scCrossAccount(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"cross_account_role", inc}
	p := sdk.PickPresent(c, c.World.ActivePeople, sl.Until)
	person := SSO(c, p, prod(c), "AdministratorAccess", false)
	attr := sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "medium", Via: []string{"role/" + crossRole}}
	e1, a := assumeRole(c, ts, person, staging(c), crossRole, p.Email(), attr, s)
	bucket := sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{Account: prod(c), Managed: sdk.Managed(true)}))
	out := []sdk.Ev{e1}
	for i := 0; i < 2; i++ {
		ts += sgap(c, sl, 5, 60)
		out = append(out, Event(c, ts, a, Call{Source: "s3.amazonaws.com", Name: "PutBucketVersioning", Region: "us-east-1", Account: prod(c), Res: &bucket,
			Params:   map[string]any{"bucketName": bucket.Name, "Host": bucket.Name + ".s3.amazonaws.com", "VersioningConfiguration": map[string]any{"Status": "Enabled"}},
			Scenario: s.scenario, Incident: inc}))
	}
	return out
}

// scSAML: AssumeRoleWithSAML. The IdP asserts the email, which becomes the session name.
func scSAML(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"saml_federation", inc}
	p := sdk.PickPresent(c, c.World.ActivePeople, sl.Until)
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
	return []sdk.Ev{e1, prodChange(c, ts+sgap(c, sl, 10, 90), actor, s)}
}

// scFederationToken: GetFederationToken by an owner-tagged IAM user. The federated name is free text chosen by
// the caller, so the only evidence is the issuing user's owner tag: low.
func scFederationToken(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"federation_token", inc}
	uk := h.(BoundKey)
	user, iss := uk.user, keyedUser(c, uk)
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
	return []sdk.Ev{e1, prodChange(c, ts+sgap(c, sl, 10, 90), actor, s)}
}

// scConsoleMFA: console session of an IAM user: GetSessionToken with MFA, then writes with the temporary key. MFA
// proves a second factor, not who the person is, so attribution stays low (owner tag only).
func scConsoleMFA(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"console_session_mfa", inc}
	uk := h.(BoundKey)
	user, base := uk.user, keyedUser(c, uk)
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
		ts += sgap(c, sl, 20, 200)
		out = append(out, prodChange(c, ts, session, s))
	}
	return out
}

// scUsernameSession: an assumed-role session named by a username, not an email. A name that matches a person's
// handle is a coincidence, not evidence, and no mapping exists: attribution none.
func scUsernameSession(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"username_session", inc}
	p := sdk.PickPresent(c, c.World.ActivePeople, sl.Until)
	none := sdk.Attribution{Kind: "none", Confidence: "none", SessionName: p.Handle}
	_, actor := assumeRole(c, ts, platform(c, prod(c)), prod(c), supportRole, p.Handle, none, s)
	ts += sgap(c, sl, 10, 90)
	first := prodChange(c, ts, actor, s)
	return []sdk.Ev{first, prodChange(c, ts+(30+gap(c, 0, 30))*sl.Scale, actor, s)}
}

// scAmbiguousUser: two untagged IAM users carry only a display-name tag, and both names fit one person (the
// default has "Wei Chen" and "Chen Wei", the same name in two orders): never guess which person, or which user.
func scAmbiguousUser(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	_, names := twins(c.World)
	actor := keyedUser(c, h.(BoundKey))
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
func scBreakGlass(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"break_glass_used", inc}
	p := sdk.PickPresent(c, c.World.ActivePeople, sl.Until)
	person := SSO(c, p, prod(c), "AdministratorAccess", false)
	role := breakGlassRole(c, prod(c))
	attr := sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "medium", Via: []string{"role/" + role}}
	e1, a := assumeRole(c, ts, person, prod(c), role, p.Email(), attr, s)
	out := []sdk.Ev{e1}
	target := managedRoleName(c, prod(c))
	ts += sgap(c, sl, 20, 180)
	out = append(out, Event(c, ts, a, Call{Source: "iam.amazonaws.com", Name: "AttachRolePolicy", Region: "us-east-1", Account: prod(c),
		Params:   map[string]any{"roleName": target, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
		Scenario: s.scenario, Incident: inc, Detections: []string{"break_glass_used"}}))
	ts += sgap(c, sl, 30, 600)
	return append(out, Event(c, ts, a, Call{Source: "iam.amazonaws.com", Name: "DetachRolePolicy", Region: "us-east-1", Account: prod(c),
		Params: map[string]any{"roleName": target, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, Scenario: s.scenario, Incident: inc}))
}

func (source) Scenarios() []sdk.Scenario {
	type gen = func(*sdk.Ctx, sdk.Slot, sdk.Handles) []sdk.Ev
	type plan = func(*sdk.Planner, sdk.Slot) (sdk.Handles, error)
	sc := func(name, summary string, det []string, stratus, attack string, span float64, pl plan, g gen, class string, anchors ...string) sdk.Scenario {
		s := sdk.Scenario{Name: name, Source: Kind, Summary: summary, Detections: det, Stratus: stratus, Attack: attack,
			MaxSpan: sdk.Span(span), Plan: pl, Gen: g, Class: class}
		if len(anchors) > 0 { // extra anchor event names for the scenario's one detection id
			s.Anchors = map[string][]string{det[0]: anchors}
		}
		return s
	}
	return append([]sdk.Scenario{
		sc("ci_terraform_apply", "GitHub Actions assumes the CI role via OIDC and applies Terraform changes to managed resources (planned in code, attribution high).", nil, "", "", 3*20, nil, scCIApply, sdk.ClassAttributionCase),
		sc("clickops_managed_resource", "An engineer signs in to the console and opens SSH to the world on a Terraform-managed security group.",
			[]string{"unplanned_change_managed_resource", "security_group_open_world"}, "", "", 300, nil, scClickops, sdk.ClassMisconfiguration),
		sc("s3_bucket_made_public", "Public access block removed, then a bucket policy with Principal \"*\".", []string{"s3_bucket_public"},
			"aws.exposure.public-bucket", "T1530", 120, nil, scBucketPublic, sdk.ClassAttack),
		sc("cloudtrail_logging_disabled", "StopLogging or DeleteTrail on the org trail.", []string{"logging_disabled"},
			"aws.defense-evasion.cloudtrail-stop", "T1562.001", 0, nil, scLoggingDisabled, sdk.ClassAttack),
		sc("iam_privilege_escalation", "A long-lived IAM user key creates a user, attaches AdministratorAccess and mints a key, which is then used (attribution low, via owner tag).",
			[]string{"iam_privilege_escalation"}, "aws.persistence.iam-create-admin-user", "T1136.003", escalationSpan, planOwned, scPrivEsc, sdk.ClassAttack, "AwsApiCall/CreateAccessKey"),
		sc("offboarded_user_active", "An access key owned by an offboarded person is still used.", []string{"offboarded_still_active"}, "", "T1078.004", 120, planOffboarded, scOffboarded, sdk.ClassAttack, "AwsApiCall/ListBuckets"),
		sc("unattributed_change", "An untagged service user changes an SSM parameter: nobody to attribute it to.", nil, "", "", 0, planUntagged, scUnattributed, sdk.ClassAttributionCase),
		sc("change_burst", "40 changes to one security group within about a minute (tests per-entity debounce).", nil, "", "", 40*2.0, nil, scBurst, sdk.ClassBenignControl),
		sc("platform_remediation", "The remediation tool's own role blocks public access; must be tagged actor_is_platform and never alerted on.", nil, "", "", 0, nil, scPlatform, sdk.ClassBenignControl),
		sc("root_account_used", "Root console sign-in followed by root access key creation.", []string{"root_activity"}, "", "T1078.004", 200, nil, scRoot, sdk.ClassAttack),
		sc("role_chaining", "SSO person assumes role A, then role B, then writes. Only role B is in sessionIssuer; attribution walks the chain: person, medium.", nil, "", "", 20+2*60, nil, scRoleChaining, sdk.ClassAttributionCase),
		sc("cross_account_role", "A staging-account role, assumed by a prod person, writes to a prod bucket (userIdentity.accountId differs from recipientAccountId).", nil, "", "", 2*60, nil, scCrossAccount, sdk.ClassAttributionCase),
		sc("saml_federation", "AssumeRoleWithSAML (SAMLUser, email as session name), then a write: person, high.", nil, "", "", 90, nil, scSAML, sdk.ClassAttributionCase),
		sc("federation_token", "GetFederationToken by an owner-tagged IAM user, then a write as FederatedUser: person via the issuer's owner tag, low.", nil, "", "", 90, planOwned, scFederationToken, sdk.ClassAttributionCase),
		sc("console_session_mfa", "Console GetSessionToken with MFA, then ClickOps writes as the IAM user: person low (MFA is not identity).", nil, "", "", 2*200, planOwnedOnce, scConsoleMFA, sdk.ClassAttributionCase),
		sc("username_session", "AssumedRole session named by a username, no mapping: attribution none.", nil, "", "", 90+30+30, nil, scUsernameSession, sdk.ClassAttributionCase),
		sc("break_glass_used", "A person assumes the break-glass role (kept outside Terraform for emergencies) and attaches AdministratorAccess to a production role, then detaches it. The baseline never uses the role.",
			[]string{"break_glass_used"}, "", "T1078.004", 180+600, nil, scBreakGlass, sdk.ClassAttack, "AwsApiCall/AssumeRole", "AwsApiCall/DetachRolePolicy"),
		sc("ambiguous_iam_user", "Two untagged IAM users carry display-name tags that fit the same person (Wei Chen, Chen Wei): attribution none, never guessed.", nil, "", "", 0, planTwin, scAmbiguousUser, sdk.ClassAttributionCase),
		revokedKeyScenario(),
	}, append(append(changeScenarios(), attrplantScenarios()...), postureDriftScenario())...)
}

package aws

import (
	"sort"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Timeline truth for every successful AWS write (docs/timeline-truth.md, hub ADR-0002: every successful change is
// a row). The change stories, the credential plan and scenario files write their own rows; every other write, a
// deploy step, a hand change, an Auto Scaling launch, a lookalike or a planted scenario's change, gets its row
// here, from the table below: the verb and, for an update, the changed path, read from the call the record logs.
// Event attaches the row; a writer that sets Ev.Changes itself replaces it.

// awsWrite is what one successful write call does to the entity it names.
type awsWrite struct {
	action string // create, update or delete (ADR-0002 "Noun and verb")
	path   string // update: the changed part, as the request names it; "" for create and delete
	op     string // update: set (default), add or remove
	known  bool   // the record carries the new value of path
	// entities names what the call changed: subject (as the record names it) and canonical entity key. nil: the
	// ARNs the record lists in resources.
	entities func(k *Call) []entityRef
	// paths, when set, reads the changed paths from the request (an UpdateFunctionConfiguration names only what
	// it changes).
	paths func(k *Call) []string
}

// entityRef is one entity a call changed.
type entityRef struct{ subject, entity string }

// awsWrites are the write calls whose truth the source derives. A write the source can emit that is neither here,
// nor written by its own builder, nor in truthExempt is a test failure (TestEveryAWSWriteHasTruth).
var awsWrites = map[string]awsWrite{
	// EC2
	"RunInstances":                  {action: "create", path: "instanceType", known: true, entities: runInstances},
	"AutomatedDefaultVpcCreation":   {action: "create"},
	"AuthorizeSecurityGroupIngress": {action: "update", path: "ipPermissions", op: "add", known: true, entities: securityGroupRef},
	"RevokeSecurityGroupIngress":    {action: "update", path: "ipPermissions", op: "remove", known: true, entities: securityGroupEntities},
	"CreateTags":                    {action: "update", path: "tags", op: "add", known: true, entities: ec2TagEntities},
	"DeleteTags":                    {action: "update", path: "tags", op: "remove", known: true, entities: ec2TagEntities},
	"ModifyInstanceAttribute":       {action: "update", known: true, paths: paramsBut("instanceId")},
	// S3: the paths the schema and the change stories write
	"CreateBucket":                  {action: "create"},
	"DeleteBucket":                  {action: "delete"},
	"PutBucketPolicy":               {action: "update", path: "bucketPolicy", known: true},
	"DeleteBucketPolicy":            {action: "update", path: "bucketPolicy"},
	"PutBucketAcl":                  {action: "update", path: "AccessControlPolicy", known: true},
	"PutBucketLifecycle":            {action: "update", path: "LifecycleConfiguration", known: true},
	"PutBucketTagging":              {action: "update", path: "Tagging", known: true},
	"PutBucketVersioning":           {action: "update", path: "VersioningConfiguration", known: true},
	"PutBucketPublicAccessBlock":    {action: "update", path: "PublicAccessBlockConfiguration", known: true},
	"DeleteBucketPublicAccessBlock": {action: "update", path: "PublicAccessBlockConfiguration"},
	"PutBucketEncryption":           {action: "update", path: "ServerSideEncryptionConfiguration", known: true},
	"PutBucketLogging":              {action: "update", path: "BucketLoggingStatus", known: true},
	// IAM: a role is keyed without its path (role names are unique per account), as the change stories key it
	"AttachRolePolicy":   {action: "update", path: "attachedPolicies", op: "add", known: true, entities: iamRole},
	"DetachRolePolicy":   {action: "update", path: "attachedPolicies", op: "remove", known: true, entities: iamRole},
	"PutRolePolicy":      {action: "update", path: "inlinePolicies", known: true, entities: iamRole, paths: inlinePolicyPath},
	"DeleteRolePolicy":   {action: "update", path: "inlinePolicies", op: "remove", known: true, entities: iamRole, paths: inlinePolicyPath},
	"CreateRole":         {action: "create", entities: iamRole},
	"DeleteRole":         {action: "delete", entities: iamRole},
	"CreateUser":         {action: "create", entities: iamUser},
	"DeleteUser":         {action: "delete", entities: iamUser},
	"AttachUserPolicy":   {action: "update", path: "attachedPolicies", op: "add", known: true, entities: iamUser},
	"DetachUserPolicy":   {action: "update", path: "attachedPolicies", op: "remove", known: true, entities: iamUser},
	"PutUserPolicy":      {action: "update", path: "inlinePolicies", known: true, entities: iamUser, paths: inlinePolicyPath},
	"CreateLoginProfile": {action: "update", path: "loginProfile", entities: iamUser},
	// Lambda and SSM
	"UpdateFunctionCode20150331v2":          {action: "update", path: "code", known: true},
	"UpdateFunctionConfiguration20150331v2": {action: "update", known: true, paths: paramsBut("functionName")},
	"PutParameter":                          {action: "update", path: "value"}, // a SecureString's value is never logged
	// Step Functions: starting an execution adds one to the machine's executions
	"StartExecution": {action: "update", path: "executions", op: "add", known: true, entities: statesMachine},
	// ECR: an image push points a tag at a new digest (the response names it), an update of the repository
	"PutImage": {action: "update", known: true, paths: ecrImagePath},
	// Run Command: a command sent to instances is added as ssmCommands/<commandId> on each instance, with the
	// document name as its after value, matching the timeline's normalizer.
	"SendCommand": {action: "update", paths: ssmCommandPaths, op: "add", known: true, entities: ssmCommandInstances},
	// KMS grants: a grant is a named part of its key (the key is in resources) with its own grantee and
	// operations, so each keeps its own path, grants/<grant id>, as an inline policy does: CreateGrant sets it
	// (the response names the id), RetireGrant removes it (additionalEventData names the id)
	"CreateGrant": {action: "update", known: true, paths: kmsGrantPath},
	"RetireGrant": {action: "update", op: "remove", known: true, paths: kmsGrantPath},
	// Posture writes (aws.events.posture_writes), from captured records: a KMS key and its rotation and tags, a
	// DynamoDB table's point-in-time recovery and a secret's rotation (each names its entity in resources or its
	// response), a log group's retention, a VPC flow log, and the account-wide settings that have no ARN
	"CreateKey":                       {action: "create"},
	"EnableKeyRotation":               {action: "update", path: "keyRotationEnabled", known: true},
	"TagResource":                     {action: "update", path: "tags", op: "add", known: true},
	"UpdateContinuousBackups":         {action: "update", path: "pointInTimeRecoverySpecification", known: true},
	"RotateSecret":                    {action: "update", path: "rotationRules", known: true, entities: secretEntities},
	"PutSecretValue":                  {action: "update", path: "value", entities: secretEntities}, // the value is never logged
	"UpdateSecretVersionStage":        {action: "update", path: "versionStages", known: true, entities: secretEntities},
	"PutRetentionPolicy":              {action: "update", path: "retentionInDays", known: true, entities: logGroupEntities},
	"CreateFlowLogs":                  {action: "create", entities: flowLogEntities},
	"EnableEbsEncryptionByDefault":    {action: "update", path: "ebsEncryptionByDefault", known: true, entities: accountSetting("ec2", "ebs-encryption-by-default")},
	"EnableSnapshotBlockPublicAccess": {action: "update", path: "state", known: true, entities: accountSetting("ec2", "snapshot-block-public-access")},
	"UpdateAccountPasswordPolicy":     {action: "update", path: "passwordPolicy", known: true, entities: accountSetting("iam", "password-policy")},
	// CloudTrail
	"CreateTrail":  {action: "create"},
	"DeleteTrail":  {action: "delete"},
	"UpdateTrail":  {action: "update", known: true, paths: paramsBut("name")},
	"StartLogging": {action: "update", path: "isLogging", known: true},
	"StopLogging":  {action: "update", path: "isLogging", known: true},
}

// truthExempt are the successful writes that change no entity a timeline keeps, or whose record does not name
// the entity they change, each with the reason. TestEveryAWSWriteHasTruth reads this list.
var truthExempt = map[string]string{
	"SharedSnapshotVolumeCreated":           "the record names the shared snapshot it copied, not the volume EC2 created, so no entity can be keyed",
	"GetSessionToken":                       "issues temporary credentials; changes no resource",
	"GetFederationToken":                    "issues temporary credentials; changes no resource",
	"GetScopedCredentials":                  "issues temporary credentials; changes no resource",
	"UpdateInstanceInformation":             "the SSM Agent's heartbeat: reports the agent's version and ping status; changes no configuration",
	"UpdateInstanceAssociationStatus":       "the SSM Agent reporting how a State Manager association ran on its instance; changes no configuration",
	"PutInventory":                          "the SSM Agent reporting the instance's inventory (applications, network, services); changes no configuration",
	"PutComplianceItems":                    "the SSM Agent reporting an association's compliance items; changes no configuration",
	"GetDeployablePatchSnapshotForInstance": "the SSM Agent asking for an instance's patch snapshot; changes no configuration",
	"PutEvaluations":                        "AWS Config recording a rule evaluation's compliance result; changes no configuration",
	"InitiateLayerUpload":                   "one step of uploading an image layer; the image a push publishes is PutImage's row",
	"UploadLayerPart":                       "one part of an image layer; the image a push publishes is PutImage's row",
	"CompleteLayerUpload":                   "the last step of uploading an image layer; the image a push publishes is PutImage's row",
	"SendTaskHeartbeat":                     "a task token reported alive; changes no resource",
	"SendTaskSuccess":                       "a task token reported succeeded; changes no resource",
	"SendTaskFailure":                       "a task token reported failed; changes no resource",
	"CreateLogStream":                       "a workload opening a stream for its own log output; log data, not configuration",
	"DeleteLogStream":                       "a workload deleting one of its old log streams; log data, not configuration",
	"SendSSHPublicKey":                      "pushes a one-time SSH key the instance accepts for 60 seconds; changes no configuration",
	"RotationStarted":                       "Secrets Manager reporting that a rotation began; the secret's change is RotateSecret's, PutSecretValue's and UpdateSecretVersionStage's rows",
	"RotationSucceeded":                     "Secrets Manager reporting that a rotation ended; the secret's change is RotateSecret's, PutSecretValue's and UpdateSecretVersionStage's rows",
}

// autoChanges is the timeline truth of the successful write k by a, or nil when the table has no row for it
// (an access key call, which keyChanges handles, or an exempt call).
func autoChanges(c *sdk.Ctx, a *Actor, k *Call, eventID string) []sdk.Change {
	switch k.Name {
	case "CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey":
		return accessKeyChanges(c, a, k)
	}
	w, ok := awsWrites[k.Name]
	if !ok {
		return nil
	}
	ents := resourceEntities(k)
	if w.entities != nil {
		ents = w.entities(k)
	}
	if len(ents) == 0 {
		return nil
	}
	var paths []sdk.ChangePath
	if w.action == "update" {
		names := []string{w.path}
		if w.paths != nil {
			names = w.paths(k)
		}
		for _, p := range names {
			cp := sdk.ChangePath{Path: p, Known: w.known, Op: w.op}
			if k.Name == "StartLogging" || k.Name == "StopLogging" {
				cp.After = map[string]string{"StartLogging": "true", "StopLogging": "false"}[k.Name]
			}
			if k.Name == "PutImage" {
				cp.After = str(sub(sub(k.Response, "image"), "imageId"), "imageDigest")
				if p == "images" {
					cp.Op = "add" // an untagged push adds an image without moving a tag
				}
			}
			switch k.Name {
			case "StartExecution":
				cp.After = str(k.Response, "executionArn")
			case "SendCommand":
				cp.After = str(k.Params, "documentName")
			}
			paths = append(paths, cp)
		}
	} else if w.path != "" {
		paths = []sdk.ChangePath{{Path: w.path, Known: w.known}}
	}
	out := make([]sdk.Change, 0, len(ents))
	for _, en := range ents {
		out = append(out, sdk.Change{Subject: en.subject, Entity: en.entity, Action: w.action, SourceAction: k.Name,
			Paths: paths, ActorRaw: changeActor(a), ActorEntity: actorLink(a), ActorSession: a.session,
			Lifetime: lifetime(c, en.entity, w.action, eventID), Kind: changeKind(a, k)})
	}
	return out
}

// accessKeyChanges is the truth of an access key call the credential plan did not write (a service user's first
// key, a key a scenario creates or disables). The key's owner is the user the request or response names, the
// caller when an IAM user or the root user manages its own keys, or the owner this run created the key for.
func accessKeyChanges(c *sdk.Ctx, a *Actor, k *Call) []sdk.Change {
	st := state(c)
	user, _ := k.Params["userName"].(string)
	id, _ := k.Params["accessKeyId"].(string)
	status, _ := k.Params["status"].(string)
	if k.Name == "CreateAccessKey" {
		ak, _ := k.Response["accessKey"].(map[string]any)
		id, _ = ak["accessKeyId"].(string)
		if u, _ := ak["userName"].(string); user == "" {
			user = u
		}
	}
	if id == "" {
		return nil
	}
	owner := ""
	switch {
	case user != "":
		owner = userARN(k.Account, user)
	case a.Identity["type"] == "Root":
		owner = "arn:aws:iam::" + k.Account + ":root" // the root user's own key
	case a.Identity["type"] == "IAMUser":
		if u, _ := a.Identity["userName"].(string); u != "" {
			owner = userARN(k.Account, u)
		}
	}
	created, ok := st.keyOwner[keyEntity(id)]
	if owner == "" {
		owner = created
	}
	life := sdk.LifetimeByID + id
	if k.Name == "CreateAccessKey" {
		st.keyOwner[keyEntity(id)] = owner
	} else if !ok {
		life = sdk.LifetimePreWindow // a key this run never created was made before the window
	}
	ch := keyChange(a, k.Account, user, id, k.Name, status, life, "")
	ch[0].Related = nil
	if owner != "" {
		ch[0].Related = []string{owner}
	}
	ch[0].ActorEntity, ch[0].ActorSession, ch[0].Kind = actorLink(a), a.session, changeKind(a, k)
	return ch
}

// lifetime names the incarnation of entity a change belongs to. A create starts a lifetime named by its event id
// (unique in the run); a later change of the entity belongs to it until a delete ends it. A change of an entity
// this run never created belongs to the lifetime that began before the window.
func lifetime(c *sdk.Ctx, entity, action, eventID string) string {
	st := state(c)
	switch action {
	case "create":
		t := sdk.LifetimeByID + eventID
		st.lifetimes[entity] = t
		return t
	case "delete":
		t, ok := st.lifetimes[entity]
		delete(st.lifetimes, entity)
		if ok {
			return t
		}
		return sdk.LifetimePreWindow
	}
	if t, ok := st.lifetimes[entity]; ok {
		return t
	}
	return sdk.LifetimePreWindow
}

// changeActor is how a timeline names the actor: the identity ARN, or the service a typeless service identity
// names (invokedBy).
func changeActor(a *Actor) string {
	if s := actorRaw(a); s != "" {
		return s
	}
	s, _ := a.Identity["invokedBy"].(string)
	return s
}

// actorLink is who a change's actor links to: the service account of a pod whose session's start is in the log,
// or the person a person's session names (the truth builder keeps that link only when the record carries the
// Identity Center evidence ADR-0002 accepts).
func actorLink(a *Actor) string {
	if a.workload != "" {
		return a.workload
	}
	if a.Attribution.Kind == "person" && a.Attribution.Value != "" {
		return sdk.PersonKey(a.Attribution.Value)
	}
	return ""
}

// changeKind is where a routine change came from, for the truth row's kind: a CI deploy, a person's hand change,
// an Auto Scaling launch or an EC2 service event. The truth builder sets story, scenario, lookalike and
// credential_plan from the label, which take precedence.
func changeKind(a *Actor, k *Call) string {
	switch {
	case k.EventType == "AwsServiceEvent":
		return sdk.KindServiceEvent
	case a.Kind == "pod":
		return sdk.KindWorkload
	case k.Name == "RunInstances" && a.Attribution.Value == "autoscaling.amazonaws.com":
		return sdk.KindScaleOut
	case a.Attribution.Kind == "repo" || a.Attribution.Kind == "ci_role":
		return sdk.KindDeploy
	case a.Attribution.Kind == "person":
		return sdk.KindHandChange
	}
	return ""
}

// resourceEntities are the ARNs the call lists in resources.
func resourceEntities(k *Call) []entityRef {
	var out []entityRef
	if k.Res != nil && k.Res.ARN != "" {
		return []entityRef{{k.Res.ARN, "aws:" + k.Res.ARN}}
	}
	for _, r := range k.Resources {
		m, _ := r.(map[string]any)
		if arn, _ := m["ARN"].(string); arn != "" {
			out = append(out, entityRef{arn, "aws:" + arn})
		}
	}
	if len(out) == 0 {
		// a call that lists no resources names its entity in the request
		if b, _ := k.Params["bucketName"].(string); b != "" {
			arn := "arn:aws:s3:::" + b
			return []entityRef{{arn, "aws:" + arn}}
		}
		if n, _ := k.Params["name"].(string); n != "" && k.Source == "cloudtrail.amazonaws.com" {
			arn := n
			if !strings.HasPrefix(n, "arn:") {
				arn = "arn:aws:cloudtrail:" + k.Region + ":" + k.Account + ":trail/" + n
			}
			return []entityRef{{arn, "aws:" + arn}}
		}
	}
	return out
}

// securityGroupEntities is the security group a call names: its resources, else the request's groupId in the call's
// Region and account (a captured record lists no resources).
func securityGroupEntities(k *Call) []entityRef {
	if out := resourceEntities(k); len(out) > 0 {
		return out
	}
	if id, _ := k.Params["groupId"].(string); id != "" {
		arn := "arn:aws:ec2:" + k.Region + ":" + k.Account + ":security-group/" + id
		return []entityRef{{arn, "aws:" + arn}}
	}
	return nil
}

// secretEntities is the secret a Secrets Manager call names: its resources, else the ARN its response names.
func secretEntities(k *Call) []entityRef {
	if out := resourceEntities(k); len(out) > 0 {
		return out
	}
	if arn := str(k.Response, "arn"); arn != "" {
		return []entityRef{{arn, "aws:" + arn}}
	}
	return nil
}

// logGroupEntities is the log group a CloudWatch Logs call names by its logGroupName, keyed by its ARN.
func logGroupEntities(k *Call) []entityRef {
	if out := resourceEntities(k); len(out) > 0 {
		return out
	}
	if name, _ := k.Params["logGroupName"].(string); name != "" {
		arn := "arn:aws:logs:" + k.Region + ":" + k.Account + ":log-group:" + name
		return []entityRef{{arn, "aws:" + arn}}
	}
	return nil
}

// flowLogEntities are the flow logs a CreateFlowLogs response names in flowLogIdSet, each keyed by its ARN.
func flowLogEntities(k *Call) []entityRef {
	set := sub(sub(k.Response, "CreateFlowLogsResponse"), "flowLogIdSet")
	var ids []string
	switch v := set["item"].(type) {
	case string:
		ids = append(ids, v)
	case []any:
		for _, x := range v {
			if id, _ := x.(string); id != "" {
				ids = append(ids, id)
			}
		}
	}
	var out []entityRef
	for _, id := range ids {
		arn := "arn:aws:ec2:" + k.Region + ":" + k.Account + ":vpc-flow-log/" + id
		out = append(out, entityRef{arn, "aws:" + arn})
	}
	return out
}

// accountSetting keys an account-wide setting, which has no ARN: aws:account-setting/<account>/<service>/<setting>
// for a global service (IAM's password policy), with the Region before the service for a Regional one (EC2's EBS
// encryption by default and snapshot block public access are per Region).
func accountSetting(service, setting string) func(k *Call) []entityRef {
	return func(k *Call) []entityRef {
		key := "account-setting/" + k.Account + "/" + service + "/" + setting
		if service != "iam" {
			key = "account-setting/" + k.Account + "/" + k.Region + "/" + service + "/" + setting
		}
		return []entityRef{{key, "aws:" + key}}
	}
}

// ec2ARNTypes maps an EC2 resource id's prefix to the resource type in its ARN.
var ec2ARNTypes = map[string]string{"i-": "instance", "sg-": "security-group", "vpc-": "vpc", "subnet-": "subnet", "vol-": "volume"}

// ec2TagEntities are the resources a CreateTags or DeleteTags request names in resourcesSet, one per resource:
// the call's resource keeps its ARN, another is keyed by the ARN its id prefix gives. An id of another kind is
// left out; a request that names none falls back to the call's resources.
func ec2TagEntities(k *Call) []entityRef {
	set, _ := k.Params["resourcesSet"].(map[string]any)
	items, _ := set["items"].([]any)
	var out []entityRef
	for _, it := range items {
		m, _ := it.(map[string]any)
		id, _ := m["resourceId"].(string)
		if id == "" {
			continue
		}
		if k.Res != nil && k.Res.ARN != "" && k.Res.Name == id {
			out = append(out, entityRef{k.Res.ARN, "aws:" + k.Res.ARN})
			continue
		}
		for prefix, typ := range ec2ARNTypes {
			if strings.HasPrefix(id, prefix) {
				arn := "arn:aws:ec2:" + k.Region + ":" + k.Account + ":" + typ + "/" + id
				out = append(out, entityRef{arn, "aws:" + arn})
				break
			}
		}
	}
	if len(out) == 0 {
		return resourceEntities(k)
	}
	return out
}

// runInstances are the instances a RunInstances response names.
func runInstances(k *Call) []entityRef {
	set, _ := k.Response["instancesSet"].(map[string]any)
	items, _ := set["items"].([]any)
	var out []entityRef
	for _, it := range items {
		m, _ := it.(map[string]any)
		if id, _ := m["instanceId"].(string); id != "" {
			arn := "arn:aws:ec2:" + k.Region + ":" + k.Account + ":instance/" + id
			out = append(out, entityRef{arn, "aws:" + arn})
		}
	}
	return out
}

// iamRole is the role a call names: the subject as the record lists it (path included), the entity without the
// path, as role names are unique per account.
func iamRole(k *Call) []entityRef {
	name, _ := k.Params["roleName"].(string)
	subject := ""
	if k.Res != nil && k.Res.Kind == "aws_iam_role" {
		subject = k.Res.ARN
		if name == "" {
			name = k.Res.Name
		}
	}
	if name == "" {
		return nil
	}
	if subject == "" {
		subject = "arn:aws:iam::" + k.Account + ":role/" + name
	}
	return []entityRef{{subject, "aws:arn:aws:iam::" + k.Account + ":role/" + name}}
}

// iamUser is the user a call names.
func iamUser(k *Call) []entityRef {
	name, _ := k.Params["userName"].(string)
	if name == "" {
		return nil
	}
	arn := userARN(k.Account, name)
	return []entityRef{{arn, "aws:" + arn}}
}

// statesMachine is the state machine a StartExecution request names, without the version or alias it was started
// through: those only select the definition that runs, and the execution belongs to the machine.
func statesMachine(k *Call) []entityRef {
	arn, _ := k.Params["stateMachineArn"].(string)
	if arn == "" {
		return nil
	}
	arn = sfnBase(arn)
	return []entityRef{{arn, "aws:" + arn}}
}

// ssmCommandPaths is the path a SendCommand adds on each instance it names: ssmCommands/<commandId>, the
// commandId from the response's command, or ssmCommands when the response names none (an add to the collection).
func ssmCommandPaths(k *Call) []string {
	if id := str(sub(k.Response, "command"), "commandId"); id != "" {
		return []string{"ssmCommands/" + id}
	}
	return []string{"ssmCommands"}
}

// ssmCommandInstances are the instances a SendCommand request names by id (its record lists no resources): a
// command sent to tag targets names no instance, so it has no row.
func ssmCommandInstances(k *Call) []entityRef {
	ids, _ := k.Params["instanceIds"].([]any)
	var out []entityRef
	for _, v := range ids {
		if id, _ := v.(string); id != "" {
			arn := "arn:aws:ec2:" + k.Region + ":" + k.Account + ":instance/" + id
			out = append(out, entityRef{arn, "aws:" + arn})
		}
	}
	return out
}

// kmsGrantPath is the path of the grant a CreateGrant or RetireGrant names: grants/<grant id>, the id from
// CreateGrant's response or RetireGrant's additionalEventData; grants when the record names none.
func kmsGrantPath(k *Call) []string {
	id := str(k.Response, "grantId")
	if k.Name == "RetireGrant" {
		id = str(sub(k.Extra, "additionalEventData"), "grantId")
	}
	if id == "" {
		return []string{"grants"}
	}
	return []string{"grants/" + id}
}

// sfnBase folds a state machine ARN to the machine it names: a qualified ARN (a version or alias after the
// machine name) loses its qualifier; an unqualified ARN is unchanged.
func sfnBase(arn string) string {
	parts := strings.Split(arn, ":")
	if len(parts) == 8 {
		return strings.Join(parts[:7], ":")
	}
	return arn
}

// paramsBut reads the changed paths of an update from the request: every parameter but the entity's name.
// inlinePolicyPath is the path of the inline policy a PutRolePolicy, DeleteRolePolicy or PutUserPolicy request names:
// inlinePolicies/<policyName>. An inline policy is a named part of its role or user with its own document, so
// each policy keeps its own before and after value; a request without a name falls back to inlinePolicies. A Put
// sets the policy's document (it creates or replaces it), so its op is set; a Delete removes the policy.
func inlinePolicyPath(k *Call) []string {
	if n, _ := k.Params["policyName"].(string); n != "" {
		return []string{"inlinePolicies/" + n}
	}
	return []string{"inlinePolicies"}
}

func paramsBut(skip string) func(k *Call) []string {
	return func(k *Call) []string {
		var out []string
		for p := range k.Params {
			if p != skip {
				out = append(out, p)
			}
		}
		sort.Strings(out)
		return out
	}
}

// ecrImagePath is the part of a repository an image push changes: the tag it points at the new digest
// (imageTags/<tag>), or, for an untagged push, the repository's images.
func ecrImagePath(k *Call) []string {
	if tag, _ := k.Params["imageTag"].(string); tag != "" {
		return []string{"imageTags/" + tag}
	}
	return []string{"images"}
}

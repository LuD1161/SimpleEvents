package aws

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

const (
	citeARN       = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html"
	citeUserID    = "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html"
	citeRecord    = "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html"
	citeUniqueIDs = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-unique-ids"
	citeGlobal    = "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html#cloudtrail-concepts-global-service-events"
	citeS3Entries = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-understanding-s3-entries.html"
	// citeS3Info: S3 logs a request with no credentials under userIdentity type AWSAccount with the account
	// "anonymous" (the bucket owner receives the record).
	citeS3Info     = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html"
	citeRegions    = "https://docs.aws.amazon.com/global-infrastructure/latest/regions/aws-regions.html"
	citeKMSLogging = "https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html"
	// citeGoUA: aws-sdk-go-v2's user agent middleware (os, lang, md, then exec-env when AWS_EXECUTION_ENV is set)
	// and each service client's api/<id>#<module version> key (for example "cloudwatchlogs" for CloudWatch Logs).
	citeGoUA = "https://github.com/aws/aws-sdk-go-v2/blob/v1.32.2/aws/middleware/user_agent.go"
	// citeEC2Errors: EC2 reports client and server errors; in CloudTrail the code carries a Client. or Server.
	// prefix (corpus/flaws_stats.json: Client.UnauthorizedOperation, Client.RequestLimitExceeded,
	// Server.InsufficientInstanceCapacity).
	citeEC2Errors = "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/errors-overview.html"
	// citeGetCallerIdentity: "No permissions are required to perform this operation."
	citeGetCallerIdentity = "https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html"
	// citeReadOnlyAccess and citePowerUserAccess: the AWS managed policies (ReadOnlyAccess v192, PowerUserAccess v12).
	citeReadOnlyAccess  = "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ReadOnlyAccess.html"
	citePowerUserAccess = "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/PowerUserAccess.html"
	// citeIAMHost: the IAM CloudTrail examples carry tlsDetails.clientProvidedHostHeader "iam.amazonaws.com", IAM's
	// one (global) endpoint.
	citeIAMHost = "https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html"
	// citeIAMUser and citeIAMAccessKey: the User (Arn, CreateDate, Path, UserId, UserName required) and AccessKey
	// (AccessKeyId, Status, UserName required; CreateDate) types CreateUser and CreateAccessKey return.
	citeIAMUser      = "https://docs.aws.amazon.com/IAM/latest/APIReference/API_User.html"
	citeIAMAccessKey = "https://docs.aws.amazon.com/IAM/latest/APIReference/API_AccessKey.html"
	// citeSGIngress: AuthorizeSecurityGroupIngress returns return and securityGroupRuleSet, the rules added.
	citeSGIngress = "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html"
)

// awsCallOK reports whether r is a successful AwsApiCall of eventName name.
func awsCallOK(r *sanity.Rec, name string) bool {
	return sanity.Str(r.M, "eventType") == "AwsApiCall" && sanity.Str(r.M, "eventName") == name && sanity.Str(r.M, "errorCode") == ""
}

// awsMissing returns "<what> without <field>" for each field absent from obj.
func awsMissing(what string, obj map[string]any, fields ...string) []string {
	var out []string
	for _, f := range fields {
		if v, ok := obj[f]; !ok || v == nil || v == "" {
			out = append(out, what+" without "+f)
		}
	}
	return out
}

// shapeRules keep the response and request shapes of the calls attack and baseline records share identical, so a
// planted record is never thinner than a benign one of the same API.
func shapeRules() []sanity.Rule {
	return []sanity.Rule{
		{
			ID: "aws.iam_host", Source: Kind, Citation: citeIAMHost,
			Description: "An IAM call that records tlsDetails names the host iam.amazonaws.com: IAM is a global service with one endpoint, never iam.<region>.amazonaws.com.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if sanity.Str(r.M, "eventSource") != "iam.amazonaws.com" || !sanity.Has(r.M, "tlsDetails") {
					return nil
				}
				if h := sanity.Str(r.M, "tlsDetails.clientProvidedHostHeader"); h != "iam.amazonaws.com" {
					return []string{fmt.Sprintf("IAM call to host %q, want iam.amazonaws.com", h)}
				}
				return nil
			},
		},
		{
			ID: "aws.create_user_response", Source: Kind, Citation: citeIAMUser,
			Description: "A successful CreateUser's responseElements.user carries every field the IAM User type requires: arn, createDate, path, userId and userName, the userName being the one requested. The identity store's CreateUser, of another API, is not IAM's.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if !awsCallOK(r, "CreateUser") || sanity.Str(r.M, "eventSource") == "identitystore.amazonaws.com" { // the identity store has a CreateUser of its own
					return nil
				}
				u := sanity.Obj(r.M, "responseElements.user")
				out := awsMissing("CreateUser response user", u, "arn", "createDate", "path", "userId", "userName")
				if n := sanity.Str(r.M, "requestParameters.userName"); len(out) == 0 && u["userName"] != n {
					out = append(out, fmt.Sprintf("CreateUser response userName %v, requested %q", u["userName"], n))
				}
				return out
			},
		},
		{
			ID: "aws.create_access_key_response", Source: Kind, Citation: citeIAMAccessKey,
			Description: "A successful CreateAccessKey's responseElements.accessKey carries accessKeyId, status and createDate, and the requested userName when the call names an IAM user (a root user's own key names none). CloudTrail never logs the secret.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if !awsCallOK(r, "CreateAccessKey") {
					return nil
				}
				k := sanity.Obj(r.M, "responseElements.accessKey")
				out := awsMissing("CreateAccessKey response accessKey", k, "accessKeyId", "status", "createDate")
				if n := sanity.Str(r.M, "requestParameters.userName"); n != "" && k["userName"] != n {
					out = append(out, fmt.Sprintf("CreateAccessKey response userName %v, requested %q", k["userName"], n))
				}
				if _, ok := k["secretAccessKey"]; ok {
					out = append(out, "CreateAccessKey response logs the secret access key")
				}
				return out
			},
		},
		{
			ID: "aws.iam_rejects_session_token", Source: Kind, Citation: "https://docs.aws.amazon.com/STS/latest/APIReference/API_GetSessionToken.html",
			Description: "IAM rejects GetSessionToken credentials obtained without MFA (the API reference says they cannot call IAM; the 2026-12-12 capture saw InvalidClientTokenId and no record), even while STS, S3 and EC2 accept them: no successful IAM call is signed by such a session.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if sanity.Str(r.M, "eventSource") != "iam.amazonaws.com" || sanity.Str(r.M, "errorCode") != "" ||
					sanity.Str(r.M, "userIdentity.type") != "IAMUser" || !strings.HasPrefix(sanity.Str(r.M, "userIdentity.accessKeyId"), "ASIA") ||
					sanity.Str(r.M, "userIdentity.sessionContext.attributes.mfaAuthenticated") == "true" {
					return nil
				}
				return []string{"successful " + sanity.Str(r.M, "eventName") + " signed by a GetSessionToken session without MFA"}
			},
		},
		{
			ID: "aws.list_buckets_host", Source: Kind, Citation: citeS3Entries,
			Description: "ListBuckets requestParameters names the host the call was sent to (the S3 CloudTrail example logs it); it is never null.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if sanity.Str(r.M, "eventSource") != "s3.amazonaws.com" || sanity.Str(r.M, "eventName") != "ListBuckets" {
					return nil
				}
				if !sanity.Has(r.M, "requestParameters.Host") && !sanity.Has(r.M, "requestParameters.host") {
					return []string{"ListBuckets requestParameters without the host"}
				}
				return nil
			},
		},
		{
			ID: "aws.sg_ingress_rule_set", Source: Kind, Citation: citeSGIngress,
			Description: "A successful AuthorizeSecurityGroupIngress responds with _return and a securityGroupRuleSet listing the rules added, each in the security group the request names.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if !awsCallOK(r, "AuthorizeSecurityGroupIngress") {
					return nil
				}
				items := sanity.Arr(r.M, "responseElements.securityGroupRuleSet.items")
				if len(items) == 0 || sanity.Get(r.M, "responseElements._return") != true {
					return []string{"AuthorizeSecurityGroupIngress response without _return true and a securityGroupRuleSet"}
				}
				g := sanity.Str(r.M, "requestParameters.groupId")
				for _, it := range items {
					if sanity.Str(it, "groupId") != g || sanity.Str(it, "securityGroupRuleId") == "" {
						return []string{fmt.Sprintf("securityGroupRuleSet item %v is not a rule of %s", it, g)}
					}
				}
				return nil
			},
		},
	}
}

// sdkAPIID is the api/<id> an AWS SDK names for an eventSource host prefix where the two differ (the
// aws-sdk-go-v2 and JavaScript v3 clients both use the service id; CloudWatch Logs is cloudwatchlogs, EventBridge
// eventbridge, CloudWatch cloudwatch, EC2 Instance Connect ec2instanceconnect, IAM Identity Center's admin API
// ssoadmin and its OIDC API, which CloudTrail logs as sso-oauth, ssooidc, AWS Config configservice, IAM Access Analyzer accessanalyzer).
var sdkAPIID = map[string]string{"logs": "cloudwatchlogs", "events": "eventbridge", "monitoring": "cloudwatch", "ec2-instance-connect": "ec2instanceconnect",
	"sso": "ssoadmin", "sso-oauth": "ssooidc", "config": "configservice", "access-analyzer": "accessanalyzer"}

// cliCommands are the AWS CLI top-level commands that call a service, where they differ from the host prefix
// (aws-cli v2 records the command lineage as md/command#<command>.<subcommand>).
var cliCommands = map[string][]string{"s3": {"s3", "s3api"}}

var (
	uaAPIRe     = regexp.MustCompile(` api/([a-z0-9-]+)#`)
	uaCommandRe = regexp.MustCompile(`md/command#([a-z0-9-]+)\.`)
)

// readOnlyAccessLacks are actions of the read catalog's services the ReadOnlyAccess managed policy does not grant:
// its KMS statement is kms:Describe*, kms:Get*, kms:List*, and its Secrets Manager statement is
// secretsmanager:Describe*, secretsmanager:GetResourcePolicy, secretsmanager:List*.
func readOnlyAccessLacks(action string) bool {
	switch {
	case action == "kms:Decrypt" || action == "kms:Encrypt" || strings.HasPrefix(action, "kms:GenerateDataKey") ||
		strings.HasPrefix(action, "kms:ReEncrypt"):
		return true
	case action == "secretsmanager:GetSecretValue" || action == "secretsmanager:BatchGetSecretValue":
		return true
	}
	return false
}

// powerUserAccessLacks: PowerUserAccess allows everything but iam:*, organizations:* and account:*, then adds
// back iam:CreateServiceLinkedRole, iam:DeleteServiceLinkedRole, iam:ListRoles, organizations:DescribeOrganization,
// organizations:DescribeEffectivePolicy and four account: reads.
func powerUserAccessLacks(action string) bool {
	svc, name, _ := strings.Cut(action, ":")
	switch svc {
	case "iam":
		return name != "CreateServiceLinkedRole" && name != "DeleteServiceLinkedRole" && name != "ListRoles"
	case "organizations":
		return name != "DescribeOrganization" && name != "DescribeEffectivePolicy"
	case "account":
		return !slices.Contains([]string{"GetAccountInformation", "GetGovCloudAccountInformation", "GetPrimaryEmail", "ListRegions"}, name)
	}
	return false
}

// iamAction is the IAM action of a CloudTrail record: the host prefix and the event name without the API
// version suffix some services log (Lambda's ListFunctions20150331, GetFunction20150331v2).
func iamAction(r *sanity.Rec) string {
	name := sanity.Str(r.M, "eventName")
	if i := strings.IndexAny(name, "0123456789"); i > 0 {
		name = name[:i]
	}
	return hostPrefix(sanity.Str(r.M, "eventSource")) + ":" + name
}

// authzError reports whether an errorCode is an authorization failure.
func authzError(code string) bool {
	return strings.Contains(code, "AccessDenied") || strings.Contains(code, "UnauthorizedOperation") ||
		strings.Contains(code, "NotAuthorized")
}

// hiddenAccount is what CloudTrail writes for a resource's account the service does not log: AWS Organizations
// hides the management account in resources[] of a call it refuses a member account, and IAM Identity Center the
// owner of another account's resource (the organization's instance or identity store) on a call it denies.
const hiddenAccount = "HIDDEN_DUE_TO_SECURITY_REASONS"

// awsARNFields are the record fields that hold an ARN.
var awsARNFields = []string{
	"userIdentity.arn", "userIdentity.sessionContext.sessionIssuer.arn",
	"requestParameters.roleArn", "requestParameters.policyArn", "requestParameters.principalArn",
	"requestParameters.SAMLProviderArn", "requestParameters.providerId",
	"responseElements.assumedRoleUser.arn", "responseElements.federatedUser.arn",
	"userIdentity.identityProvider",
}

// awsARNs returns every ARN in r: the ARN fields and resources[].ARN.
func awsARNs(r *sanity.Rec) map[string]string {
	out := map[string]string{}
	for _, f := range awsARNFields {
		if s := sanity.Str(r.M, f); strings.HasPrefix(s, "arn:") {
			out[f] = s
		}
	}
	for i, res := range sanity.Arr(r.M, "resources") {
		s := sanity.Str(res, "ARN")
		if s == "" || registryWide(r, s) || bedrockAsked(r, s) {
			continue
		}
		out[fmt.Sprintf("resources.%d.ARN", i)] = s
	}
	return out
}

// registryWide is the resource ECR names for a call on the whole registry (the scanning, pull-through cache and
// account settings, the registry policy): an ARN of "*", as the ECR coverage capture logs it. Any other source's
// "*" is still no ARN.
func registryWide(r *sanity.Rec, arn string) bool {
	return arn == "*" && sanity.Str(r.M, "eventSource") == "ecr.amazonaws.com"
}

// bedrockAsked is a resource Bedrock logs as the caller named it when the call failed: an invalid model
// identifier (InvokeModel, StartAsyncInvoke with a model id that names no model) stands in resources as asked,
// not as an ARN, as its coverage capture shows.
func bedrockAsked(r *sanity.Rec, s string) bool {
	return sanity.Str(r.M, "eventSource") == "bedrock.amazonaws.com" && sanity.Str(r.M, "errorCode") != "" && !strings.HasPrefix(s, "arn:")
}

// awsAccountOK reports whether id is one of the configured AWS accounts.
func awsAccountOK(x *sanity.Env, id string) bool { return slices.Contains(x.World.AWSAccountIDs, id) }

// stsCredentialCalls return temporary credentials: STS logs them as read-only calls whose responseElements
// still carry the issued (redacted) credentials.
var stsCredentialCalls = map[string]bool{
	"AssumeRole": true, "AssumeRoleWithSAML": true, "AssumeRoleWithWebIdentity": true,
	"GetSessionToken": true, "GetFederationToken": true,
}

// codeAlone is the errorCode IAM logs without an errorMessage: GetCredentialReport's, as the IAM coverage capture
// shows. Any other code alone is a record a generator dropped the message of, unless codeAloneService says the
// service itself logs it so.
const codeAlone = "CredentialReportNotReadyException"

// ownFailure is a call whose failed response is kept by the service, as the KMS and Secrets Manager coverage
// captures show: the service names what it was asked about in
// responseElements (KMS CreateAlias: AlreadyExistsException; Secrets Manager CreateSecret:
// ResourceExistsException, PutSecretValue: ResourceNotFoundException). An AccessDenied is IAM's: it always
// carries IAM's text and a null response. S3 refuses an operation a general purpose bucket does not serve
// (RenameObject, logged as PutObject) with NotImplemented and the Cache-Control header it sent as
// responseElements, as its coverage capture shows.
func ownFailure(source, code string) bool {
	if responseErrorSources[source] {
		return true // its writes put the error's text in responseElements, denials included
	}
	if source == "bedrock.amazonaws.com" {
		// Bedrock keeps responseElements on failures, as its coverage run shows: most bedrock-agent denied records
		// put the error body (an AccessDenied "maintenance mode" message, or a ResourceNotFoundException) into
		// responseElements, unlike IAM's AccessDenied with its null response.
		return true
	}
	return source == "kms.amazonaws.com" && kmsResponseFailures[code] ||
		code != "AccessDenied" && source == "secretsmanager.amazonaws.com" ||
		source == "s3.amazonaws.com" && code == "NotImplemented" || source == "guardduty.amazonaws.com"
}

// kmsResponseFailures are the KMS exceptions whose records keep a response, as the KMS coverage capture shows
// (CreateAlias: AlreadyExistsException, NotAuthorizedException; RevokeGrant: NotFoundException; EnableKeyRotation:
// UnsupportedOperationException). KMS's other exceptions log a null response, so a record of one that keeps a
// response is a generator's mistake and is flagged.
var kmsResponseFailures = map[string]bool{
	"AlreadyExistsException":        true,
	"NotAuthorizedException":        true,
	"NotFoundException":             true,
	"UnsupportedOperationException": true,
}

// responseErrorSources are the services whose coverage captures log no errorMessage at all: a write's failure, an
// AccessDenied included, carries the text in responseElements, and a read's the code alone (EKS: {message};
// Security Hub: message, Code, Message).
var responseErrorSources = map[string]bool{
	"eks.amazonaws.com":         true,
	"securityhub.amazonaws.com": true,
}

// codeAloneService is a failure the service logs with the code alone: KMS's own exceptions
// (InvalidCiphertextException, UnsupportedOperationException, ...), and SSM's (ParameterNotFound, InvalidInstanceId,
// AssociationDoesNotExist, ...), and CloudWatch's for an alarm or a mute rule that does not exist (SetAlarmState's
// ResourceNotFound, GetAlarmMuteRule's ResourceNotFoundException). Secrets Manager always adds the message. IAM
// Identity Center's OIDC API (sso-oauth) logs every failure so, its AccessDenied too (InvalidGrantException,
// InvalidClientException).
func codeAloneService(source, code string) bool {
	if responseErrorSources[source] {
		return true
	}
	if source == "bedrock.amazonaws.com" {
		// Bedrock logs failures with the errorCode alone, including AccessDenied: its denied sweep and its
		// "maintenance mode" refusals carry no errorMessage (the text, when any, is in responseElements).
		return true
	}
	return source == "sso-oauth.amazonaws.com" || source == "guardduty.amazonaws.com" || code != "AccessDenied" && (source == "kms.amazonaws.com" || source == "ssm.amazonaws.com" || source == "monitoring.amazonaws.com")
}

// responseRead is a service that logs what its reads return: IAM Identity Center's identity store
// (identitystore.amazonaws.com) names the users, groups and memberships a Describe, List, Get or IsMemberInGroups
// found, as its coverage capture shows.
func responseRead(source string) bool { return source == "identitystore.amazonaws.com" }

// eventFailure is a service event that says why it failed with the message alone: Secrets Manager's
// RotationFailed carries an errorMessage and no errorCode.
func eventFailure(source, eventType string) bool {
	return source == "secretsmanager.amazonaws.com" && eventType == "AwsServiceEvent"
}

// awsReadOnly is the read/write nature of an API by name, or ok false when the name does not say.
// Describe/List/Get/Head/Lookup/Filter/Validate/BatchGet are reads. Documented exceptions: STS credential calls
// are logged readOnly true, and KMS cryptographic operations (Decrypt, Encrypt, GenerateDataKey*, Sign, Verify)
// are reads; a console sign-in is logged readOnly false. EC2's MonitorInstances and UnmonitorInstances change
// the instance's detailed monitoring, RebootInstances reboots it and SendDiagnosticInterrupt interrupts it: writes.
// SSM's ResumeSession, LabelParameterVersion, UnlabelParameterVersion and OpenDataChannel are writes as its coverage
// run logs them, and it logs GetDeployablePatchSnapshotForInstance readOnly false: the instance's patch snapshot
// lands in its inventory. CloudWatch Logs logs its reads of log data that start or stop a query or a live tail
// (StartQuery, StopQuery, StartLiveTail) readOnly true, as its coverage run shows. The Sign-In API logs every call readOnly true, its revocations and
// token requests too (BatchRevokeSessions, CreateBearerToken, CreateOAuth2Token, RevokeOAuth2Token), as its coverage run shows.
// AWS Organizations' AcceptHandshake, DeclineHandshake, MoveAccount and
// ResendOneTimePasscode are writes as its coverage run logs them: the Accept, Decline, Move and Resend prefixes.
// Security Hub logs GetFindingHistory and BatchGetAutomationRules readOnly false, with the bodies they return in
// responseElements.
// The VPC coverage run logs Accept/Reject (attachments, peering, endpoint connections), Allocate/Release
// (addresses, IPAM allocations), Assign/Unassign (addresses), Advertise/Withdraw and Provision/Deprovision
// (address ranges) readOnly false.
func awsReadOnly(source, name string) (readOnly, ok bool) {
	switch {
	case source == "sts.amazonaws.com" && (name == "GetSessionToken" || name == "GetFederationToken"):
		// STS's coverage capture logs both readOnly false; the source's own GetSessionToken and GetFederationToken
		// scenarios write true. Until they follow the capture, the rule judges neither.
		return false, false
	case source == "sts.amazonaws.com" && (name == "GetScopedCredentials" || name == "GetWebIdentityToken"):
		return false, true // credentials and a token issued for the caller, logged readOnly false as the capture shows
	case stsCredentialCalls[name] || name == "GetCallerIdentity":
		return true, true
	case source == "signin.amazonaws.com" && signinAPIWrites[name]:
		return true, true
	case source == "kms.amazonaws.com" && (name == "Decrypt" || name == "Encrypt" || strings.HasPrefix(name, "GenerateDataKey") ||
		name == "Sign" || name == "Verify" || name == "ReEncrypt"):
		return true, true
	case name == "ConsoleLogin", source == "ssm.amazonaws.com" && name == "GetDeployablePatchSnapshotForInstance",
		source == "ecr.amazonaws.com" && name == "ValidatePullThroughCacheRule",
		source == "securityhub.amazonaws.com" && (name == "GetFindingHistory" || name == "BatchGetAutomationRules"):
		return false, true
	case source == "ecr.amazonaws.com" && name == "PutAccountSetting":
		// ECR logs its account-wide setting write as read-only, as its coverage capture shows (a same-value write).
		return true, true
	case source == "bedrock.amazonaws.com" && (name == "CreateModelCopyJob" || name == "StartAsyncInvoke"):
		// Bedrock logs some writes read-only, as its coverage run shows: a model invocation is a read of the
		// model, and CreateModelCopyJob and StartAsyncInvoke are logged readOnly true. (The invoke and Converse
		// families carry no Describe/Create prefix, so the name does not classify them: the rule skips them.)
		return true, true
	case source == "logs.amazonaws.com" && (name == "StartQuery" || name == "StopQuery" || name == "StartLiveTail"):
		return true, true
	case source == "dynamodb.amazonaws.com" && (name == "DescribeExport" || name == "ListExports" ||
		name == "DescribeImport" || name == "ListImports"):
		// DynamoDB logs its export and import reads readOnly false (the coverage capture shows them so): they report
		// on an asynchronous job rather than the table itself.
		return false, true
	}
	for _, p := range []string{"Describe", "List", "Get", "Head", "Lookup", "Filter", "Validate", "BatchGet"} {
		if strings.HasPrefix(name, p) {
			return true, true
		}
	}
	for _, p := range []string{"Create", "Delete", "Put", "Update", "Attach", "Detach", "Authorize", "Revoke", "Modify",
		"Run", "Stop", "Start", "Terminate", "Tag", "Untag", "Enable", "Disable", "Set", "Add", "Remove", "Associate",
		"Disassociate", "Replace", "Reset", "Upload", "Restore", "Import", "Copy", "Register", "Deregister",
		"Cancel", "Rotate", "Replicate", "Synchronize", "Monitor", "Unmonitor", "Reboot", "Send", "Resume", "Label", "Unlabel", "Open",
		"Accept", "Decline", "Move", "Resend",
		"Reject", "Allocate", "Release", "Assign", "Unassign", "Advertise", "Withdraw", "Provision", "Deprovision"} {
		if strings.HasPrefix(name, p) {
			return false, true
		}
	}
	return false, false
}

// signinAPIWrites are the calls of the Sign-In API whose names say write and which the service logs readOnly true.
var signinAPIWrites = map[string]bool{"BatchRevokeSessions": true, "CreateBearerToken": true, "CreateOAuth2Token": true, "RevokeOAuth2Token": true}

var (
	s3RequestIDRe = regexp.MustCompile(`^[0-9A-F]{16}$`)
	// ddbRequestIDRe is the requestID DynamoDB logs: 52 base32hex characters (0-9A-V), as its coverage capture shows.
	ddbRequestIDRe = regexp.MustCompile(`^[0-9A-V]{52}$`)
	awsTimeRe      = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)
	awsServiceRe   = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)*\.amazonaws\.com$`)
	// secretsARN is a secret's ARN as Secrets Manager names it in a requestID it composed: the name runs to the
	// next colon or the end, and has no whitespace.
	secretsARN = `arn:aws:secretsmanager:[a-z0-9-]+:\d{12}:secret:[^:\s]+`
	// secretsEventIDRe is the requestID of a Secrets Manager service event: what happened, a hyphen and the
	// secret (Rotation-<ARN>-<version id>, Replication-<ARN>-1-SecretVersions-1, MetadataReplication-<ARN>-2-false,
	// StatusMessage-Metadata-<ARN>-SUCCESS-us-west-2-1, RemoveReplication-<ARN>-4), or a deletion's message
	// (SecretDeleteMessage:<ARN>:<time>:Forced), as the coverage capture shows.
	secretsEventIDRe = regexp.MustCompile(`^(?:[A-Za-z]+-)+` + secretsARN + `$|^SecretDeleteMessage:` + secretsARN + `:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ:Forced$`)
	// secretsChildIDRe is the requestID of a record Secrets Manager made for a batch call: the call's own
	// requestID and the secret it read, by ARN or by name.
	secretsChildIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:(?:` + secretsARN + `|[^:\s]+)$`)
)

// AWSRules are the CloudTrail value rules.
func init() { sanity.Register(Kind, AWSRules) }

func AWSRules() []sanity.Rule {
	return append(shapeRules(), []sanity.Rule{
		{
			ID: "aws.arn_syntax", Source: Kind, Citation: citeARN,
			Description: "Every ARN (userIdentity, sessionIssuer, resources, role/policy parameters, assumed-role user) follows the documented resource syntax of its service: IAM and STS have no region, S3 has neither region nor account, regional services have both, AWS managed policies live under account aws. ECR names a call on the whole registry with a resource ARN of \"*\".",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				var out []string
				for f, a := range awsARNs(r) {
					if err := sanity.ValidARN(a); err != nil {
						out = append(out, f+": "+err.Error())
					}
				}
				return out
			},
		},
		{
			ID: "aws.arn_account", Source: Kind, Citation: citeRecord,
			Description: "The account in every ARN is a configured account (or aws for managed policies), and resources[].accountId equals the account in that resource's ARN. AWS Organizations' records alone may name one of the AWS documentation's example accounts (an API run's management account) and hide resources[].accountId (HIDDEN_DUE_TO_SECURITY_REASONS, on a call it refuses a member account). Another account's resource in resources[] may be a documentation example account; IAM Identity Center hides its owner (HIDDEN_DUE_TO_SECURITY_REASONS) for another account's resource it denied, and a resource AWS owns (an application provider, arn:aws:sso::aws:...) is named under the caller's account.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				var out []string
				orgs := sanity.Str(r.M, "eventSource") == "organizations.amazonaws.com"
				// Organizations (to a member account) and IAM Identity Center (for another account's resource it
				// denied) hide a resource's owner.
				hides := orgs || sanity.Str(r.M, "eventSource") == "identitystore.amazonaws.com" || sanity.Str(r.M, "eventSource") == "sso.amazonaws.com"
				for f, s := range awsARNs(r) {
					a, err := sanity.ParseARN(s)
					if err != nil || a.Account == "" || a.Account == "aws" || orgs && sanity.SyntheticAccount(a.Account) {
						continue
					}
					if !awsAccountOK(x, a.Account) && (!strings.HasPrefix(f, "resources.") || !hides || !sanity.SyntheticAccount(a.Account)) {
						out = append(out, fmt.Sprintf("%s: account %s is not a configured AWS account", f, a.Account))
					}
				}
				for i, res := range sanity.Arr(r.M, "resources") {
					a, err := sanity.ParseARN(sanity.Str(res, "ARN"))
					if acct := sanity.Str(res, "accountId"); err == nil && a.Account != "" && a.Account != "aws" && acct != "" && acct != a.Account && (!hides || acct != hiddenAccount) {
						out = append(out, fmt.Sprintf("resources.%d: accountId %s but the ARN names %s", i, acct, a.Account))
					}
				}
				return out
			},
		},
		{
			ID: "aws.identity_account", Source: Kind, Citation: citeRecord,
			Description: "userIdentity.accountId equals the account in userIdentity.arn; recipientAccountId and userIdentity.accountId are configured accounts, except S3's anonymous requester (accountId anonymous). They may differ (documented cross-account access).",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				var out []string
				rcpt := sanity.Str(r.M, "recipientAccountId")
				if !awsAccountOK(x, rcpt) {
					out = append(out, fmt.Sprintf("recipientAccountId %q is not a configured AWS account", rcpt))
				}
				acct := sanity.Str(r.M, "userIdentity.accountId")
				if acct != "" && acct != s3Anonymous && !awsAccountOK(x, acct) {
					out = append(out, fmt.Sprintf("userIdentity.accountId %q is not a configured AWS account", acct))
				}
				if a, err := sanity.ParseARN(sanity.Str(r.M, "userIdentity.arn")); err == nil && acct != "" && a.Account != acct {
					out = append(out, fmt.Sprintf("userIdentity.accountId %s but userIdentity.arn names %s", acct, a.Account))
				}
				return out
			},
		},
		{
			ID: "aws.region", Source: Kind, Citation: citeRegions,
			Description: "awsRegion is a real AWS Region code and, for regional services, one of the configured regions (us-east-1 is always allowed: global services log there).",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				reg := sanity.Str(r.M, "awsRegion")
				if err := sanity.ValidRegion(reg); err != nil {
					return []string{"awsRegion: " + err.Error()}
				}
				if reg != "us-east-1" && !slices.Contains(x.World.AWSRegions, reg) {
					return []string{fmt.Sprintf("awsRegion %s is not a configured region %v", reg, x.World.AWSRegions)}
				}
				return nil
			},
		},
		{
			ID: "aws.global_service_region", Source: Kind, Citation: citeGlobal,
			Description: "IAM and AWS Organizations events are logged in us-east-1; STS events through the global endpoint (sts.amazonaws.com) are logged in us-east-1, and through a regional endpoint in that endpoint's region.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				reg, src := sanity.Str(r.M, "awsRegion"), sanity.Str(r.M, "eventSource")
				switch src {
				case "iam.amazonaws.com", "organizations.amazonaws.com":
					if reg != "us-east-1" {
						return []string{fmt.Sprintf("%s event logged in %s, want us-east-1", src, reg)}
					}
				case "sts.amazonaws.com":
					host := sanity.Str(r.M, "tlsDetails.clientProvidedHostHeader")
					if host == "sts.amazonaws.com" && reg != "us-east-1" {
						return []string{fmt.Sprintf("STS global endpoint event logged in %s, want us-east-1", reg)}
					}
					if h, ok := strings.CutPrefix(host, "sts."); ok && h != "amazonaws.com" {
						if want := strings.TrimSuffix(h, ".amazonaws.com"); want != reg {
							return []string{fmt.Sprintf("STS regional endpoint %s but awsRegion %s", host, reg)}
						}
					}
				}
				return nil
			},
		},
		{
			ID: "aws.access_key_prefix", Source: Kind, Citation: citeUniqueIDs,
			Description: "accessKeyId is AKIA (long-term IAM user or root key) or ASIA (temporary credentials) plus 16 base32 characters; AssumedRole and FederatedUser sessions use ASIA; an IAMUser uses AKIA unless the call carries a sessionContext (temporary credentials from GetSessionToken or a console session).",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				k := sanity.Str(r.M, "userIdentity.accessKeyId")
				if k == "" {
					return nil
				}
				if err := sanity.ValidAccessKeyID(k); err != nil {
					return []string{err.Error()}
				}
				typ, temp := sanity.Str(r.M, "userIdentity.type"), strings.HasPrefix(k, "ASIA")
				switch typ {
				case "AssumedRole", "FederatedUser":
					if !temp {
						return []string{fmt.Sprintf("%s session signed with long-term key %s", typ, k)}
					}
				case "IAMUser":
					if temp && sanity.Obj(r.M, "userIdentity.sessionContext") == nil {
						return []string{fmt.Sprintf("IAMUser with temporary key %s but no sessionContext", k)}
					}
				}
				return nil
			},
		},
		{
			ID: "aws.user_identity_type", Source: Kind, Citation: citeUserID,
			Description: "userIdentity fields agree with its type: AssumedRole has an sts assumed-role ARN, a sessionIssuer of type Role naming the same role and principalId <issuer principalId>:<session>; Root has an arn ending :root and no userName; IAMUser has an iam :user/ ARN whose name is userName; FederatedUser has an sts federated-user ARN and an IAMUser issuer; AWSService has invokedBy and no ARN; AWSAccount has principalId and accountId and no ARN, except S3's anonymous requester (an empty principalId, the account anonymous); no type only on AwsServiceEvent records with invokedBy; an AssumedRole with no ARN is the scope alone (type, accountId and an empty inScopeOf), as SSM logs an instance agent's OpenDataChannel.",
			Event:       awsIdentity,
		},
		{
			ID: "aws.event_id_uuid", Source: Kind, Citation: citeRecord,
			Description: "eventID is a GUID (lowercase hyphenated UUID) and unique in the run.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if err := sanity.ValidUUID(sanity.Str(r.M, "eventID")); err != nil {
					return []string{"eventID: " + err.Error()}
				}
				return nil
			},
			Run: func(x *sanity.Env, rs []*sanity.Rec) []sanity.Violation {
				return sanity.UniqueBy("aws.event_id_uuid", rs, func(r *sanity.Rec) string { return sanity.Str(r.M, "eventID") })
			},
		},
		{
			ID: "aws.request_id_format", Source: Kind, Citation: citeS3Entries,
			Description: "requestID, when present, is a UUID for API services, and for Amazon S3 the 16-character uppercase hexadecimal request id S3 returns (x-amz-request-id), as in the S3 CloudTrail examples; for Amazon DynamoDB the 52-character base32hex (0-9A-V) id DynamoDB logs, as its coverage capture shows. Secrets Manager composes its own: a service event's names the secret (Rotation-arn:aws:secretsmanager:<region>:<account>:secret:<name>-<version id>, SecretDeleteMessage:<ARN>:<time>:Forced), and a record it makes for a batch call carries the call's requestID and the secret (<uuid>:<ARN or name>).",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				id := sanity.Str(r.M, "requestID")
				if id == "" {
					return nil
				}
				switch sanity.Str(r.M, "eventSource") {
				case "s3.amazonaws.com":
					if !s3RequestIDRe.MatchString(id) {
						return []string{fmt.Sprintf("S3 requestID %q is not 16 uppercase hex characters", id)}
					}
					return nil
				case "dynamodb.amazonaws.com":
					if !ddbRequestIDRe.MatchString(id) {
						return []string{fmt.Sprintf("DynamoDB requestID %q is not 52 base32hex characters", id)}
					}
					return nil
				case "secretsmanager.amazonaws.com":
					// A service event carries the event-id form; a record of a call, the child-id form of a batch.
					re := secretsChildIDRe
					if sanity.Str(r.M, "eventType") == "AwsServiceEvent" {
						re = secretsEventIDRe
					}
					if re.MatchString(id) {
						return nil
					}
				}
				if err := sanity.ValidUUID(id); err != nil {
					return []string{"requestID: " + err.Error()}
				}
				return nil
			},
		},
		{
			ID: "aws.read_only", Source: Kind, Citation: citeRecord,
			Description: "readOnly matches the API: Describe/List/Get/Head/Lookup/Filter/Validate/BatchGet are true, Create/Delete/Put/Update/Attach/.../Cancel/Rotate/Replicate/Synchronize/Monitor/Unmonitor/Reboot/Send/Accept/Decline/Move/Resend/Reject/Allocate/Release/Assign/Advertise/Provision are false; documented exceptions: AssumeRole and its SAML and web identity forms, KMS cryptographic operations and CloudWatch Logs' StartQuery, StopQuery and StartLiveTail are read-only, ConsoleLogin is not, and STS logs GetScopedCredentials and GetWebIdentityToken readOnly false (its coverage capture); GetSessionToken and GetFederationToken, which that capture logs readOnly false and the source's scenarios still write true, are not judged; as their coverage captures log them, SSM's GetDeployablePatchSnapshotForInstance and ECR's ValidatePullThroughCacheRule are not read-only and ECR's PutAccountSetting is; the Sign-In API logs its revocations and token requests read-only; DynamoDB logs its export and import reads (DescribeExport, ListExports, DescribeImport, ListImports) readOnly false.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				want, ok := awsReadOnly(sanity.Str(r.M, "eventSource"), sanity.Str(r.M, "eventName"))
				got, isBool := sanity.Get(r.M, "readOnly").(bool)
				if !ok || !sanity.Has(r.M, "readOnly") {
					return nil
				}
				if !isBool || got != want {
					return []string{fmt.Sprintf("%s readOnly %v, want %v", sanity.Str(r.M, "eventName"), sanity.Get(r.M, "readOnly"), want)}
				}
				return nil
			},
		},
		{
			ID: "aws.error_fields", Source: Kind, Citation: citeRecord,
			Description: "errorCode and errorMessage appear together, only on a failed call, and a failed call has responseElements null. IAM logs GetCredentialReport's CredentialReportNotReadyException with the code alone; KMS logs its own exceptions with the code alone, and some name the key in responseElements; Secrets Manager's own exceptions name the secret in responseElements, and its RotationFailed service event has the message alone; SSM logs some failures with the code alone (ParameterNotFound, InvalidInstanceId, ...), and IAM Identity Center's OIDC API (sso-oauth) every failure, its AccessDenied too; S3 logs a NotImplemented refusal with the response header it sent (Cache-Control), and CloudWatch a missing alarm or mute rule (ResourceNotFound, ResourceNotFoundException). EKS's failed writes, an AccessDenied included, put the message in responseElements, and its failed reads log the code alone. Security Hub's failed writes, an AccessDenied included, put the text, if any, in responseElements, and its failed reads log the code alone. EC2's codes are Client.* with the message, a null response and the request's parameters kept. An AccessDenied (EC2's Client.UnauthorizedOperation is one) has IAM's text, but for sso-oauth's, and no response.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				code, msg, source := sanity.Str(r.M, "errorCode"), sanity.Str(r.M, "errorMessage"), sanity.Str(r.M, "eventSource")
				var out []string
				if code == "" && msg != "" && !eventFailure(source, sanity.Str(r.M, "eventType")) {
					out = append(out, fmt.Sprintf("errorMessage %q without errorCode", msg))
				}
				if code != "" && msg == "" && code != codeAlone && !codeAloneService(source, code) {
					out = append(out, fmt.Sprintf("errorCode %q without errorMessage", code))
				}
				if code != "" && !ownFailure(source, code) && sanity.Get(r.M, "responseElements") != nil {
					out = append(out, fmt.Sprintf("failed call (%s) has non-null responseElements", code))
				}
				return out
			},
		},
		{
			ID: "aws.read_response_null", Source: Kind, Citation: citeRecord,
			Description: "A read-only call has responseElements null, except the STS calls that return temporary credentials and Bedrock's data events that log a guardrail's assessment, and the reads of IAM Identity Center's identity store, which logs what they found.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				ro, _ := sanity.Get(r.M, "readOnly").(bool)
				// Bedrock's invocations are reads of the model, and their data events log what a guardrail assessed
				// (ApplyGuardrail's action, the guardrailTrace of InvokeModel and Converse), as its coverage run shows.
				guardrail := sanity.Str(r.M, "eventSource") == "bedrock.amazonaws.com" && sanity.Str(r.M, "eventCategory") == "Data"
				if ro && sanity.Get(r.M, "responseElements") != nil && !stsCredentialCalls[sanity.Str(r.M, "eventName")] && !guardrail && !responseRead(sanity.Str(r.M, "eventSource")) {
					return []string{fmt.Sprintf("read-only %s has responseElements", sanity.Str(r.M, "eventName"))}
				}
				return nil
			},
		},
		{
			ID: "aws.event_time", Source: Kind, Citation: citeRecord,
			Description: "eventTime is RFC 3339 UTC to the second (yyyy-mm-ddThh:mm:ssZ) and is the event's own time.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				s := sanity.Str(r.M, "eventTime")
				if !awsTimeRe.MatchString(s) {
					return []string{fmt.Sprintf("eventTime %q is not yyyy-mm-ddThh:mm:ssZ", s)}
				}
				t, err := sanity.RFC3339UTC(s, 0)
				if err != nil {
					return []string{err.Error()}
				}
				if !sanity.Near(t, r.Ev.TS, 1) {
					return []string{fmt.Sprintf("eventTime %s is not the event time %.3f", s, r.Ev.TS)}
				}
				return nil
			},
		},
		{
			ID: "aws.user_agent_service", Source: Kind, Citation: citeGoUA,
			Description: "An AWS SDK user agent names the service it called: api/<id> is the eventSource's service (cloudwatchlogs for logs, cloudwatch for monitoring), and an AWS CLI user agent's md/command#<command>. is that service's command. In an aws-sdk-go-v2 user agent exec-env/ comes before api/, and no Lambda function on an OS-only runtime reports one (AWS_EXECUTION_ENV \"is not defined for OS-only runtimes (the provided runtime family)\", https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html).",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				ua, src := sanity.Str(r.M, "userAgent"), hostPrefix(sanity.Str(r.M, "eventSource"))
				var out []string
				if m := uaAPIRe.FindStringSubmatch(ua); m != nil {
					want := src
					if id, ok := sdkAPIID[src]; ok {
						want = id
					}
					if m[1] != want {
						out = append(out, fmt.Sprintf("user agent names api/%s for a %s call, want api/%s", m[1], sanity.Str(r.M, "eventSource"), want))
					}
					if i := strings.Index(ua, " exec-env/"); i > strings.Index(ua, " api/") && strings.HasPrefix(ua, "aws-sdk-go-v2/") {
						out = append(out, "aws-sdk-go-v2 user agent has exec-env/ after api/")
					}
				}
				if strings.Contains(ua, "exec-env/AWS_Lambda_provided") {
					out = append(out, "user agent reports exec-env/AWS_Lambda_provided*, which OS-only Lambda runtimes do not set")
				}
				if m := uaCommandRe.FindStringSubmatch(ua); m != nil {
					want := cliCommands[src]
					if want == nil {
						want = []string{src}
					}
					if !slices.Contains(want, m[1]) {
						out = append(out, fmt.Sprintf("CLI user agent names command %s for a %s call", m[1], sanity.Str(r.M, "eventSource")))
					}
				}
				return out
			},
		},
		{
			ID: "aws.error_code_family", Source: Kind, Citation: citeEC2Errors,
			Description: "EC2 error codes in CloudTrail carry a Client. or Server. prefix (Client.UnauthorizedOperation, Client.RequestLimitExceeded; see corpus/flaws_stats.json) and other services' codes do not.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				code := sanity.Str(r.M, "errorCode")
				if code == "" {
					return nil
				}
				prefixed := strings.HasPrefix(code, "Client.") || strings.HasPrefix(code, "Server.")
				ec2 := sanity.Str(r.M, "eventSource") == "ec2.amazonaws.com"
				if ec2 && !prefixed {
					return []string{fmt.Sprintf("EC2 error code %q has no Client. or Server. prefix", code)}
				}
				if !ec2 && prefixed {
					return []string{fmt.Sprintf("%s error code %q has EC2's Client./Server. prefix", sanity.Str(r.M, "eventSource"), code)}
				}
				return nil
			},
		},
		{
			ID: "aws.get_caller_identity_allowed", Source: Kind, Citation: citeGetCallerIdentity,
			Description: "sts:GetCallerIdentity is never denied: no permissions are required to perform it.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if sanity.Str(r.M, "eventName") == "GetCallerIdentity" && authzError(sanity.Str(r.M, "errorCode")) {
					return []string{fmt.Sprintf("GetCallerIdentity denied with %s", sanity.Str(r.M, "errorCode"))}
				}
				return nil
			},
		},
		{
			ID: "aws.permission_set_grants", Source: Kind, Citation: citeReadOnlyAccess,
			Description: "A call that succeeds in an IAM Identity Center session of the AWS managed ReadOnlyAccess or PowerUserAccess permission set is one the managed policy grants: ReadOnlyAccess makes no writes and has no kms:Decrypt, kms:Encrypt, kms:GenerateDataKey*, kms:ReEncrypt* or secretsmanager:GetSecretValue; PowerUserAccess has no iam:* besides ListRoles and the service-linked-role calls (" + citePowerUserAccess + ").",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if sanity.Str(r.M, "errorCode") != "" || sanity.Str(r.M, "eventType") != "AwsApiCall" {
					return nil
				}
				role := sanity.Str(r.M, "userIdentity.sessionContext.sessionIssuer.userName")
				action := iamAction(r)
				switch {
				case strings.HasPrefix(role, "AWSReservedSSO_ReadOnlyAccess_"):
					if ro, _ := sanity.Get(r.M, "readOnly").(bool); !ro || readOnlyAccessLacks(action) {
						return []string{fmt.Sprintf("%s succeeded in a ReadOnlyAccess session, which does not grant it", action)}
					}
				case strings.HasPrefix(role, "AWSReservedSSO_PowerUserAccess_"):
					if powerUserAccessLacks(action) {
						return []string{fmt.Sprintf("%s succeeded in a PowerUserAccess session, which does not grant it", action)}
					}
				}
				return nil
			},
		},
		{
			ID: "aws.source_ip", Source: Kind, Citation: citeRecord,
			Description: "sourceIPAddress is an IP address, an AWS service DNS name (for calls an AWS service makes, and Secrets Manager's service events), AWS Internal (a service event, as KMS logs RotateKey) or AWS Internal/<n>; an AWSService identity's sourceIPAddress is its invokedBy service.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				ip := sanity.Str(r.M, "sourceIPAddress")
				_, err := netip.ParseAddr(ip)
				svc := awsServiceRe.MatchString(ip)
				internal := ip == internalCaller || strings.HasPrefix(ip, "AWS Internal/")
				if err != nil && !svc && !internal {
					return []string{fmt.Sprintf("sourceIPAddress %q is neither an IP nor an AWS service name", ip)}
				}
				if sanity.Str(r.M, "userIdentity.type") == "AWSService" && ip != sanity.Str(r.M, "userIdentity.invokedBy") {
					return []string{fmt.Sprintf("AWSService call from %q but invokedBy %q", ip, sanity.Str(r.M, "userIdentity.invokedBy"))}
				}
				return nil
			},
		},
	}...)
}

// s3Anonymous is the account S3 logs a request with no credentials under (citeS3Info).
const s3Anonymous = "anonymous"

func awsIdentity(x *sanity.Env, r *sanity.Rec) []string {
	u := sanity.Obj(r.M, "userIdentity")
	if u == nil {
		return []string{"no userIdentity"}
	}
	typ, arn := sanity.Str(u, "type"), sanity.Str(u, "arn")
	a, _ := sanity.ParseARN(arn)
	switch typ {
	case "AssumedRole":
		if arn == "" {
			// The scope alone: SSM's agent opens a session's data channel under the credentials issued to its instance,
			// and the record's userIdentity is their type, the account and an empty inScopeOf, with no session.
			scope := sanity.Obj(u, "inScopeOf")
			if len(u) != 3 || sanity.Str(u, "accountId") == "" || scope == nil || len(scope) != 0 {
				return []string{fmt.Sprintf("AssumedRole without an arn is the scope alone (type, accountId and an empty inScopeOf): %v", u)}
			}
			return nil
		}
		parts := strings.Split(a.Resource, "/")
		if a.Service != "sts" || len(parts) != 3 || parts[0] != "assumed-role" {
			return []string{fmt.Sprintf("AssumedRole arn %q is not arn:aws:sts::<account>:assumed-role/<role>/<session>", arn)}
		}
		is := sanity.Obj(u, "sessionContext.sessionIssuer")
		if is == nil || sanity.Str(is, "type") != "Role" {
			return []string{"AssumedRole without a sessionIssuer of type Role"}
		}
		ia, err := sanity.ParseARN(sanity.Str(is, "arn"))
		if err != nil || ia.Service != "iam" || !strings.HasPrefix(ia.Resource, "role/") {
			return []string{fmt.Sprintf("sessionIssuer.arn %q is not an IAM role ARN", sanity.Str(is, "arn"))}
		}
		var out []string
		if name := ia.Resource[strings.LastIndexByte(ia.Resource, '/')+1:]; name != parts[1] || sanity.Str(is, "userName") != name {
			out = append(out, fmt.Sprintf("session role %q, issuer role %q, issuer userName %q differ", parts[1], name, sanity.Str(is, "userName")))
		}
		if ia.Account != a.Account || sanity.Str(is, "accountId") != a.Account {
			out = append(out, "sessionIssuer account differs from the session's")
		}
		if pid := sanity.Str(u, "principalId"); pid != sanity.Str(is, "principalId")+":"+parts[2] {
			out = append(out, fmt.Sprintf("principalId %q is not <issuer principalId>:<session name> (%s:%s)", pid, sanity.Str(is, "principalId"), parts[2]))
		}
		return out
	case "Root":
		var out []string
		if a.Service != "iam" || a.Resource != "root" {
			out = append(out, fmt.Sprintf("Root arn %q does not end in :root", arn))
		}
		if sanity.Has(u, "userName") {
			out = append(out, "Root identity carries a userName")
		}
		if sanity.Str(u, "principalId") != sanity.Str(u, "accountId") {
			out = append(out, "Root principalId is not the account id")
		}
		return out
	case "IAMUser":
		if a.Service != "iam" || !strings.HasPrefix(a.Resource, "user/") {
			return []string{fmt.Sprintf("IAMUser arn %q is not an iam :user/ ARN", arn)}
		}
		if name := a.Resource[strings.LastIndexByte(a.Resource, '/')+1:]; name != sanity.Str(u, "userName") {
			return []string{fmt.Sprintf("IAMUser userName %q but arn names %q", sanity.Str(u, "userName"), name)}
		}
		if !strings.HasPrefix(sanity.Str(u, "principalId"), "AIDA") {
			return []string{fmt.Sprintf("IAMUser principalId %q is not an AIDA user id", sanity.Str(u, "principalId"))}
		}
	case "FederatedUser":
		if a.Service != "sts" || !strings.HasPrefix(a.Resource, "federated-user/") {
			return []string{fmt.Sprintf("FederatedUser arn %q is not an sts federated-user ARN", arn)}
		}
		if t := sanity.Str(u, "sessionContext.sessionIssuer.type"); t != "IAMUser" && t != "Root" {
			return []string{fmt.Sprintf("FederatedUser sessionIssuer type %q, want IAMUser or Root", t)}
		}
	case "AWSService":
		if sanity.Str(u, "invokedBy") == "" {
			return []string{"AWSService identity without invokedBy"}
		}
		if arn != "" || sanity.Str(u, "accessKeyId") != "" {
			return []string{"AWSService identity carries an arn or access key"}
		}
	case "SAMLUser", "WebIdentityUser":
		if sanity.Str(u, "userName") == "" || sanity.Str(u, "identityProvider") == "" {
			return []string{typ + " without userName or identityProvider"}
		}
	case "AWSAccount":
		if sanity.Str(u, "accountId") == s3Anonymous && sanity.Str(r.M, "eventSource") == "s3.amazonaws.com" {
			// S3's anonymous requester: no principal, the account "anonymous" (citeS3Info).
			if arn != "" || sanity.Str(u, "principalId") != "" || sanity.Has(u, "accessKeyId") {
				return []string{"S3's anonymous AWSAccount has an empty principalId and no arn or key"}
			}
			return nil
		}
		if arn != "" || sanity.Str(u, "principalId") == "" || sanity.Str(u, "accountId") == "" {
			return []string{"AWSAccount identity needs principalId and accountId and has no arn"}
		}
	case "":
		if sanity.Str(r.M, "eventType") != "AwsServiceEvent" || sanity.Str(u, "invokedBy") == "" {
			return []string{"userIdentity without a type outside an AwsServiceEvent with invokedBy"}
		}
	default:
		return []string{fmt.Sprintf("unknown userIdentity.type %q", typ)}
	}
	return nil
}

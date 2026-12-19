package gcp

import (
	"github.com/LuD1161/SimpleEvents/sdk"

	auditpb "google.golang.org/genproto/googleapis/cloud/audit"
	attributepb "google.golang.org/genproto/googleapis/rpc/context/attribute_context"
)

// Actors beyond the everyday ones in gcp.go: the token exchange behind Workload Identity Federation, a person
// impersonating a service account, and a workload running as its own service account.
//
// References:
//   - AuthenticationInfo and ServiceAccountDelegationInfo (principalEmail, principalSubject, firstPartyPrincipal):
//     https://cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog
//   - Workload Identity Federation audit entries (STS ExchangeToken and GenerateAccessToken in the Data Access log,
//     then the impersonated call with serviceAccountDelegationInfo.principalSubject in the Admin Activity log):
//     https://cloud.google.com/iam/docs/audit-logging/examples-workload-identity
//   - Short-lived credentials and impersonation (GenerateAccessToken by a user; a call by the service account with
//     serviceAccountDelegationInfo.firstPartyPrincipal naming the user):
//     https://cloud.google.com/iam/docs/audit-logging/examples-service-accounts
//   - STS token request fields (grantType, subjectTokenType, requestedTokenType, audience):
//     https://cloud.google.com/iam/docs/reference/sts/rest/v1/TopLevel/token

// wifProvider is the full name of the workload identity provider CI federates through, in project's pool.
func wifProvider(c *sdk.Ctx, project string) string {
	p := c.World.GCP.WorkloadIdentityProvider
	if p == "" {
		p = c.World.GCPWifPool
	}
	return "projects/" + c.World.GCPProjects[project] + "/locations/global/workloadIdentityPools/" + c.World.GCPWifPool + "/providers/" + p
}

// githubSubject is the sub claim of a GitHub Actions OIDC token for a run of repo on ref.
func githubSubject(repo sdk.CIRepo) string { return "repo:" + repo.Repo + ":ref:" + repo.Ref }

// wifPrincipal is the federated identity of a GitHub Actions run as IAM names it: the principal:// form of the
// token's subject in the pool.
func wifPrincipal(c *sdk.Ctx, project string, repo sdk.CIRepo) string {
	return "principal://iam.googleapis.com/projects/" + c.World.GCPProjects[project] + "/locations/global/workloadIdentityPools/" +
		c.World.GCPWifPool + "/subject/" + githubSubject(repo)
}

// deploySA is the service account Terraform in CI impersonates in project.
func deploySA(project string) sdk.Resource {
	return sdk.Resource{Kind: "google_service_account", Account: project, Name: "terraform@" + project + ".iam.gserviceaccount.com",
		ARN: "projects/" + project + "/serviceAccounts/terraform@" + project + ".iam.gserviceaccount.com"}
}

// federatedActor is the GitHub Actions run itself, before it holds a Google credential: STS and IAM Credentials
// name it only by its subject. It calls from the CI address of a (the run's ciActor).
func federatedActor(a actor, subject string) actor {
	f := a
	f.auth = &auditpb.AuthenticationInfo{PrincipalSubject: subject}
	f.ua = "" // the client of the token exchange is not documented; Cloud Logging leaves an absent field out
	return f
}

// exchangeToken is the STS token exchange of a GitHub Actions run for a federated token: a Data Access entry on
// the provider, whose principalSubject is the token's own subject and whose metadata maps it to the principal://
// identity, with the one sts.identityProviders.checkLogging authorization the documented example carries
// (granted false: it is a logging check, not a permission the caller needs). resource.type is audited_resource.
func exchangeToken(c *sdk.Ctx, ts float64, a actor, project string, repo sdk.CIRepo, scenario, inc string) sdk.Ev {
	provider := wifProvider(c, project)
	method := "google.identity.sts.v1.SecurityTokenService.ExchangeToken"
	req := mustStruct(map[string]any{"grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
		"audience": "//iam.googleapis.com/" + provider, "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
		"subjectTokenType": "urn:ietf:params:oauth:token-type:jwt"})
	return emit(c, ts, federatedActor(a, githubSubject(repo)), call{project: project, service: "sts.googleapis.com",
		method: method, resourceName: provider, rtype: "audited_resource",
		labels: map[string]string{"service": "sts.googleapis.com", "method": method},
		authz: []*auditpb.AuthorizationInfo{{Resource: provider, Permission: "sts.identityProviders.checkLogging",
			ResourceAttributes: &attributepb.AttributeContext_Resource{}}},
		request: req, metadata: mustStruct(map[string]any{"mapped_principal": wifPrincipal(c, project, repo)}),
		scenario: scenario, incident: inc})
}

// accessToken is a GenerateAccessToken call for sa: a Data Access entry by IAM Credentials on the service
// account, resourceName projects/-/serviceAccounts/<unique id>, request name projects/-/serviceAccounts/<email>.
// a is the caller: the federated run (principalSubject) or a person about to impersonate sa (principalEmail).
func accessToken(c *sdk.Ctx, ts float64, a actor, sa sdk.Resource, scenario, inc string) sdk.Ev {
	uid := saUniqueID(c, sa)
	req := mustStruct(map[string]any{"@type": "type.googleapis.com/google.iam.credentials.v1.GenerateAccessTokenRequest",
		"name": "projects/-/serviceAccounts/" + sa.Name})
	return emit(c, ts, a, call{project: sa.Account, service: "iamcredentials.googleapis.com", method: "GenerateAccessToken",
		resourceName: "projects/-/serviceAccounts/" + uid, rtype: "service_account",
		labels: map[string]string{"email_id": sa.Name, "unique_id": uid}, permission: "iam.serviceAccounts.getAccessToken",
		request: req, scenario: scenario, incident: inc})
}

// impersonatorActor is person p calling as service account sa with short-lived credentials: principalEmail is
// the service account and serviceAccountDelegationInfo names p as the first-party principal. p runs Terraform
// from their own machine (provider setting impersonate_service_account). The change is p's.
func impersonatorActor(c *sdk.Ctx, p sdk.Person, sa sdk.Resource) actor {
	return actor{kind: "user", auth: &auditpb.AuthenticationInfo{PrincipalEmail: sa.Name,
		ServiceAccountDelegationInfo: []*auditpb.ServiceAccountDelegationInfo{{Authority: &auditpb.ServiceAccountDelegationInfo_FirstPartyPrincipal_{
			FirstPartyPrincipal: &auditpb.ServiceAccountDelegationInfo_FirstPartyPrincipal{PrincipalEmail: p.Email()}}}}},
		ip: c.IPIn(c.World.Net.People), ua: TerraformUA,
		attribution: sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}}
}

// workloadActor is a workload running as its own user-managed service account name in project, calling from
// inside Google's network (callerIp private).
func workloadActor(project, name string) actor {
	email := name + "@" + project + ".iam.gserviceaccount.com"
	return actor{kind: "service", auth: &auditpb.AuthenticationInfo{PrincipalEmail: email}, ip: "private", ua: "google-api-go-client/0.5",
		attribution: sdk.Attribution{Kind: "service", Value: email, Confidence: "high"}}
}

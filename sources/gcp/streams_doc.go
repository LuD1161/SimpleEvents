package gcp

// Record shapes of the System Event and Policy Denied entries (streams.go), and what each rests on.
//
//   - The four streams, their log names and what each records: https://cloud.google.com/logging/docs/audit
//     ("System Event audit logs are log entries written by Google Cloud systems and managed service agents that
//     modify the configuration of resources", always written; "Policy Denied audit logs are log entries written
//     when a Google Cloud service denies access to a user or service account because of a security policy
//     violation", on by default). The page states no severity for any stream.
//   - The entry: LogEntry (https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry) with an AuditLog
//     payload (https://cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog).
//   - Compute Engine System Events and their severity: the "System events" table and the example queries of
//     https://cloud.google.com/compute/docs/audit-logging. compute.instances.migrateOnHostMaintenance,
//     compute.instances.hostError and compute.instances.automaticRestart are in the table; the "Host error" and
//     "Host migrated" queries read log_id("cloudaudit.googleapis.com/system_event"), resource.type gce_instance,
//     resource.labels.instance_id and severity INFO. An instance set to live-migrate gets migrateOnHostMaintenance
//     during host maintenance: https://cloud.google.com/compute/docs/instances/monitor-plan-host-maintenance-event.
//     No published example shows a whole System Event entry. Our reading where no page says: principalEmail is
//     system@google.com (no page we found names the principal); the entry carries no request, response,
//     authorizationInfo, callerIp or user agent; automaticRestart has severity INFO like the documented host
//     events (no query names its severity). Each is one entry without the operation field, as for the source's
//     other long-running Compute Engine methods.
//   - VPC Service Controls denials: the field table and queries of
//     https://cloud.google.com/vpc-service-controls/docs/audit-logging (log_id("cloudaudit.googleapis.com/policy"),
//     severity ERROR, resource.type audited_resource, protoPayload.metadata."@type"
//     type.googleapis.com/google.cloud.audit.VpcServiceControlAuditMetadata) and the whole entries of
//     https://cloud.google.com/vpc-service-controls/docs/troubleshooting: status code 7 (PERMISSION_DENIED),
//     message "Request is prohibited by organization's policy. vpcServiceControlsUniqueIdentifier: <id>", one
//     google.rpc.PreconditionFailure detail whose violation has type VPC_SERVICE_CONTROLS and description <id>;
//     resourceName projects/<project number>; resource.labels service, method and project_id; metadata
//     violationReason, resourceNames, securityPolicyInfo (servicePerimeterName, organizationId), deviceState,
//     vpcServiceControlsUniqueId and, for NO_MATCHING_ACCESS_LEVEL, ingressViolations with targetResource and
//     servicePerimeter; authenticationInfo.serviceAccountKeyName when a key signed the call. No example carries
//     authorizationInfo, so these entries have none. VpcServiceControlAuditMetadata has no published proto and no
//     Go type in googleapis, so metadata is a Struct with that @type, as AuditLog.metadata is. Our reading: the
//     methodName of a denied Cloud Storage or Secret Manager read is the one the source's Data Access entries carry
//     (the examples show bigquery.googleapis.com/bigquery.jobs.create,
//     google.cloud.functions.v1.CloudFunctionsService.ListFunctions and google.storage.NoBillingOk, none of these).
//   - Organization policy dry-run violations: the example entry of https://docs.cloud.google.com/organization-policy/test-policies
//     ("Analyze the effects of an organization policy in dry-run mode"): the policy log, severity WARNING, status
//     code 7 with message PERMISSION_DENIED, an empty authenticationInfo, serviceName appengine.googleapis.com,
//     methodName google.api.appengine.v1.appengine.apps.services.get, resourceName projects/<project id>, resource
//     audited_resource, metadata typed type.googleapis.com/google.cloud.audit.OrgPolicyDryRunAuditMetadata with
//     constraint, checkedValue, liveResult ALLOWED and dryRunResult DENIED. We write that call and that constraint.
//     No page shows the entry of a live organization policy denial, so the source writes none.
//
// Timeline truth: neither stream writes a row. A denied call changed nothing. These System Events change no field
// of the instance's configuration: a live-migrated instance keeps running with the same configuration on another
// host, and a host error ends with the automatic restart that brings the same instance back. Their labels are
// write false, attribution gcp_service system@google.com. A System Event that did change configuration would name
// system@google.com as the row's actor and link no person (isUser, truth.go).

import "github.com/LuD1161/SimpleEvents/sdk"

// streamEventRows are the docs/events.md rows of the methods only these streams write. A Policy Denied entry of a
// read in gcp.audit_streams.policy.calls uses that read's row.
var streamEventRows = []sdk.EventRow{
	{ID: seMigrate, Doc: sdk.EventDoc{
		When:       "Baseline: Compute Engine live-migrates an instance to another host for host maintenance (`gcp.audit_streams.system_event`). A **System Event** entry (always on, severity INFO) by `system@google.com`.",
		UI:         "None: Google acts by itself. `gcloud compute operations list` shows the zone operation.",
		Transitive: "None: the instance keeps running with the same configuration, so no timeline truth row.",
	}},
	{ID: seHostError, Doc: sdk.EventDoc{
		When:       "Baseline: the host of an instance fails (`gcp.audit_streams.system_event`). A **System Event** entry (always on, severity INFO) by `system@google.com`.",
		UI:         "None: Google acts by itself.",
		Transitive: "`compute.instances.automaticRestart` follows (`restart_after_seconds`).",
	}},
	{ID: seRestart, Doc: sdk.EventDoc{
		When:       "Baseline: Compute Engine restarts the instance after a host error. A **System Event** entry (always on, severity INFO) by `system@google.com`.",
		UI:         "None: Google acts by itself (the instance's automatic restart setting).",
		Transitive: "The instance runs again with the same configuration, so no timeline truth row.",
	}},
	{ID: orgDryRunMethod, Doc: sdk.EventDoc{
		When:       "Baseline: a call an organization policy in dry-run mode (`gcp.audit_streams.policy.org_policy_dry_run`) would deny and the live policy allows. A **Policy Denied** entry (on by default, severity WARNING); `metadata` is `OrgPolicyDryRunAuditMetadata` with `liveResult` ALLOWED and `dryRunResult` DENIED; `authenticationInfo` is empty, as in Google's example.",
		UI:         "App Engine console → Services, or `gcloud app services describe`.",
		Transitive: "None: the call went through; the entry only shows what the dry-run policy would refuse.",
	}},
}

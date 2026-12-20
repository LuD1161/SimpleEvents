package gcp

// The gcp.audit section of docs/events.md. It registers through sdk.RegisterEventCatalog;
// nothing else in the documentation generator names the source.

import (
	"encoding/json"
	"slices"

	"github.com/LuD1161/SimpleEvents/sdk"
)

func init() {
	sdk.RegisterEventCatalog(sdk.EventCatalog{
		Kind:       "gcp.audit",
		Title:      "Google Cloud Audit Logs",
		VendorRefs: "[Audit log types](https://cloud.google.com/logging/docs/audit) · [enabling Data Access logs](https://cloud.google.com/logging/docs/audit/configure-data-access) · [long-running operations](https://cloud.google.com/logging/docs/audit/understanding-audit-logs) · [Cloud Storage](https://cloud.google.com/storage/docs/audit-logs) · [Compute Engine](https://cloud.google.com/compute/docs/audit-logging) · [IAM](https://cloud.google.com/iam/docs/audit-logging) · [GKE clusters](https://cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters) and [node pools](https://cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters.nodePools) · [Secret Manager](https://cloud.google.com/secret-manager/docs/audit-logging) · [Cloud KMS](https://cloud.google.com/kms/docs/audit-logging) · [Cloud Run](https://cloud.google.com/run/docs/audit-logging) · [Cloud Functions](https://cloud.google.com/functions/docs/monitoring/audit-logging) · [VPC networks](https://cloud.google.com/compute/docs/reference/rest/v1/networks), [subnetworks](https://cloud.google.com/compute/docs/reference/rest/v1/subnetworks), [routes](https://cloud.google.com/compute/docs/reference/rest/v1/routes) · [BigQuery](https://cloud.google.com/bigquery/docs/reference/auditlogs) ([BigQueryAuditMetadata](https://cloud.google.com/bigquery/docs/reference/auditlogs/rest/Shared.Types/BigQueryAuditMetadata))",
		Notes:      "Every row below is an audit log entry. All write rows are **Admin Activity** entries: always written, cannot be disabled. The read rows (`storage.objects.get`, `storage.objects.list`, `v1.compute.instances.list`, `google.iam.admin.v1.GetServiceAccount`, `GetIamPolicy`) and the two Secret Manager reads (`AccessSecretVersion`, `ListSecrets`) and Cloud KMS's `Encrypt` and `Decrypt` are **Data Access** entries, which are disabled by default for every service except BigQuery and appear only where the project enables them. So are the Workload Identity Federation token exchange (`google.identity.sts.v1.SecurityTokenService.ExchangeToken`) and `GenerateAccessToken`. The Compute Engine host events (`compute.instances.migrateOnHostMaintenance`, `hostError`, `automaticRestart`) are **System Event** entries by `system@google.com`, always written. **Policy Denied** entries (`cloudaudit.googleapis.com%2Fpolicy`, on by default) are calls a security policy refused: a VPC Service Controls perimeter denial (severity ERROR) carries the denied read's own method and row (`gcp.audit_streams.policy.calls`), and an organization policy dry-run violation (severity WARNING) the App Engine row below. BigQuery jobs (`google.cloud.bigquery.v2.JobService.InsertJob`) are Data Access entries too, but BigQuery writes them by default.",
		EventName:  gcpEventID,
		Rows:       slices.Concat(gcpEventRows, netEventRows, streamEventRows, serverlessEventRows, bqEventRows), // VPC network rows: network_catalog.go; System Event and Policy Denied: streams_doc.go; Cloud Run and Cloud Functions: serverless_catalog.go; BigQuery: bigquery.go
	})
}

// gcpEventID extracts the gcp.audit event discriminator from a record.
func gcpEventID(rec map[string]any) (string, bool) {
	switch pp := rec["protoPayload"].(type) {
	case map[string]any:
		id, _ := pp["methodName"].(string)
		return id, id != ""
	case json.RawMessage:
		var m map[string]any
		if err := json.Unmarshal(pp, &m); err != nil {
			return "", false
		}
		id, _ := m["methodName"].(string)
		return id, id != ""
	}
	return "", false
}

// gcpEventRows documents every gcp.audit event. The id is protoPayload.methodName.
var gcpEventRows = append([]sdk.EventRow{
	{ID: "storage.objects.get", Doc: gcpReadDoc("Cloud Storage browser → bucket → the object's page, or `gcloud storage cp/cat`.")},
	{ID: "storage.objects.list", Doc: gcpReadDoc("Cloud Storage browser → the bucket's object list, or `gcloud storage ls`.")},
	{ID: "storage.buckets.update", Doc: sdk.EventDoc{
		When:       "Baseline Terraform updates bucket metadata. Admin Activity entry (always on).",
		UI:         "Cloud Storage browser → bucket → Edit bucket.",
		Transitive: "None.",
	}},
	{ID: "storage.setIamPermissions", Doc: sdk.EventDoc{
		When:       "The `gcs_bucket_made_public` scenario (grant to allUsers) and the `gcp_platform_remediation` twin that removes it. Also in the baseline: Terraform in CI grants a team's Google group read access (`gcp.lookalikes.bucket_group_grant`). Admin Activity entry (always on).",
		UI:         "Cloud Storage browser → bucket → Permissions → Add principals / Remove.",
		Transitive: "Grant and log are one event: the record carries the delta at `protoPayload.serviceData.policyDelta` (`bindingDeltas`), the older of the two documented locations; the bucket is publicly readable immediately after. (Newer records are said to carry the delta in `request`/`response` as well; we emit the `serviceData` form and have no capture to compare against, so unverified.)",
	}},
	{ID: "v1.compute.firewalls.insert", Doc: sdk.EventDoc{
		When:       "The `gcp_firewall_open_to_world` scenario creates the rule. Also in the baseline: Terraform in CI creates rules open to private ranges (`gcp.lookalikes.internal_firewall`). Admin Activity entry (always on).",
		UI:         "VPC network console → Firewall → Create firewall rule.",
		Transitive: "The rule matches traffic immediately; the traffic itself is not an audit event. `firewalls.insert` is a long-running operation, so a real change emits two audit entries: `operation.first`, then `operation.last`; our record is one entry without the `operation` field (not modelled).",
	}},
	{ID: "v1.compute.firewalls.patch", Doc: sdk.EventDoc{
		When:       "Baseline Terraform edits firewall rules (and the scenario's remediation tightens them again). Admin Activity entry (always on).",
		UI:         "VPC network console → Firewall → rule → Edit.",
		Transitive: "Rule takes effect immediately; same two-entry `operation.first`/`operation.last` behaviour as insert, of which our record is the single-entry form.",
	}},
	{ID: "v1.compute.instances.setLabels", Doc: sdk.EventDoc{
		When:       "Baseline Terraform labels instances (planned-in-code signal). Admin Activity entry (always on).",
		UI:         "Compute Engine console → VM instances → instance → Edit labels.",
		Transitive: "None.",
	}},
	{ID: "v1.compute.instances.list", Doc: gcpReadDoc("Compute Engine console → VM instances, or `gcloud compute instances list`. (Data Access subtype: `ADMIN_READ` per Compute's audit table.)")},
	{ID: "google.iam.admin.v1.GetServiceAccount", Doc: gcpReadDoc("IAM & Admin console → Service accounts → the account's page, or CLI.")},
	{ID: "GetIamPolicy", Doc: gcpReadDoc("IAM & Admin console → the project's Permissions page, or CLI (ours is the project-level `getIamPolicy`).")},
	{ID: "google.iam.admin.v1.CreateServiceAccountKey", Doc: sdk.EventDoc{
		When:       "The `gcp_service_account_key_created` scenario. Also in the baseline: a scheduled rotation job, as its own service account, rotates a key an integration needs (`gcp.lookalikes.sa_key_rotation`). Admin Activity entry (always on).",
		UI:         "IAM & Admin console → Service accounts → Keys → Add key → Create new key.",
		Transitive: "The key file is downloaded exactly once; later use of that key signs JWTs for token exchange (a different log, not modelled here).",
	}},
	{ID: "google.iam.admin.v1.PatchServiceAccount", Doc: sdk.EventDoc{
		When:       "Baseline Terraform updates a service account. Admin Activity entry (always on).",
		UI:         "IAM & Admin console → Service accounts → Edit.",
		Transitive: "None.",
	}},
	{ID: "google.logging.v2.ConfigServiceV2.UpdateSink", Doc: sdk.EventDoc{
		When:       "Baseline platform ops adjust the log export. Admin Activity entry (always on).",
		UI:         "Logging console → Log Router → sink → Edit.",
		Transitive: "Export set changes from the next log entry on.",
	}},
	{ID: "google.iam.admin.v1.DeleteServiceAccountKey", Doc: sdk.EventDoc{
		When:       "Baseline: the rotation job of `gcp.lookalikes.sa_key_rotation` deletes the old key after minting a new one. Admin Activity entry (always on).",
		UI:         "IAM & Admin console → Service accounts → Keys → Delete.",
		Transitive: "Tokens signed with the old key stop being accepted.",
	}},
	{ID: "google.logging.v2.ConfigServiceV2.CreateSink", Doc: sdk.EventDoc{
		When:       "Baseline: an engineer creates a temporary `debug-<hex>` sink to debug an export (`gcp.lookalikes.debug_sink`). Admin Activity entry (always on).",
		UI:         "Logging console → Log Router → Create sink.",
		Transitive: "Matching entries are routed to the destination from the next log entry on.",
	}},
	{ID: "google.logging.v2.ConfigServiceV2.DeleteSink", Doc: sdk.EventDoc{
		When:       "The `gcp_logging_sink_deleted` scenario: the SIEM export is deleted. Also in the baseline: an engineer deletes a temporary `debug-<hex>` sink (`gcp.lookalikes.debug_sink`). Admin Activity entry (always on).",
		UI:         "Logging console → Log Router → sink → Delete.",
		Transitive: "Exported logs stop immediately: the detection is the silence in the SIEM, not a downstream event.",
	}},
	{ID: "google.identity.sts.v1.SecurityTokenService.ExchangeToken", Doc: sdk.EventDoc{
		When:       "Workload Identity Federation: every GitHub Actions deploy (baseline and `gcp_ci_terraform_apply`) first exchanges its OIDC token at STS. A **Data Access** entry on the pool's provider (`audited_resource`); `authenticationInfo.principalSubject` is the token's subject (`repo:<org>/<repo>:ref:<ref>`) and `metadata.mapped_principal` its `principal://` identity.",
		UI:         "None: the `google-github-actions/auth` step of a workflow, or credentials from `gcloud iam workload-identity-pools create-cred-config`.",
		Transitive: "Returns a federated token, which the run trades for a service account access token (`GenerateAccessToken`).",
	}},
	{ID: "GenerateAccessToken", Doc: sdk.EventDoc{
		When:       "A short-lived token for a service account: by a GitHub Actions run after the token exchange (caller named by `principalSubject`), and by a person about to impersonate the deploy account (`gcp_impersonated_terraform`, caller in `principalEmail`). A **Data Access** entry of IAM Credentials.",
		UI:         "None: `gcloud --impersonate-service-account`, Terraform's `impersonate_service_account`, or a workflow's auth step.",
		Transitive: "The calls made with the token name the service account in `principalEmail` and the real caller in `serviceAccountDelegationInfo`.",
	}},
	{ID: "SetIamPolicy", Doc: sdk.EventDoc{
		When:       "The `gcp_project_iam_changed` scenario: a person grants a group a role on the project, and adds a Data Access audit config. The delta is in `serviceData.policyDelta` (`bindingDeltas`, `auditConfigDeltas`). Cloud Functions logs its own SetIamPolicy under this bare methodName (serviceName `cloudfunctions.googleapis.com`, resource `cloud_function`): baseline Terraform grants or revokes a team group `roles/cloudfunctions.viewer` on a managed function (`gcp.serverless.viewer_grant`). Cloud KMS logs its SetIamPolicy under this methodName too (serviceName `cloudkms.googleapis.com`, resource `cloudkms_cryptokey`): baseline Terraform in CI grants a workload's service account `roles/cloudkms.cryptoKeyEncrypterDecrypter` on a managed key (`gcp.kms.key_grant`). Admin Activity entry (always on).",
		UI:         "IAM & Admin console → IAM → Grant access; IAM & Admin → Audit Logs. CLI: `gcloud projects set-iam-policy`.",
		Transitive: "The grant takes effect within minutes; the audit config makes the service's Data Access entries appear from then on.",
	}},
	{ID: "google.iam.admin.v1.CreateServiceAccount", Doc: sdk.EventDoc{
		When:       "The `gcp_service_account_lifecycle` scenario: a provisioning workload creates a job service account. Admin Activity entry (always on).",
		UI:         "IAM & Admin console → Service accounts → Create service account.",
		Transitive: "None until the account gets roles or keys.",
	}},
	{ID: "google.iam.admin.v1.SetIAMPolicy", Doc: sdk.EventDoc{
		When:       "The `gcp_service_account_lifecycle` scenario: the workload grants a person `roles/iam.serviceAccountUser` on the new account (the documented example). Admin Activity entry (always on).",
		UI:         "IAM & Admin console → Service accounts → account → Permissions → Grant access.",
		Transitive: "The person can act as the account.",
	}},
	{ID: "google.iam.admin.v1.DisableServiceAccount", Doc: sdk.EventDoc{
		When:       "The `gcp_service_account_lifecycle` scenario disables the job account before deleting it. Admin Activity entry (always on).",
		UI:         "IAM & Admin console → Service accounts → account → Disable.",
		Transitive: "The account's tokens and keys stop working until it is enabled again.",
	}},
	{ID: "google.iam.admin.v1.DeleteServiceAccount", Doc: sdk.EventDoc{
		When:       "The `gcp_service_account_lifecycle` scenario deletes the job account. Admin Activity entry (always on).",
		UI:         "IAM & Admin console → Service accounts → account → Delete.",
		Transitive: "Role bindings that name the account stay, as `deleted:serviceAccount:` members.",
	}},
	{ID: "v1.compute.instances.insert", Doc: sdk.EventDoc{
		When:       "The `gcp_impersonated_terraform` scenario: a debug VM created as the deploy service account by a person impersonating it. Admin Activity entry (always on).",
		UI:         "Compute Engine console → VM instances → Create instance.",
		Transitive: "A long-running operation: a real change writes `operation.first` and `operation.last` entries; ours is one entry without `operation` (not modelled).",
	}},
	{ID: "v1.compute.instances.delete", Doc: sdk.EventDoc{
		When:       "The `gcp_impersonated_terraform` scenario deletes its debug VM. Admin Activity entry (always on).",
		UI:         "Compute Engine console → VM instances → instance → Delete.",
		Transitive: "Long-running operation, one entry as for insert.",
	}},
	{ID: "v1.compute.firewalls.delete", Doc: sdk.EventDoc{
		When:       "The `gcp_console_bucket_and_firewall` scenario: a person deletes the leftover unmanaged debug rule from the console. Admin Activity entry (always on).",
		UI:         "VPC network console → Firewall → rule → Delete.",
		Transitive: "Traffic the rule allowed is dropped immediately. Long-running operation, one entry as for insert.",
	}},
	{ID: "storage.buckets.create", Doc: sdk.EventDoc{
		When:       "The `gcp_console_bucket_and_firewall` scenario: a scratch bucket created from the console. Admin Activity entry (always on).",
		UI:         "Cloud Storage browser → Create bucket.",
		Transitive: "None.",
	}},
	{ID: "storage.buckets.delete", Doc: sdk.EventDoc{
		When:       "The `gcp_console_bucket_and_firewall` scenario deletes the scratch bucket again. Admin Activity entry (always on).",
		UI:         "Cloud Storage browser → bucket → Delete.",
		Transitive: "The bucket name can be created again, by anyone.",
	}},
}, secretEventRows...) // Secret Manager (secretmanager.go)

// gcpReadDoc is a GCP read row: a Data Access audit entry, which is off by default (BigQuery is the one
// exception), so it appears only where a project enables it for that service.
func gcpReadDoc(ui string) sdk.EventDoc {
	return sdk.EventDoc{
		When:       "A read of configuration or data, as a **Data Access** audit entry (`ADMIN_READ`/`DATA_READ`): disabled by default for every service except BigQuery, so it appears only where the project enables it for the service.",
		UI:         ui,
		Transitive: "None (read-only).",
	}
}

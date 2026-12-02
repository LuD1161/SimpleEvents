package gcp

// The gcp.audit section of docs/events.md. It registers through sdk.RegisterEventCatalog;
// nothing else in the documentation generator names the source.

import (
	"encoding/json"

	"github.com/LuD1161/SimpleEvents/sdk"
)

func init() {
	sdk.RegisterEventCatalog(sdk.EventCatalog{
		Kind:       "gcp.audit",
		Title:      "Google Cloud Audit Logs",
		VendorRefs: "[Audit log types](https://cloud.google.com/logging/docs/audit) · [enabling Data Access logs](https://cloud.google.com/logging/docs/audit/configure-data-access) · [long-running operations](https://cloud.google.com/logging/docs/audit/understanding-audit-logs) · [Cloud Storage](https://cloud.google.com/storage/docs/audit-logs) · [Compute Engine](https://cloud.google.com/compute/docs/audit-logging) · [IAM](https://cloud.google.com/iam/docs/audit-logging)",
		Notes:      "Every row below is an audit log entry. All write rows are **Admin Activity** entries: always written, cannot be disabled. The five read rows (`storage.objects.get`, `storage.objects.list`, `v1.compute.instances.list`, `google.iam.admin.v1.GetServiceAccount`, `GetIamPolicy`) are **Data Access** entries, which are disabled by default for every service except BigQuery and appear only where the project enables them.",
		EventID:    gcpEventID,
		Rows:       gcpEventRows,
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
var gcpEventRows = []sdk.EventRow{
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
}

// gcpReadDoc is a GCP read row: a Data Access audit entry, which is off by default (BigQuery is the one
// exception), so it appears only where a project enables it for that service.
func gcpReadDoc(ui string) sdk.EventDoc {
	return sdk.EventDoc{
		When:       "A read of configuration or data, as a **Data Access** audit entry (`ADMIN_READ`/`DATA_READ`): disabled by default for every service except BigQuery, so it appears only where the project enables it for the service.",
		UI:         ui,
		Transitive: "None (read-only).",
	}
}

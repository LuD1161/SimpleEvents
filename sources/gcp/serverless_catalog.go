package gcp

import "github.com/LuD1161/SimpleEvents/sdk"

// fnOperation is the note every Cloud Functions write row shares: the method is a long-running operation.
const fnOperation = " A long-running operation (https://cloud.google.com/functions/docs/monitoring/audit-logging), so a real change emits two audit entries (`operation.first`, then `operation.last`); our record is the single-entry form without the `operation` field."

// serverlessEventRows document the Cloud Run and Cloud Functions entries (serverless.go). Cloud Functions'
// SetIamPolicy shares the "SetIamPolicy" row of catalog.go (one methodName, one row).
var serverlessEventRows = []sdk.EventRow{
	{ID: runCreate, Doc: sdk.EventDoc{
		When:       "Baseline: a pull request's pipeline creates a `preview-<hex>-<service>` preview service (`gcp.serverless.preview`). Admin Activity entry (always on).",
		UI:         "Cloud Run console → Create service, or Terraform `google_cloud_run_v2_service`.",
		Transitive: "The first revision starts serving at the service's URL once ready; who may call it is the service's IAM policy (`roles/run.invoker`).",
	}},
	{ID: runUpdate, Doc: sdk.EventDoc{
		When:       "Baseline: CI deploys a new image to a managed service (`gcp.serverless.deploy`, after the Workload Identity Federation token exchange); a person changes a memory limit from the console (`gcp.serverless.hand_change`). Admin Activity entry (always on).",
		UI:         "Cloud Run console → service → Edit & deploy new revision.",
		Transitive: "A new revision rolls out and takes the traffic; the old one stays, without traffic.",
	}},
	{ID: runDelete, Doc: sdk.EventDoc{
		When:       "Baseline: the preview service is deleted again `gcp.serverless.preview.keep_hours` later. Admin Activity entry (always on).",
		UI:         "Cloud Run console → service → Delete.",
		Transitive: "The URL stops answering; revisions go with the service.",
	}},
	{ID: runSetIam, Doc: sdk.EventDoc{
		When:       "The `gcp_cloud_run_public_invoker` scenario: a person adds `allUsers` to `roles/run.invoker` on a prod service from the console. Baseline: Terraform grants or revokes a service account `roles/run.invoker` (`gcp.serverless.invoker_grant`), and makes each preview service public (`allUsers`, the `public_preview_service` lookalike). Admin Activity entry (always on).",
		UI:         "Cloud Run console → service → Security → Allow unauthenticated invocations, or Permissions → Add principal.",
		Transitive: "With `allUsers` anyone on the internet can call the service at once. The delta is in `serviceData.policyDelta`, the whole new policy in `request.policy`.",
	}},
	{ID: fnCreate, Doc: sdk.EventDoc{
		When:       "Baseline: an engineer creates a `test-<hex>` function from the console and deletes it later (`gcp.serverless.temp_function`). Admin Activity entry (always on)." + fnOperation,
		UI:         "Cloud Run functions console → Create function, or Terraform `google_cloudfunctions2_function`.",
		Transitive: "Cloud Build builds the source and a Cloud Run service backs the function (their own entries, not modelled).",
	}},
	{ID: fnUpdate, Doc: sdk.EventDoc{
		When:       "Baseline: CI deploys a new source archive to a managed function (`gcp.serverless.deploy`; `updateMask` `buildConfig.source`); a person changes its memory from the console (`serviceConfig.availableMemory`). Admin Activity entry (always on)." + fnOperation,
		UI:         "Cloud Run functions console → function → Edit.",
		Transitive: "A new revision of the backing service takes the traffic.",
	}},
	{ID: fnDelete, Doc: sdk.EventDoc{
		When:       "Baseline: the engineer deletes the test function (`gcp.serverless.temp_function`). Admin Activity entry (always on)." + fnOperation,
		UI:         "Cloud Run functions console → function → Delete.",
		Transitive: "The function and its backing service go; triggers stop.",
	}},
}

package gcp

import "github.com/LuD1161/SimpleEvents/sdk"

// The Cloud SQL methods join the package's shared tables: the gcloud methods (gcp.gcloud_commands names their
// commands) and the event catalog. A package variable, not an init function, so this runs before any init.
var _ = registerSQL()

func registerSQL() bool {
	gcloudMethods = append(gcloudMethods, sqlGCloudMethods...)
	gcpEventRows = append(gcpEventRows, sqlEventRows...)
	return true
}

// sqlOperation is the note every Cloud SQL row shares: the method is a long-running operation.
const sqlOperation = " A long-running operation, so a real change usually emits two audit entries; our record is the single-entry form without the `operation` field, response the pending `Operation`."

// sqlEventRows document the Cloud SQL entries (cloudsql.go). Methods and their permission types:
// https://cloud.google.com/sql/docs/mysql/audit-logging.
var sqlEventRows = []sdk.EventRow{
	{ID: sqlCreate, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI creates a short-lived preview instance (`gcp.cloud_sql.ephemeral`). Admin Activity entry (always on).",
		UI:         "SQL console → Create instance, or `gcloud sql instances create`.",
		Transitive: "The instance starts with a private IP only; its users and backups are separate calls." + sqlOperation,
	}},
	{ID: sqlUpdate, Doc: sdk.EventDoc{
		When:       "The `gcp_cloudsql_open_to_world` scenario adds `0.0.0.0/0` to `settings.ipConfiguration.authorizedNetworks` from the console or gcloud. Also in the baseline: Terraform deploys and gcloud hand changes move an instance to another tier or backup window (`gcp.cloud_sql.tiers`, `backup_start_times`), and Terraform adds or removes an office range (`gcp.cloud_sql.office_network`). The REST methods `instances.patch` and `instances.update` both log as this method. Admin Activity entry (always on).",
		UI:         "SQL console → instance → Edit (Connections → Authorized networks), or `gcloud sql instances patch`.",
		Transitive: "A tier change restarts the instance. An authorized network lets that range reach the public IP at once; `0.0.0.0/0` exposes the database to the internet, with only its passwords in the way." + sqlOperation,
	}},
	{ID: sqlDelete, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI destroys the preview instance after its user (`gcp.cloud_sql.ephemeral`). Admin Activity entry (always on).",
		UI:         "SQL console → instance → Delete, or `gcloud sql instances delete`.",
		Transitive: "Its databases, users and automated backups go with it." + sqlOperation,
	}},
	{ID: sqlUserCreate, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform creates the preview instance's application user; an engineer creates a temporary `tmp_<hex>` user with gcloud (`gcp.cloud_sql.temp_user`). A **Data Access** entry (`DATA_WRITE`): off by default, so it appears only where the project enables Data Access logs for Cloud SQL.",
		UI:         "SQL console → instance → Users → Add user account, or `gcloud sql users create`.",
		Transitive: "The user can sign in to the database with its password; the password is never in the log." + sqlOperation,
	}},
	{ID: sqlUserDelete, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform deletes the preview instance's user before the instance; the engineer deletes the temporary user. A **Data Access** entry (`DATA_WRITE`): off by default.",
		UI:         "SQL console → instance → Users → user → Remove, or `gcloud sql users delete`.",
		Transitive: "Sessions of that user fail from their next sign-in." + sqlOperation,
	}},
	{ID: sqlBackup, Doc: sdk.EventDoc{
		When:       "Baseline: a person takes an on-demand backup with gcloud (`gcp.cloud_sql.backups`). Admin Activity entry (always on). The REST method is `backupRuns.insert`.",
		UI:         "SQL console → instance → Backups → Create backup, or `gcloud sql backups create`.",
		Transitive: "The backup run named in `response.backupContext.backupId` is kept until deleted; automated daily backups are not API calls and write no entry here." + sqlOperation,
	}},
}

package gcp

import (
	"google.golang.org/protobuf/proto"

	"github.com/LuD1161/SimpleEvents/sdk"

	iampb "google.golang.org/genproto/googleapis/iam/v1" //nolint:staticcheck // see iamAuditData
	iamlogpb "google.golang.org/genproto/googleapis/iam/v1/logging"
)

// Attribution scenarios: one per kind of GCP caller, each making the change calls a first rule set needs. They
// expect no detection; their labels say who really acted. The timing inside each script is the scenario's own.
//
// Record shapes:
//   - Project allow policy (SetIamPolicy on cloudresourcemanager, resource.type project, delta in
//     serviceData.policyDelta: bindingDeltas and auditConfigDeltas): the "Set access control policy logs", "Role
//     granted to principal" and "Audit log configuration addition" queries of
//     https://cloud.google.com/logging/docs/view/query-library, and
//     https://cloud.google.com/resource-manager/docs/audit-logging (Admin Activity, resource type project).
//   - Service accounts (CreateServiceAccount with a typed ServiceAccount response, SetIAMPolicy on
//     projects/-/serviceAccounts/<unique id> granting roles/iam.serviceAccountUser):
//     https://cloud.google.com/iam/docs/audit-logging/examples-service-accounts. Disable and Delete follow the same
//     resourceName form; the page has no example of them.
//   - Compute instances and firewalls (v1.compute.instances.insert/delete, v1.compute.firewalls.delete, Admin
//     Activity): https://cloud.google.com/compute/docs/logging/audit-logging. They are long-running operations
//     whose first and last entries we write as one entry, as for firewalls.insert (docs/events.md).
//   - Cloud Storage buckets (create and delete are Admin Activity): https://cloud.google.com/storage/docs/audit-logging.

const (
	scProjectIAM     = "gcp_project_iam_changed"
	scImpersonated   = "gcp_impersonated_terraform"
	scWorkloadSA     = "gcp_service_account_lifecycle"
	scConsoleCleanup = "gcp_console_bucket_and_firewall"
)

func actorScenarios() []sdk.Scenario {
	return []sdk.Scenario{
		{Name: scProjectIAM, Source: Kind, Class: sdk.ClassAttributionCase, GenAt: scProjectIAMChanged,
			Summary: "A person changes project-level settings with gcloud: grants a team group a role on the project and turns on Data Access audit logs for Cloud Storage (two SetIamPolicy entries; attribution high)."},
		{Name: scImpersonated, Source: Kind, Class: sdk.ClassAttributionCase, GenAt: scImpersonatedTerraform,
			Summary: "A person runs Terraform from their laptop impersonating the deploy service account: GenerateAccessToken, then a VM created and deleted as the account, with the person in serviceAccountDelegationInfo (the change is the person's, not CI's)."},
		{Name: scWorkloadSA, Source: Kind, Class: sdk.ClassAttributionCase, GenAt: scServiceAccountLifecycle,
			Summary: "A provisioning workload, as its own service account, creates a service account, lets a person act as it, then disables and deletes it (attribution: the workload's service account)."},
		{Name: scConsoleCleanup, Source: Kind, Class: sdk.ClassAttributionCase, GenAt: scConsoleBucketAndFirewall,
			Summary: "A person in the Cloud Console creates a scratch bucket, deletes it again, and deletes a leftover debug firewall rule (ClickOps on unmanaged resources)."},
	}
}

// scProjectIAMChanged: a person grants a team group roles/viewer on the project, then adds a Data Access audit
// config for Cloud Storage. Both are project-level settings changed through the project's allow policy.
func scProjectIAMChanged(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	project := prod(c)
	p := sdk.PickPresent(c, c.World.ActivePeople, ts)
	a := userActor(c, p, false)
	group := "group:" + sdk.Pick(c, []string{"data", "backend", "platform", "analytics"}) + "-team@" + p.Domain
	grant := iamAuditData(iampb.BindingDelta_ADD, "roles/viewer", group)                                       //nolint:staticcheck // see iamAuditData
	audit := &iamlogpb.AuditData{PolicyDelta: &iampb.PolicyDelta{AuditConfigDeltas: []*iampb.AuditConfigDelta{ //nolint:staticcheck // see iamAuditData
		{Action: iampb.AuditConfigDelta_ADD, Service: "storage.googleapis.com", LogType: "DATA_READ"}}}} //nolint:staticcheck // see iamAuditData
	out := []sdk.Ev{projectPolicy(c, ts, a, project, grant, inc)}
	ts += c.Uniform(30, 600)
	return append(out, projectPolicy(c, ts, a, project, audit, inc))
}

func projectPolicy(c *sdk.Ctx, ts float64, a actor, project string, delta proto.Message, inc string) sdk.Ev {
	req := mustStruct(map[string]any{"@type": "type.googleapis.com/google.iam.v1.SetIamPolicyRequest", "resource": project})
	return emit(c, ts, a, call{project: project, service: "cloudresourcemanager.googleapis.com", method: "SetIamPolicy",
		resourceName: "projects/" + project, rtype: "project", permission: "resourcemanager.projects.setIamPolicy",
		write: true, request: req, serviceData: delta, scenario: scProjectIAM, incident: inc})
}

// scImpersonatedTerraform: a person gets a short-lived token for the deploy service account (GenerateAccessToken,
// in their own name), creates a debug VM as the account, and deletes it again.
func scImpersonatedTerraform(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	project := prod(c)
	p := sdk.PickPresent(c, c.World.ActivePeople, ts)
	sa := deploySA(project)
	imp := impersonatorActor(c, p, sa)
	self := personActor(p, false, imp.ip) // the token request is made in the person's own name
	self.gcloud, self.ua = false, TerraformUA
	zone := sdk.Pick(c, c.World.Res("google_compute_instance", sdk.Query{Account: project})).Region
	name := "debug-" + c.Hex(4)
	rn := "projects/" + project + "/zones/" + zone + "/instances/" + name
	id := firewallID(c, rn+c.Hex(8)) // a server-assigned uint64, the same form as a firewall's id
	labels := map[string]string{"zone": zone, "instance_id": id}
	out := []sdk.Ev{accessToken(c, ts, self, sa, scImpersonated, inc)}
	ts += c.Uniform(1, 5)
	out = append(out, emit(c, ts, imp, call{project: project, service: "compute.googleapis.com", method: "v1.compute.instances.insert",
		resourceName: rn, rtype: "gce_instance", labels: labels, permission: "compute.instances.create", write: true,
		request: mustStruct(map[string]any{"name": name, "machineType": "zones/" + zone + "/machineTypes/e2-small",
			"labels": map[string]any{"purpose": "debug"}}),
		scenario: scImpersonated, incident: inc}))
	ts += c.Uniform(600, 3600)
	return append(out, emit(c, ts, imp, call{project: project, service: "compute.googleapis.com", method: "v1.compute.instances.delete",
		resourceName: rn, rtype: "gce_instance", labels: labels, permission: "compute.instances.delete", write: true,
		scenario: scImpersonated, incident: inc}))
}

// scServiceAccountLifecycle: the provisioner workload creates a short-lived service account for a person's job,
// grants the person roles/iam.serviceAccountUser on it, then disables and deletes it.
func scServiceAccountLifecycle(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	project := staging(c)
	a := workloadActor(project, "provisioner")
	p := sdk.PickPresent(c, c.World.ActivePeople, ts)
	name := "job-" + c.Hex(6)
	sa := sdk.Resource{Kind: "google_service_account", Account: project, Name: name + "@" + project + ".iam.gserviceaccount.com"}
	sa.ARN = "projects/" + project + "/serviceAccounts/" + sa.Name
	uid := saUniqueID(c, sa)
	labels := map[string]string{"email_id": sa.Name, "unique_id": uid}
	byID := "projects/-/serviceAccounts/" + uid
	x := func(method, rn, perm string) call {
		return call{project: project, service: "iam.googleapis.com", method: method, resourceName: rn, rtype: "service_account",
			labels: labels, permission: perm, write: true, scenario: scWorkloadSA, incident: inc}
	}
	create := x("google.iam.admin.v1.CreateServiceAccount", sa.ARN, "iam.serviceAccounts.create")
	create.request = mustStruct(map[string]any{"@type": "type.googleapis.com/google.iam.admin.v1.CreateServiceAccountRequest",
		"name": "projects/" + project, "account_id": name, "service_account": map[string]any{"display_name": "Job " + name}})
	create.response = mustStruct(map[string]any{"@type": "type.googleapis.com/google.iam.admin.v1.ServiceAccount",
		"email": sa.Name, "unique_id": uid, "display_name": "Job " + name, "project_id": project})
	out := []sdk.Ev{emit(c, ts, a, create)}

	ts += c.Uniform(2, 30)
	grant := x("google.iam.admin.v1.SetIAMPolicy", byID, "iam.serviceAccounts.setIamPolicy")
	grant.request = mustStruct(map[string]any{"@type": "type.googleapis.com/google.iam.v1.SetIamPolicyRequest", "resource": "projects/-/serviceAccounts/" + sa.Name})
	grant.serviceData = iamAuditData(iampb.BindingDelta_ADD, "roles/iam.serviceAccountUser", "user:"+p.Email()) //nolint:staticcheck // see iamAuditData
	out = append(out, emit(c, ts, a, grant))

	ts += c.Uniform(1800, 7200)
	disable := x("google.iam.admin.v1.DisableServiceAccount", byID, "iam.serviceAccounts.disable")
	disable.request = mustStruct(map[string]any{"@type": "type.googleapis.com/google.iam.admin.v1.DisableServiceAccountRequest",
		"name": "projects/-/serviceAccounts/" + sa.Name, "disabled": true})
	out = append(out, emit(c, ts, a, disable))

	ts += c.Uniform(60, 600)
	del := x("google.iam.admin.v1.DeleteServiceAccount", byID, "iam.serviceAccounts.delete")
	del.request = mustStruct(map[string]any{"@type": "type.googleapis.com/google.iam.admin.v1.DeleteServiceAccountRequest",
		"name": "projects/-/serviceAccounts/" + sa.Name})
	return append(out, emit(c, ts, a, del))
}

// scConsoleBucketAndFirewall: a person in the console creates a scratch bucket, deletes it, and deletes the
// project's unmanaged debug firewall rule.
func scConsoleBucketAndFirewall(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	project := staging(c)
	a := userActor(c, sdk.PickPresent(c, c.World.ActivePeople, ts), true)
	name := project + "-scratch-" + c.Hex(6)
	labels := map[string]string{"bucket_name": name, "location": "us"}
	bucket := func(method, perm string, req map[string]any) call {
		x := call{project: project, service: "storage.googleapis.com", method: method, resourceName: "projects/_/buckets/" + name,
			rtype: "gcs_bucket", labels: labels, permission: perm, write: true, scenario: scConsoleCleanup, incident: inc}
		if req != nil {
			x.request = mustStruct(req)
		}
		return x
	}
	out := []sdk.Ev{emit(c, ts, a, bucket("storage.buckets.create", "storage.buckets.create",
		map[string]any{"name": name, "location": "US", "storageClass": "STANDARD"}))}
	ts += c.Uniform(600, 7200)
	out = append(out, emit(c, ts, a, bucket("storage.buckets.delete", "storage.buckets.delete", nil)))

	fws := c.World.Res("google_compute_firewall", sdk.Query{Account: project, Managed: sdk.Managed(false)})
	if len(fws) == 0 {
		return out
	}
	fw := fws[0]
	ts += c.Uniform(30, 300)
	return append(out, emit(c, ts, a, call{project: project, service: "compute.googleapis.com", method: "v1.compute.firewalls.delete",
		resourceName: fw.ARN, rtype: "gce_firewall_rule", labels: map[string]string{"firewall_rule_id": firewallID(c, fw.Account+"|"+fw.ARN)},
		permission: "compute.firewalls.delete", write: true, scenario: scConsoleCleanup, incident: inc}))
}

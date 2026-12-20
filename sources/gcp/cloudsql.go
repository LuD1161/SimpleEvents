package gcp

// Cloud SQL Admin API audit entries: instances created, updated and deleted, database users created and deleted,
// on-demand backups, the baseline that makes them, and the planted instance open to 0.0.0.0/0.
//
// Record shapes, and what each rests on:
//   - Methods, their permissions and their log: the method table of
//     https://cloud.google.com/sql/docs/mysql/audit-logging (serviceName cloudsql.googleapis.com). cloudsql.instances.create,
//     .update and .delete and cloudsql.backupRuns.create need ADMIN_WRITE permissions, so they go to the Admin
//     Activity log; cloudsql.users.create and .delete need DATA_WRITE permissions, so they go to the Data Access
//     log, which is off unless the project turns it on. The REST methods instances.patch and instances.update
//     both log as cloudsql.instances.update (the page lists no patch method), and backupRuns.insert logs as
//     cloudsql.backupRuns.create. Every one of these is a long-running operation that "usually" logs two entries;
//     as for Compute Engine (catalog.go, firewalls), each change here is one entry without the operation field.
//   - The entry: Google's published Cloud SQL sample audit entry in the Google Security Operations parser page
//     (https://cloud.google.com/chronicle/docs/ingestion/default-parsers/gcp-cloudsql, a cloudsql.backupRuns.list
//     Data Access entry): resource.type cloudsql_database with labels database_id "<project>:<instance>", region
//     and project_id; resourceName projects/<project>/instances/<instance>; authorizationInfo with
//     resourceAttributes service sqladmin.googleapis.com, the instance's name and type
//     sqladmin.googleapis.com/Instance; a request typed google.cloud.sql.v1beta4.Sql<Resource><Method>Request
//     carrying instance and project. The same page's field table names request.body.* (the REST request body,
//     for example request.body.settings.ipConfiguration.authorizedNetworks.value) and response.* fields of an
//     Operation (kind, name, operationType, status, targetId, targetLink, targetProject, selfLink, user,
//     backupContext.backupId). The monitored resource and its labels are also in
//     https://cloud.google.com/logging/docs/api/v2/resource-list (cloudsql_database), and the logging query
//     library filters instance deletions on database_id "PROJECT_ID:INSTANCE_ID"
//     (https://cloud.google.com/logging/docs/view/query-library).
//   - Request bodies and responses: the REST reference of the Cloud SQL Admin API,
//     https://cloud.google.com/sql/docs/mysql/admin-api/rest/v1/instances (DatabaseInstance, Settings,
//     IpConfiguration.authorizedNetworks[] of AclEntry {value, name, kind "sql#aclEntry"}, BackupConfiguration
//     startTime "HH:MM"), .../users (User: name, host, instance, project, kind "sql#user"; users.delete takes host
//     and name as query parameters), .../backupRuns (BackupRun: description; type is ignored on insert) and
//     .../operations (Operation: kind "sql#operation", status, operationType CREATE, UPDATE, DELETE, CREATE_USER,
//     DELETE_USER, BACKUP_VOLUME; backupContext {backupId (int64 as a string), kind "sql#backupContext"}).
//
// Not documented, so our reading (docs/decisions.md, "GCP Cloud SQL"): no published example shows a write entry.
// We carry the request as the sample's typed request with the REST body in body, and the response as the
// Operation the method returns, with status PENDING (the first entry of the operation) and without the times,
// which would only repeat the entry's timestamp. A user's password never appears: an audit log should not hold
// it, and no page shows a redacted form. A create names the instance it creates as resourceName, as every other
// method names its instance. People patch with gcloud sql instances patch or the console
// (google.cloud.sql.v1beta4.SqlInstancesPatchRequest); Terraform's update is logged the same way here, since we
// found no record of which REST method the provider calls. The AuditLog type this module vendors has no
// authorizationInfo.permissionType, so the entries leave it out, as every gcp entry does.

import (
	"math/rand/v2"
	"slices"
	"sort"
	"strconv"

	"google.golang.org/protobuf/types/known/structpb"

	auditpb "google.golang.org/genproto/googleapis/cloud/audit"
	attributepb "google.golang.org/genproto/googleapis/rpc/context/attribute_context"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
)

const (
	sqlService = "cloudsql.googleapis.com"
	sqlRType   = "cloudsql_database"
	// sqlAdminAPI is the service and resource type authorizationInfo.resourceAttributes names (the sample entry).
	sqlAdminAPI  = "sqladmin.googleapis.com"
	sqlInstType  = "sqladmin.googleapis.com/Instance"
	sqlTypes     = "type.googleapis.com/google.cloud.sql.v1beta4."
	sqlLinkBase  = "https://sqladmin.googleapis.com/sql/v1beta4/projects/"
	sqlAnywhere  = "0.0.0.0/0"
	sqlKind      = "google_sql_database_instance"
	sqlAclKind   = "sql#aclEntry"
	sqlOpPending = "PENDING"
)

// The methods.
const (
	sqlCreate     = "cloudsql.instances.create"
	sqlUpdate     = "cloudsql.instances.update"
	sqlDelete     = "cloudsql.instances.delete"
	sqlUserCreate = "cloudsql.users.create"
	sqlUserDelete = "cloudsql.users.delete"
	sqlBackup     = "cloudsql.backupRuns.create"
)

// sqlGCloudMethods are the Cloud SQL methods a person calls from gcloud (gcp.gcloud_commands).
var sqlGCloudMethods = []string{sqlUpdate, sqlBackup, sqlUserCreate, sqlUserDelete}

// sqlDataWrite are the Cloud SQL writes whose permission is DATA_WRITE: they are logged in the Data Access log.
var sqlDataWrite = map[string]bool{sqlUserCreate: true, sqlUserDelete: true}

// sqlInst is one Cloud SQL instance: a configured one, or one the run creates.
type sqlInst struct {
	project, name, region, version string
	managed                        bool
}

func (i sqlInst) rn() string { return "projects/" + i.project + "/instances/" + i.name }

func sqlInstOf(r sdk.Resource) sqlInst {
	return sqlInst{r.Account, r.Name, r.Region, r.Extra["database_version"], r.Managed}
}

// mysql reports whether the instance runs MySQL, whose users carry a host.
func (i sqlInst) mysql() bool { return len(i.version) > 5 && i.version[:5] == "MYSQL" }

// sqlState is what the baseline knows about one instance, so a write always changes something: its tier and
// backup window (indexes into gcp.cloud_sql) and its authorized office networks.
type sqlState struct {
	tier, start int
	nets        []string // CIDRs of gcp.cloud_sql.office_networks now authorized, in the order they were added
}

func sqlStateOf(c *sdk.Ctx, i sqlInst) *sqlState {
	m, ok := c.Sessions["gcp.sql.state"].(map[string]*sqlState)
	if !ok {
		m = map[string]*sqlState{}
		c.Sessions["gcp.sql.state"] = m
	}
	k := i.project + "|" + i.name
	s, ok := m[k]
	if !ok {
		h := c.Stable("gcp-sql-state", k)
		cs := c.World.GCP.CloudSQL
		s = &sqlState{tier: int(h % uint64(len(cs.Tiers))), start: int((h >> 8) % uint64(len(cs.BackupStartTimes)))}
		m[k] = s
	}
	return s
}

// ---------------------------------------------------------------- records

// sqlEv is one Cloud SQL entry on instance i. req and body are the typed request's fields and its REST body (nil:
// none); opType names the Operation the method returns (the response); extra adds fields to it.
func sqlEv(c *sdk.Ctx, ts float64, a actor, i sqlInst, method, permission, reqType string, req, body map[string]any,
	opType string, extra map[string]any, scenario, inc string, dets []string) sdk.Ev {
	rn := i.rn()
	r := map[string]any{"@type": sqlTypes + reqType, "project": i.project, "instance": i.name}
	for k, v := range req {
		r[k] = v
	}
	if body != nil {
		r["body"] = body
	}
	var resp *structpb.Struct
	if opType != "" {
		op := c.UUID()
		user := a.auth.GetPrincipalEmail()
		o := map[string]any{"@type": sqlTypes + "Operation", "kind": "sql#operation", "name": op, "operationType": opType,
			"status": sqlOpPending, "targetId": i.name, "targetProject": i.project,
			"targetLink": sqlLinkBase + i.project + "/instances/" + i.name, "selfLink": sqlLinkBase + i.project + "/operations/" + op}
		if user != "" {
			o["user"] = user
		}
		for k, v := range extra {
			o[k] = v
		}
		resp = mustStruct(o)
	}
	e := emit(c, ts, a, call{project: i.project, service: sqlService, method: method, resourceName: rn, rtype: sqlRType,
		labels: map[string]string{"database_id": i.project + ":" + i.name, "region": i.region},
		authz: []*auditpb.AuthorizationInfo{{Resource: rn, Permission: permission, Granted: true,
			ResourceAttributes: &attributepb.AttributeContext_Resource{Service: sqlAdminAPI, Name: rn, Type: sqlInstType}}},
		write: true, dataWrite: sqlDataWrite[method], managed: i.managed, request: mustStruct(r), response: resp,
		scenario: scenario, incident: inc, detections: dets})
	e.Region = i.region
	return e
}

// sqlPatch is one cloudsql.instances.update of i with the settings in settings (PATCH: only what changes).
func sqlPatch(c *sdk.Ctx, ts float64, a actor, i sqlInst, settings map[string]any, scenario, inc string, dets []string) sdk.Ev {
	return sqlEv(c, ts, a, i, sqlUpdate, "cloudsql.instances.update", "SqlInstancesPatchRequest", nil,
		map[string]any{"settings": settings}, "UPDATE", nil, scenario, inc, dets)
}

// aclEntries are the authorized networks of i's state, as AclEntry objects, plus extra.
func aclEntries(c *sdk.Ctx, s *sqlState, extra ...map[string]any) []any {
	var out []any
	for _, cidr := range s.nets {
		for _, n := range c.World.GCP.CloudSQL.OfficeNetworks {
			if n.CIDR == cidr {
				out = append(out, map[string]any{"kind": sqlAclKind, "name": n.Name, "value": n.CIDR})
			}
		}
	}
	for _, x := range extra {
		out = append(out, x)
	}
	if out == nil {
		out = []any{} // an empty list clears the authorized networks
	}
	return out
}

// sqlWrite is one deploy or hand change to a configured instance: it moves the tier or the backup window to
// another configured value.
func sqlWrite(c *sdk.Ctx, ts float64, a actor, r sdk.Resource, scenario, inc string) sdk.Ev {
	i := sqlInstOf(r)
	s := sqlStateOf(c, i)
	cs := c.World.GCP.CloudSQL
	var settings map[string]any
	if sdk.Pick(c, []string{"tier", "backup"}) == "tier" {
		s.tier = otherIndex(c, len(cs.Tiers), s.tier)
		settings = map[string]any{"tier": cs.Tiers[s.tier]}
	} else {
		s.start = otherIndex(c, len(cs.BackupStartTimes), s.start)
		settings = map[string]any{"backupConfiguration": map[string]any{"enabled": true, "startTime": cs.BackupStartTimes[s.start]}}
	}
	return sqlPatch(c, ts, a, i, settings, scenario, inc, nil)
}

func sqlCreateEv(c *sdk.Ctx, ts float64, a actor, i sqlInst, tier string) sdk.Ev {
	body := map[string]any{"name": i.name, "region": i.region, "databaseVersion": i.version,
		"settings": map[string]any{"tier": tier, "ipConfiguration": map[string]any{"ipv4Enabled": false,
			"privateNetwork": "projects/" + i.project + "/global/networks/default"},
			"backupConfiguration": map[string]any{"enabled": true, "startTime": c.World.GCP.CloudSQL.BackupStartTimes[0]}}}
	return sqlEv(c, ts, a, i, sqlCreate, "cloudsql.instances.create", "SqlInstancesInsertRequest", nil, body, "CREATE", nil,
		"baseline", "", nil)
}

func sqlDeleteEv(c *sdk.Ctx, ts float64, a actor, i sqlInst) sdk.Ev {
	return sqlEv(c, ts, a, i, sqlDelete, "cloudsql.instances.delete", "SqlInstancesDeleteRequest", nil, nil, "DELETE", nil,
		"baseline", "", nil)
}

// sqlUserCreateEv creates database user name on i; a MySQL user gets host % (any host).
func sqlUserCreateEv(c *sdk.Ctx, ts float64, a actor, i sqlInst, name string) sdk.Ev {
	body := map[string]any{"kind": "sql#user", "name": name, "instance": i.name, "project": i.project}
	if i.mysql() {
		body["host"] = "%"
	}
	return sqlEv(c, ts, a, i, sqlUserCreate, "cloudsql.users.create", "SqlUsersInsertRequest", nil, body, "CREATE_USER", nil,
		"baseline", "", nil)
}

func sqlUserDeleteEv(c *sdk.Ctx, ts float64, a actor, i sqlInst, name string) sdk.Ev {
	req := map[string]any{"name": name}
	if i.mysql() {
		req["host"] = "%"
	}
	return sqlEv(c, ts, a, i, sqlUserDelete, "cloudsql.users.delete", "SqlUsersDeleteRequest", req, nil, "DELETE_USER", nil,
		"baseline", "", nil)
}

// sqlBackupEv is an on-demand backup of i; the Operation names the backup run it starts.
func sqlBackupEv(c *sdk.Ctx, ts float64, a actor, i sqlInst) sdk.Ev {
	id := strconv.FormatUint(c.Stable("gcp-sql-backup", i.rn(), c.Hex(8))%9_000_000_000_000+1_000_000_000_000, 10)
	return sqlEv(c, ts, a, i, sqlBackup, "cloudsql.backupRuns.create", "SqlBackupRunsInsertRequest", nil,
		map[string]any{"description": "on-demand backup"}, "BACKUP_VOLUME",
		map[string]any{"backupContext": map[string]any{"kind": "sql#backupContext", "backupId": id}}, "baseline", "", nil)
}

// ---------------------------------------------------------------- truth

// sqlEntity names the entity a Cloud SQL users or backupRuns write changes: the entry names the instance, the
// request the user (body.name on create, name on delete) and the response the backup run (backupContext.backupId).
func sqlEntity(x call) string {
	f := x.request.GetFields()
	if x.method == sqlBackup {
		id := x.response.GetFields()["backupContext"].GetStructValue().GetFields()["backupId"].GetStringValue()
		return x.resourceName + "/backupRuns/" + id
	}
	name := f["name"].GetStringValue()
	if b := f["body"].GetStructValue(); b != nil {
		name = b.GetFields()["name"].GetStringValue()
	}
	return x.resourceName + "/users/" + name
}

// sqlPaths are the paths a Cloud SQL instance write sets, read from its REST body: the top-level fields a create
// sets (name and region name the instance) and every settings field, as settings.<field>, in name order.
func sqlPaths(x call) []string {
	b := x.request.GetFields()["body"].GetStructValue().GetFields()
	var top, set []string
	for k := range b {
		if k != "settings" && k != "name" && k != "region" {
			top = append(top, k)
		}
	}
	for k := range b["settings"].GetStructValue().GetFields() {
		set = append(set, "settings."+k)
	}
	sort.Strings(top)
	sort.Strings(set)
	return append(top, set...)
}

// ---------------------------------------------------------------- baseline

// sqlInstances are the configured instances of project, optionally only the Terraform-managed ones.
func sqlInstances(w *sdk.World, project string, managedOnly bool) []sqlInst {
	q := sdk.Query{Account: project}
	if managedOnly {
		q.Managed = sdk.Managed(true)
	}
	var out []sqlInst
	for _, r := range w.Res(sqlKind, q) {
		out = append(out, sqlInstOf(r))
	}
	return out
}

// sqlSpecs are the planned Cloud SQL sequences (gcp.cloud_sql), none without the section.
func sqlSpecs(w *sdk.World, pickProject func(*rand.Rand) string) []cadence.Spec {
	cs := w.GCP.CloudSQL
	if cs == nil {
		return nil
	}
	pick := func(r *rand.Rand, managed bool) (string, bool) {
		p := pickProject(r)
		return p, len(sqlInstances(w, p, managed)) > 0
	}
	return []cadence.Spec{
		{Kind: "cloud_sql.ephemeral", Rate: cs.Ephemeral.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: sqlEphemeral(pickProject(r))}
		}},
		{Kind: "cloud_sql.backups", Rate: cs.Backups.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			p, ok := pick(r, false)
			if !ok {
				return nil
			}
			return &cadence.Seq{Next: sqlOnDemandBackup(p)}
		}},
		{Kind: "cloud_sql.temp_user", Rate: cs.TempUser.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			p, ok := pick(r, false)
			if !ok {
				return nil
			}
			return &cadence.Seq{Next: sqlTempUser(p)}
		}},
		{Kind: "lookalikes.sql_office_network", Rate: cs.OfficeNetwork.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			p, ok := pick(r, true)
			if !ok {
				return nil // Terraform manages no instance in the project
			}
			return &cadence.Seq{Next: cadence.Lookalike("sql_office_network", sqlOfficeNetwork(p))}
		}},
	}
}

// sqlOnDemandBackup is a person taking an on-demand backup of an instance of project with gcloud.
func sqlOnDemandBackup(project string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		i := sdk.Pick(c, sqlInstances(c.World, project, false))
		return sqlBackupEv(c, ts, baselineUser(c, ts, sdk.PersonAt(c, ts)), i), 0, true
	}
}

// sqlTempUser is an engineer creating a temporary database user tmp_<hex> with gcloud and deleting it later.
func sqlTempUser(project string) cadence.Next {
	var p sdk.Person
	var i sqlInst
	var name string
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		t := c.World.GCP.CloudSQL.TempUser
		step++
		if step == 1 {
			p = sdk.PersonFor(c, ts, t.KeepSeconds.Max)
			i = sdk.Pick(c, sqlInstances(c.World, project, false))
			name = "tmp_" + c.Hex(6)
			return sqlUserCreateEv(c, ts, baselineUser(c, ts, p), i, name), cadence.Gap(c, t.KeepSeconds), false
		}
		return sqlUserDeleteEv(c, ts, baselineUser(c, ts, p), i, name), 0, true
	}
}

// sqlOfficeNetwork is the lookalike of gcp_cloudsql_open_to_world: Terraform in CI adds one of the configured
// office ranges to a managed instance's authorized networks, or removes it when it is there. The attack
// authorizes 0.0.0.0/0.
func sqlOfficeNetwork(project string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		i := sdk.Pick(c, sqlInstances(c.World, project, true))
		s := sqlStateOf(c, i)
		n := sdk.Pick(c, c.World.GCP.CloudSQL.OfficeNetworks)
		if k := slices.Index(s.nets, n.CIDR); k >= 0 {
			s.nets = slices.Delete(s.nets, k, k+1)
		} else {
			s.nets = append(s.nets, n.CIDR)
		}
		settings := map[string]any{"ipConfiguration": map[string]any{"ipv4Enabled": true, "authorizedNetworks": aclEntries(c, s)}}
		return sqlPatch(c, ts, ciActor(c, project, nil), i, settings, "baseline", "", nil), 0, true
	}
}

// sqlEphemeral is a short-lived preview instance Terraform in CI creates in project with its application user,
// and destroys gcp.cloud_sql.ephemeral.keep_hours later, the user first, as Terraform orders dependants. Each
// pipeline run starts with the Workload Identity Federation token exchange, as every CI deploy does.
func sqlEphemeral(project string) cadence.Next {
	var a actor
	var rp sdk.CIRepo
	var i sqlInst
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		e := c.World.GCP.CloudSQL.Ephemeral
		step++
		if step == 1 {
			i = sqlInst{project, "preview-" + c.Hex(6), sdk.Pick(c, c.World.GCPRegions), e.DatabaseVersion, true}
		}
		gap := cadence.Gap(c, e.GapSeconds)
		switch step {
		case 1, 5:
			rp = sdk.Pick(c, c.World.CIRepos)
			a = ciActor(c, project, &rp)
			return exchangeToken(c, ts, a, project, rp, "baseline", ""), gap, false
		case 2, 6:
			return accessToken(c, ts, federatedActor(a, wifPrincipal(c, project, rp)), deploySA(project), "baseline", ""), gap, false
		case 3:
			return sqlCreateEv(c, ts, a, i, c.World.GCP.CloudSQL.Tiers[0]), gap, false
		case 4:
			return sqlUserCreateEv(c, ts, a, i, e.User), 3600 * c.Uniform(e.KeepHours.Min, e.KeepHours.Max), false
		case 7:
			return sqlUserDeleteEv(c, ts, a, i, e.User), gap, false
		}
		return sqlDeleteEv(c, ts, a, i), 0, true
	}
}

// ---------------------------------------------------------------- scenario

// sqlScenarios are the scenarios of Cloud SQL.
func sqlScenarios() []sdk.Scenario {
	return []sdk.Scenario{
		{Name: "gcp_cloudsql_open_to_world", Source: Kind, Summary: "A person adds 0.0.0.0/0 to the authorized networks of a prod Cloud SQL instance (cloudsql.instances.update with settings.ipConfiguration), from the console or gcloud, outside change control: the database's public IP accepts connections from anywhere. When the instance is Terraform-managed, the change is also unplanned.", Detections: []string{"gcp_cloudsql_open_world"}, Attack: "T1562.007", GenAt: scSQLOpenToWorld, Class: sdk.ClassMisconfiguration},
	}
}

// scSQLOpenToWorld: a person patches a prod instance so its public IP accepts connections from any address: the
// instance's authorized networks as they are, plus 0.0.0.0/0. A Terraform-managed instance is preferred, so the
// change is also unplanned drift; with no prod instance configured the scenario plants nothing. The state is left
// as it was: the incident's place in the window is not the baseline's.
func scSQLOpenToWorld(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	if c.World.GCP.CloudSQL == nil {
		return nil
	}
	insts := sqlInstances(c.World, prod(c), true)
	if len(insts) == 0 {
		insts = sqlInstances(c.World, prod(c), false)
	}
	if len(insts) == 0 {
		return nil
	}
	i := sdk.Pick(c, insts)
	console := c.Float() < c.World.GCP.CloudSQL.OpenToWorld.Console
	a := userActor(c, sdk.PickPresent(c, c.World.ActivePeople, ts), console)
	dets := []string{"gcp_cloudsql_open_world"}
	if i.managed {
		dets = append(dets, "unplanned_change_managed_resource")
	}
	nets := aclEntries(c, sqlStateOf(c, i), map[string]any{"kind": sqlAclKind, "value": sqlAnywhere})
	settings := map[string]any{"ipConfiguration": map[string]any{"ipv4Enabled": true, "authorizedNetworks": nets}}
	return []sdk.Ev{sqlPatch(c, ts, a, i, settings, "gcp_cloudsql_open_to_world", inc, dets)}
}

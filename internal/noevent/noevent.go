// Package noevent generates ground truth for real changes that leave no audit record.
//
// Many changes never produce an event a SIEM could see. A detector or attribution scorer cannot be blamed for missing
// them, but a fair score must still say they happened. Each change here becomes a label with event_id null,
// scenario no_event and a no_event object; there is no event, so nothing is written to the output.
//
// Every statement about what a platform does or does not log is a claim about the real world. Each template
// below cites the public documentation it rests on, and the docs/scoring.md table "Changes with no event" repeats the
// citations. A template without a citation must not be added.
//
// Citations (all retrieved 2026-11-14):
//
//	[ct-data]    AWS CloudTrail, "Logging data events":
//	             https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html
//	             "By default, trails and event data stores do not log data events." S3 object-level API activity
//	             such as GetObject, DeleteObject and PutObject is a data event.
//	[s3-ct]      Amazon S3, "Logging Amazon S3 API calls using AWS CloudTrail":
//	             https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging.html
//	             Event history holds management events only; S3 server access logs cover object-level operations.
//	[gcp-audit]  Google Cloud, "Cloud Audit Logs overview": https://docs.cloud.google.com/logging/docs/audit
//	             "Except for BigQuery, Data Access audit logs are disabled by default."
//	[gcs-audit]  Cloud Storage audit logging: https://docs.cloud.google.com/storage/docs/audit-logging
//	             Data Access audit logs "are disabled by default and aren't written unless explicitly enabled";
//	             reading and creating objects are DATA_READ and DATA_WRITE.
//	[k8s-audit]  Kubernetes, "Auditing": https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/
//	             Audit events are generated in the kube-apiserver and written according to an audit policy: "If the
//	             flag is omitted, no events are logged."
//	[k8s-hpa]    Kubernetes, "Horizontal Pod Autoscaling":
//	             https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/
//	             The controller sets replicas through the workload's scale subresource, a Kubernetes API call.
//	[eks-logs]   Amazon EKS, "Send control plane logs to CloudWatch Logs":
//	             https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html
//	             "By default, cluster control plane logs aren't sent to CloudWatch Logs." The audit log type is one
//	             of the optional types.
//	[eks-ct]     Amazon EKS, "Log API calls as AWS CloudTrail events":
//	             https://docs.aws.amazon.com/eks/latest/userguide/logging-using-cloudtrail.html
//	             CloudTrail captures the API calls of the Amazon EKS API, not Kubernetes API calls. That the
//	             Kubernetes API is therefore absent from CloudTrail is an inference from [eks-logs] and [eks-ct]:
//	             no page states it for scaling in particular.
//	[ct-record]  AWS CloudTrail, "CloudTrail record contents":
//	             https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
//	             eventType AwsApiCall means "An API was called". CloudTrail records API calls; a package installed
//	             from a shell on the instance is not one. (A command sent through Systems Manager is an API call and
//	             is logged: in_guest models direct changes, such as over SSH.)
//	[gcp-admin]  [gcp-audit] again: Admin Activity logs cover "user-driven API calls or other actions that modify
//	             the configuration or metadata of resources"; a change inside a VM is neither.
//	[ct-stop]    AWS CloudTrail API reference, StopLogging:
//	             https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html
//	             "Suspends the recording of AWS API calls and log file delivery for the specified trail."
//	[ct-history] AWS CloudTrail, "Log Amazon EC2 Auto Scaling API calls..." and [s3-ct]: Event history is "a
//	             record of the past 90 days of recorded management events", independent of any trail.
//	[gcp-sink]   Google Cloud, "Configure and manage sinks":
//	             https://docs.cloud.google.com/logging/docs/export/configure_export_v2
//	             Exclusion filters are "log entries that you don't want your sink to route."
//	[iam-upd]    IAM API reference, UpdateAccessKey:
//	             https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccessKey.html
//	             Changes a key's status between Active and Inactive, for example to disable a key during rotation.
//	[iam-keys]   IAM User Guide, "Manage access keys for IAM users":
//	             https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html
//	             An inactive or deleted key can no longer sign requests.
//	[dead-keys]  Our own capture (docs/decisions.md, "A rejected key leaves no CloudTrail record"): calls signed with
//	             a deactivated, a deleted and a never-issued access key were all rejected, and the trail recorded
//	             none of them, while the UpdateAccessKey and DeleteAccessKey calls around them were recorded. AWS
//	             does not state this on any page we found, so the claim rests on the capture.
package noevent

import (
	"math"
	"sort"
	"strconv"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Stream is the RNG stream NoEvent generation draws from, so the main stream (and therefore every emitted event)
// is identical with and without --no-events.
const Stream uint64 = 0x4e6f4576656e7421 // "NoEvent!"

// Source ids a change would have been recorded under. They equal aws.Kind, gcp.Kind and a Kubernetes API server
// audit log; noevent_test.go checks the first two against the sources, which this package must not import.
const (
	awsKind = "aws.cloudtrail"
	gcpKind = "gcp.audit"
	k8sKind = "kubernetes.audit"
)

// cluster and namespace are synthetic. The workloads are named after the fictional company's services.
const (
	cluster   = "example-prod"
	namespace = "prod"
)

var workloads = []string{"orders-api", "thumbnailer", "platform-api"}

// template builds the label of one change at ts.
type template struct {
	reason string
	build  func(c *core.Ctx, ts float64) core.Label
}

// person picks someone who has not left the company at ts (see core.PickPresent).
func person(c *core.Ctx, ts float64) (core.Attribution, string) {
	p := core.PickPresent(c, c.World.ActivePeople, ts)
	return core.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}, p.Email()
}

func pick(c *core.Ctx, kind string) world.Resource {
	return core.Pick(c, c.World.Res(kind, world.Query{}))
}

func awsS3(write bool, change, via string) func(*core.Ctx, float64) core.Label {
	return func(c *core.Ctx, ts float64) core.Label {
		attr, email := person(c, ts)
		b := pick(c, "aws_s3_bucket")
		key := core.Pick(c, []string{"exports/report.csv", "uploads/avatar.png", "backups/db.dump"})
		return core.NewNoEventLabel(awsKind, ts, core.NoEvent{Reason: core.ReasonNotLoggedByDefault, Change: change,
			Resource: b.ARN + "/" + key, Actor: email, WouldBeVisibleVia: via},
			core.LabelOpts{Write: write, Attribution: attr, Managed: b.Managed, Console: false})
	}
}

func gcsObject(write bool, change, via string) func(*core.Ctx, float64) core.Label {
	return func(c *core.Ctx, ts float64) core.Label {
		attr, email := person(c, ts)
		b := pick(c, "google_storage_bucket")
		key := core.Pick(c, []string{"exports/report.csv", "media/banner.png"})
		return core.NewNoEventLabel(gcpKind, ts, core.NoEvent{Reason: core.ReasonNotLoggedByDefault, Change: change,
			Resource: b.ARN + "/objects/" + key, Actor: email, WouldBeVisibleVia: via},
			core.LabelOpts{Write: write, Attribution: attr, Managed: b.Managed})
	}
}

func k8sScale(c *core.Ctx, ts float64) core.Label {
	from := c.Range(2, 6)
	to := from + c.Range(2, 8)
	if c.Intn(2) == 0 {
		to = max(1, from-c.Range(1, 2))
	}
	return core.NewNoEventLabel(k8sKind, ts, core.NoEvent{Reason: core.ReasonNotCloudAudited,
		Change:            "Deployment replicas changed by the horizontal pod autoscaler from " + strconv.Itoa(from) + " to " + strconv.Itoa(to),
		Resource:          deployment(c),
		Actor:             "horizontal-pod-autoscaler",
		WouldBeVisibleVia: "Kubernetes API server audit log (on EKS: enable the audit control plane log type)"},
		core.LabelOpts{Write: true, Attribution: core.Attribution{Kind: "service", Value: "horizontal-pod-autoscaler", Confidence: "high"}})
}

func k8sKubectlScale(c *core.Ctx, ts float64) core.Label {
	attr, email := person(c, ts)
	return core.NewNoEventLabel(k8sKind, ts, core.NoEvent{Reason: core.ReasonNotCloudAudited,
		Change: "kubectl scale set Deployment replicas to " + strconv.Itoa(c.Range(0, 10)), Resource: deployment(c), Actor: email,
		WouldBeVisibleVia: "Kubernetes API server audit log (on EKS: enable the audit control plane log type)"},
		core.LabelOpts{Write: true, Attribution: attr, Console: false})
}

func deployment(c *core.Ctx) string {
	return "cluster/" + cluster + "/namespaces/" + namespace + "/deployments/" + core.Pick(c, workloads)
}

func inGuest(c *core.Ctx, ts float64) core.Label {
	attr, email := person(c, ts)
	changes := []string{"Installed a package with the OS package manager over SSH", "Edited a file under /etc over SSH", "Added a cron job over SSH"}
	via := "host audit logs (for example auditd) or an endpoint agent on the instance; the cloud control plane never sees it"
	if c.Intn(2) == 0 {
		i := pick(c, "aws_instance")
		return core.NewNoEventLabel(awsKind, ts, core.NoEvent{Reason: core.ReasonInGuest, Change: core.Pick(c, changes), Resource: i.ARN,
			Actor: email, WouldBeVisibleVia: via}, core.LabelOpts{Write: true, Attribution: attr, Managed: i.Managed})
	}
	i := pick(c, "google_compute_instance")
	return core.NewNoEventLabel(gcpKind, ts, core.NoEvent{Reason: core.ReasonInGuest, Change: core.Pick(c, changes), Resource: i.ARN,
		Actor: email, WouldBeVisibleVia: via}, core.LabelOpts{Write: true, Attribution: attr, Managed: i.Managed})
}

// deliveryGapAWS is a management change made while the organisation trail was stopped. The event existed (Event
// history keeps it for 90 days) but never reached the trail's bucket or a SIEM reading it. It is generated apart
// from the event stream, so it can never also be late or duplicated: those flags are set only on emitted events.
func deliveryGapAWS(c *core.Ctx, ts float64) core.Label {
	attr, email := person(c, ts)
	sg := pick(c, "aws_security_group")
	return core.NewNoEventLabel(awsKind, ts, core.NoEvent{Reason: core.ReasonDeliveryGap,
		Change:            "AuthorizeSecurityGroupIngress while the trail org-trail was stopped (StopLogging)",
		Resource:          sg.ARN,
		Actor:             email,
		WouldBeVisibleVia: "CloudTrail Event history (management events, 90 days); never delivered to the trail's S3 bucket or a SIEM reading it"},
		core.LabelOpts{Write: true, Attribution: attr, Managed: sg.Managed, Console: false})
}

// deliveryGapGCP is a change whose audit entry a log sink's exclusion filter kept from the SIEM destination.
func deliveryGapGCP(c *core.Ctx, ts float64) core.Label {
	attr, email := person(c, ts)
	fw := pick(c, "google_compute_firewall")
	return core.NewNoEventLabel(gcpKind, ts, core.NoEvent{Reason: core.ReasonDeliveryGap,
		Change:            "Firewall rule patched while the siem-export sink's exclusion filter matched Compute Admin Activity entries",
		Resource:          fw.ARN,
		Actor:             email,
		WouldBeVisibleVia: "Cloud Logging itself (Admin Activity audit logs are always written); not routed to the SIEM sink destination"},
		core.LabelOpts{Write: true, Attribution: attr, Managed: fw.Managed, Console: false})
}

// authRejectedAWS is a call signed with a dead access key: one deactivated with UpdateAccessKey, deleted with
// DeleteAccessKey, or never issued. AWS rejects it at authentication, so nothing changes (write is false) and the
// trail records nothing [dead-keys]. The key's holder is the actor; the resource is the IAM user the key belonged to.
func authRejectedAWS(c *core.Ctx, ts float64) core.Label {
	attr, email := person(c, ts)
	resource := pick(c, "aws_s3_bucket").ARN
	if len(c.World.IamUsers) > 0 {
		resource = "arn:aws:iam::" + c.World.AWSProd + ":user/" + core.Pick(c, c.World.IamUsers).Name
	}
	change := core.Pick(c, []string{"deactivated (UpdateAccessKey status Inactive)", "deleted (DeleteAccessKey)", "never issued"})
	return core.NewNoEventLabel(awsKind, ts, core.NoEvent{Reason: core.ReasonAuthRejected,
		Change:            "API call signed with an access key that was " + change + ", rejected at authentication",
		Resource:          resource,
		Actor:             email,
		WouldBeVisibleVia: "nothing in CloudTrail: only the caller sees the error, so client-side logs of the tool that used the key"},
		core.LabelOpts{Write: false, Attribution: attr})
}

var templates = []template{
	{core.ReasonNotLoggedByDefault, awsS3(true, "S3 PutObject (a data event: trails log management events only by default)",
		"CloudTrail S3 data events (resources.type AWS::S3::Object) enabled on a trail; or S3 server access logs")},
	{core.ReasonNotLoggedByDefault, awsS3(false, "S3 GetObject (a data event: trails log management events only by default)",
		"CloudTrail S3 data events (resources.type AWS::S3::Object) enabled on a trail; or S3 server access logs")},
	{core.ReasonNotLoggedByDefault, gcsObject(false, "Cloud Storage object read (DATA_READ)",
		"Cloud Audit Logs Data Access logs for Cloud Storage (disabled by default; DATA_READ)")},
	{core.ReasonNotLoggedByDefault, gcsObject(true, "Cloud Storage object create (DATA_WRITE)",
		"Cloud Audit Logs Data Access logs for Cloud Storage (disabled by default; DATA_WRITE)")},
	{core.ReasonNotCloudAudited, k8sScale},
	{core.ReasonNotCloudAudited, k8sKubectlScale},
	{core.ReasonInGuest, inGuest},
	{core.ReasonDeliveryGap, deliveryGapAWS},
	{core.ReasonDeliveryGap, deliveryGapGCP},
	{core.ReasonAuthRejected, authRejectedAWS},
}

// Events returns n NoEvent changes at uniformly random times in [start, end), sorted by time. Each Ev has
// NoEvent set and no Record: the engine writes its label only. Reasons are drawn evenly, then a template of that
// reason. c should be a derived context (Ctx.Derive(Stream)) so the main RNG stream is untouched.
func Events(c *core.Ctx, n int, start, end float64) []core.Ev {
	byReason := map[string][]template{}
	for _, t := range templates {
		byReason[t.reason] = append(byReason[t.reason], t)
	}
	out := make([]core.Ev, 0, n)
	for i := 0; i < n; i++ {
		ts := start + c.Float()*math.Max(end-start, 1e-3)
		reason := core.Pick(c, drawnReasons)
		l := core.Pick(c, byReason[reason]).build(c, ts)
		out = append(out, core.Ev{TS: ts, Source: l.Source, Label: l, NoEvent: true})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS < out[j].TS })
	return out
}

// drawnReasons are the reasons --no-events draws from: every reason but auth_rejected. Dead-key uses come from the
// credential plan (the source renders them with the real user and key), so they are never drawn at random, and
// --no-events output is the same as before the reason existed.
var drawnReasons = []string{core.ReasonNotLoggedByDefault, core.ReasonNotCloudAudited, core.ReasonInGuest, core.ReasonDeliveryGap}

// Count is how many NoEvent changes a rate asks for: rate per emitted event, rounded.
func Count(rate float64, events int) int {
	if rate <= 0 || events <= 0 {
		return 0
	}
	return int(math.Round(rate * float64(events)))
}

// Doc is one row of the docs/scoring.md table "Changes with no event", generated from this package.
type Doc struct {
	Reason   string
	Meaning  string
	Modelled string
	Sources  []string // public documentation URLs behind the claim
}

// Docs lists every reason in documentation order. TestDocsCoverEveryReason keeps it in step with the templates.
var Docs = []Doc{
	{core.ReasonNotLoggedByDefault, "The platform records this class of operation only when someone turns the logging on.",
		"S3 GetObject and PutObject (CloudTrail data events); Cloud Storage object reads and creates (GCP Data Access logs). BigQuery is not modelled: its Data Access logs are on by default.",
		[]string{"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html", "https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging.html", "https://docs.cloud.google.com/logging/docs/audit", "https://docs.cloud.google.com/storage/docs/audit-logging"}},
	{core.ReasonNotCloudAudited, "The change is a Kubernetes API call, which the cloud audit log does not carry. Only the Kubernetes API server audit log has it, and that log is opt-in (on EKS, a control plane log type that is off by default).",
		"Horizontal pod autoscaler and `kubectl scale` replica changes. That CloudTrail lacks them is an inference from the EKS pages (CloudTrail captures EKS API calls); no page says it for scaling.",
		[]string{"https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/", "https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/", "https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html", "https://docs.aws.amazon.com/eks/latest/userguide/logging-using-cloudtrail.html"}},
	{core.ReasonInGuest, "The change happens inside an instance, not through a cloud API, so the control plane has no record.",
		"A package installed, a file edited or a cron job added over SSH. A command sent through Systems Manager is an API call and is logged, so it is not modelled here.",
		[]string{"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html", "https://docs.cloud.google.com/logging/docs/audit"}},
	{core.ReasonDeliveryGap, "The platform generated the event, but it never reached the consumer. Generated apart from the event stream, so a gap is never also a late or duplicate delivery.",
		"A CloudTrail trail stopped with StopLogging (Event history still holds the event for 90 days); a Cloud Logging sink exclusion filter that keeps entries from the SIEM destination.",
		[]string{"https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html", "https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging.html", "https://docs.cloud.google.com/logging/docs/export/configure_export_v2"}},
	{core.ReasonAuthRejected, "The call never got past authentication: it was signed with an access key that is inactive, deleted or was never issued, so nothing changed and CloudTrail recorded nothing. AWS documents the key states, not the missing record; that rests on our own capture (docs/decisions.md, \"A rejected key leaves no CloudTrail record\").",
		"An AWS API call signed with a key deactivated by UpdateAccessKey, deleted by DeleteAccessKey, or never issued, in every run: a baseline script that moved to a rotated key late (`noise: stale_access_key_caller`), and the stolen key's tries in `revoked_key_used` (labelled with the incident id). The change text names the error the caller got: InvalidClientTokenId (STS, IAM), InvalidAccessKeyId (S3) or AuthFailure (EC2). A GetSessionToken session the key minted earlier keeps working for STS, S3 and EC2 calls; those are recorded and are not this reason.",
		[]string{"https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccessKey.html", "https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteAccessKey.html", "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html"}},
}

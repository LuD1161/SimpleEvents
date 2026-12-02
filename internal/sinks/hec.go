package sinks

import (
	"bytes"
	"strings"
)

// Splunk sourcetypes for the HEC envelope. Splunk add-ons key their field extractions and CIM mappings on the
// sourcetype, so an event sent without the one its add-on expects lands unparsed. Every value below is the one
// the official Splunk-supported add-on documents for that log; a source whose add-on documents none gets no
// sourcetype field, and the HEC token's default applies. The exact quotes are in docs/decisions.md.
const (
	// https://splunk.github.io/splunk-add-on-for-amazon-web-services/DataTypes/
	// "aws:cloudtrail: Represents AWS API call history from the AWS CloudTrail service."
	SourcetypeAWS = "aws:cloudtrail"
	// https://splunk.github.io/splunk-add-on-for-okta-identity-cloud/Sourcetypes
	// "OktaIM2:log: System log events coming from Okta Rest API endpoints."
	SourcetypeOkta = "OktaIM2:log"
	// https://splunk.github.io/splunk-add-on-for-github-audit-log-monitoring/CongfigureGitHubCloud
	// "Data will be collected in github:cloud:audit source type." (the add-on's audit input), and for audit log
	// streaming to HEC, https://splunk.github.io/splunk-add-on-for-github-audit-log-monitoring/print_page:
	// "Make the sourcetype github:cloud:audit."
	SourcetypeGitHub = "github:cloud:audit"
	// https://splunk.github.io/splunk-add-on-for-google-cloud-platform/Sourcetypes lists one sourcetype per
	// Cloud Audit Logs type: google:gcp:pubsub:audit:admin_activity, :data_access, :system_event and
	// :policy_denied. The record's logName (cloudaudit.googleapis.com%2F<type>) picks one.
	sourcetypeGCPPrefix = "google:gcp:pubsub:audit:"
	// https://splunk.github.io/splunk-add-on-for-google-workspace/Sourcetypes lists gws:reports:<application>
	// ("Login events based on application name.", and so on) for the applications in gwsApps.
	sourcetypeWorkspacePrefix = "gws:reports:"
)

// Source kinds the HEC sourcetypes are keyed by: the Kind() of each source.
const (
	KindGitHub    = "github.audit"
	KindWorkspace = "google.workspace"
)

// gcpAuditTypes maps the Cloud Audit Logs type in a logName to the add-on's sourcetype suffix.
var gcpAuditTypes = map[string]string{
	"activity":     "admin_activity",
	"data_access":  "data_access",
	"system_event": "system_event",
	"policy":       "policy_denied",
}

// gwsApps are the Reports API applications the Google Workspace add-on has a gws:reports:<app> sourcetype for.
var gwsApps = map[string]bool{
	"admin": true, "calendar": true, "context_aware_access": true, "drive": true, "gcp": true,
	"groups_enterprise": true, "login": true, "token": true, "rules": true, "saml": true, "chat": true,
	"meet": true, "ldap": true, "mobile": true, "chrome": true,
}

// hecSourcetype is the documented sourcetype of a record of source kind src ("" when no add-on documents one).
// logName is the GCP log (Ev.Log); line is the record, which holds the Workspace application name.
func hecSourcetype(src, logName string, line []byte) string {
	switch src {
	case KindAWS:
		return SourcetypeAWS
	case KindOkta:
		return SourcetypeOkta
	case KindGitHub:
		return SourcetypeGitHub
	case KindGCP:
		_, typ, _ := strings.Cut(logName, "cloudaudit.googleapis.com%2F")
		if s, ok := gcpAuditTypes[typ]; ok {
			return sourcetypeGCPPrefix + s
		}
	case KindWorkspace:
		if app := jsonString(line, `"applicationName":`); gwsApps[app] {
			return sourcetypeWorkspacePrefix + app
		}
	}
	return ""
}

// inferSource recognises a record's source from its own fields, for replay, which has no event metadata. It
// returns the source kind and, for GCP, the logName. A line it does not recognise (a poison line, another log)
// returns "".
func inferSource(line []byte) (src, logName string) {
	switch {
	case bytes.Contains(line, []byte(`"eventSource":`)) && bytes.Contains(line, []byte(`"eventName":`)):
		return KindAWS, "" // a CloudTrail record, also inside an EventBridge envelope
	case bytes.Contains(line, []byte(`"protoPayload":`)) && bytes.Contains(line, []byte(`"logName":`)):
		return KindGCP, jsonString(line, `"logName":`)
	case bytes.Contains(line, []byte(`"admin#reports#activity"`)):
		return KindWorkspace, ""
	case bytes.Contains(line, []byte(`"displayMessage":`)) && bytes.Contains(line, []byte(`"eventType":`)):
		return KindOkta, ""
	case bytes.Contains(line, []byte(`"_document_id":`)) && bytes.Contains(line, []byte(`"action":`)):
		return KindGitHub, ""
	}
	return "", ""
}

// jsonString returns the string value after the first occurrence of key (`"name":`) in a compact JSON line, or
// "" when there is none or it is not a plain string. Records are compact (no space after the colon), as the
// encoder writes them.
func jsonString(line []byte, key string) string {
	i := bytes.Index(line, []byte(key))
	if i < 0 {
		return ""
	}
	rest := bytes.TrimLeft(line[i+len(key):], " ")
	if len(rest) == 0 || rest[0] != '"' {
		return ""
	}
	end := bytes.IndexAny(rest[1:], `"\`)
	if end < 0 || rest[1+end] != '"' {
		return ""
	}
	return string(rest[1 : 1+end])
}

package gcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	logpb "cloud.google.com/go/logging/apiv2/loggingpb"
	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	"github.com/LuD1161/SimpleEvents/sources/gcp/conformance"
	"google.golang.org/protobuf/encoding/protojson"
)

const ts0 = 1793491200.0

// TestProtoJSONRoundTrip keeps every record decodable by Google's own types: baseline and every scenario,
// after a Retime like the engine does when incidents are squeezed into a window, each record must marshal to
// protojson and decode back into loggingpb.LogEntry. Found the Retime timestamp bug: protoTS stored the
// protojson bytes (a JSON string literal, quotes included) as a Go string, so the quotes came back doubled.
func TestProtoJSONRoundTrip(t *testing.T) {
	c := sdktest.Ctx(4)
	var s sdk.Source = source{}
	evs := []sdk.Ev{s.Baseline(c, ts0)}
	for _, sc := range s.Scenarios() {
		evs = append(evs, sdk.GenerateIncident(c, sc, ts0, sc.Name+"-1")...)
	}
	for i := range evs {
		source{}.Retime(&evs[i], ts0+123.456, 123.456)
	}
	for _, e := range evs {
		b, err := json.Marshal(e.Record)
		if err != nil {
			t.Fatal(err)
		}
		var le logpb.LogEntry
		if err := protojson.Unmarshal(b, &le); err != nil {
			t.Fatalf("%s: record does not decode into loggingpb.LogEntry: %v\n%s", e.Label.Scenario, err, b)
		}
		if got := le.Timestamp.AsTime().Format(time.RFC3339Nano); got == "" || strings.Contains(got, `"`) {
			t.Fatalf("%s: timestamp %q", e.Label.Scenario, got)
		}
	}
}

func TestSourceContract(t *testing.T) {
	var s sdk.Source = source{}
	sdktest.AssertSourcePlain(t, s)
	c := sdktest.Ctx(1)
	b := s.Baseline(c, ts0)
	for i := 1; i < 100 && *b.Label.Write; i++ { // a deploy may be due at ts0; the contract is about reads
		b = s.Baseline(c, ts0+float64(i))
	}
	if b.Source != Kind || b.Label.Scenario != "baseline" || b.Label.Write != nil && *b.Label.Write {
		t.Fatalf("baseline: %+v", b.Label)
	}
	rec := b.Record.(map[string]any)
	if rec["logName"] != "projects/"+prod(c)+"/logs/cloudaudit.googleapis.com%2Fdata_access" {
		t.Fatalf("baseline logName %v", rec["logName"])
	}
	s.Retime(&b, ts0+60, 60)
	rec = b.Record.(map[string]any)
	if rec["timestamp"] != protoTS(ts0+60) {
		t.Fatalf("timestamp after retime: %v", rec["timestamp"])
	}
	if rec["receiveTimestamp"].(string) == protoTS(ts0+60) {
		t.Fatal("receiveTimestamp must keep its own delivery latency, not equal the event time")
	}
}

// TestProtoJSONFieldNames closes the GCP part of: every JSON name in the record is what protojson
// produces from Google's own types, asserted here explicitly, so a hand-written name cannot creep in.
func TestProtoJSONFieldNames(t *testing.T) {
	c := sdktest.Ctx(3)
	var s sdk.Source = source{}
	sc, _ := sdk.ScenarioByName("gcs_bucket_made_public")
	evs := sdk.GenerateIncident(c, sc, ts0, "gcs_bucket_made_public-1")
	if len(evs) != 1 {
		t.Fatal("bucket public must be one event")
	}
	raw, err := json.Marshal(evs[0].Record)
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"protoPayload", "insertId", "resource", "timestamp", "severity", "logName",
		"receiveTimestamp"} {
		if _, ok := rec[k]; !ok {
			t.Errorf("LogEntry field %q missing; protojson on loggingpb.LogEntry must name it", k)
		}
	}
	if got := rec["severity"]; got != "NOTICE" {
		t.Errorf("severity %v", got)
	}
	labels := rec["resource"].(map[string]any)["labels"].(map[string]any)
	if labels["project_id"] != prod(c) {
		t.Errorf("resource.labels.project_id %v", labels["project_id"])
	}
	p := rec["protoPayload"].(map[string]any)
	if p["@type"] != "type.googleapis.com/google.cloud.audit.AuditLog" {
		t.Errorf("@type %v", p["@type"])
	}
	for _, k := range []string{"status", "authenticationInfo", "requestMetadata", "serviceName", "methodName",
		"authorizationInfo", "resourceName"} {
		if _, ok := p[k]; !ok {
			t.Errorf("AuditLog field %q missing", k)
		}
	}
	auth := p["authenticationInfo"].(map[string]any)
	if auth["principalEmail"] == "" {
		t.Error("authenticationInfo.principalEmail missing")
	}
	rm := p["requestMetadata"].(map[string]any)
	for _, k := range []string{"callerIp", "callerSuppliedUserAgent", "requestAttributes", "destinationAttributes"} {
		if _, ok := rm[k]; !ok {
			t.Errorf("RequestMetadata field %q missing", k)
		}
	}
	if _, ok := rm["requestAttributes"].(map[string]any)["time"]; !ok {
		t.Error("requestAttributes.time missing")
	}
	sd := p["serviceData"].(map[string]any)
	if sd["@type"] != "type.googleapis.com/google.iam.v1.logging.AuditData" {
		t.Errorf("serviceData @type %v", sd["@type"])
	}
	bd := sd["policyDelta"].(map[string]any)["bindingDeltas"].([]any)[0].(map[string]any)
	for _, k := range []string{"action", "role", "member"} {
		if _, ok := bd[k]; !ok {
			t.Errorf("bindingDelta field %q missing", k)
		}
	}
	if bd["member"] != "allUsers" || bd["action"] != "ADD" {
		t.Errorf("bindingDelta %+v", bd)
	}

	// Denied reads keep the PERMISSION_DENIED status shape.
	denied := false
	for i := 0; i < 200 && !denied; i++ {
		e := s.Baseline(c, ts0+float64(i))
		pp := e.Record.(map[string]any)["protoPayload"].(json.RawMessage)
		var pl map[string]any
		if json.Unmarshal(pp, &pl) != nil {
			t.Fatal("protoPayload must be valid JSON")
		}
		if st, ok := pl["status"].(map[string]any); ok && st["code"] == float64(7) {
			denied = true
			if st["message"] != "PERMISSION_DENIED" || e.Record.(map[string]any)["severity"] != "ERROR" {
				t.Errorf("denied status %+v severity %v", st, e.Record.(map[string]any)["severity"])
			}
		}
	}
	if !denied {
		t.Fatal("no denied read in 200 baseline events at 2%")
	}
}

func TestScenarios(t *testing.T) {
	names := map[string]bool{}
	for _, sc := range sdk.Scenarios() {
		names[sc.Name] = true
	}
	for _, want := range []string{"gcp_ci_terraform_apply", "gcs_bucket_made_public",
		"gcp_service_account_key_created", "gcp_firewall_open_to_world", "gcp_logging_sink_deleted",
		"gcp_platform_remediation"} {
		if !names[want] {
			t.Errorf("scenario %s not registered", want)
		}
	}
	c := sdktest.Ctx(2)
	for _, tc := range []struct {
		name       string
		detections []string
	}{
		{"gcs_bucket_made_public", []string{"gcs_bucket_public"}},
		{"gcp_service_account_key_created", []string{"gcp_sa_key_created"}},
		{"gcp_firewall_open_to_world", []string{"gcp_firewall_open_world"}},
		{"gcp_logging_sink_deleted", []string{"gcp_logging_sink_deleted"}},
		{"gcp_platform_remediation", nil},
	} {
		sc, ok := sdk.ScenarioByName(tc.name)
		if !ok {
			t.Fatalf("%s missing", tc.name)
		}
		for i := 1; i <= 4; i++ {
			evs := sdk.GenerateIncident(c, sc, ts0, sc.Name+"-"+string(rune('0'+i)))
			if len(evs) == 0 {
				t.Fatalf("%s produced nothing", sc.Name)
			}
			for j, e := range evs {
				if j > 0 && e.TS < evs[0].TS {
					t.Fatalf("%s: first event must be the earliest", sc.Name)
				}
				l := e.Label
				if l.Scenario != sc.Name || *l.Incident != sc.Name+"-"+string(rune('0'+i)) || !*l.Write {
					t.Fatalf("%s label: %+v", sc.Name, l)
				}
				// gcs_bucket_made_public adds unplanned_change_managed_resource on managed buckets (both paths
				// are covered by TestBucketPublicAddsUnplannedWhenManaged).
				want := tc.detections
				if sc.Name == "gcs_bucket_made_public" && len(l.Detections) == 2 {
					want = append(append([]string{}, tc.detections...), "unplanned_change_managed_resource")
				}
				if strings.Join(l.Detections, ",") != strings.Join(want, ",") {
					t.Fatalf("%s detections %v, want %v", sc.Name, l.Detections, want)
				}
				if sc.Name == "gcp_platform_remediation" && !l.ActorIsPlatform {
					t.Fatal("platform remediation must be actor_is_platform")
				}
			}
		}
	}
}

func TestBucketPublicAddsUnplannedWhenManaged(t *testing.T) {
	// The world has both managed and unmanaged prod buckets; over a few incidents both label paths appear.
	c := sdktest.Ctx(9)
	sc, _ := sdk.ScenarioByName("gcs_bucket_made_public")
	sawUnmanaged, sawManaged := false, false
	for i := 0; i < 20 && (!sawUnmanaged || !sawManaged); i++ {
		for _, e := range sdk.GenerateIncident(c, sc, ts0, "gcs_bucket_made_public-x") {
			if len(e.Label.Detections) == 2 {
				sawManaged = true
			} else {
				sawUnmanaged = true
			}
		}
	}
	if !sawUnmanaged || !sawManaged {
		t.Fatalf("managed=%v unmanaged=%v: both bucket kinds must appear", sawManaged, sawUnmanaged)
	}
}

func TestDeterministic(t *testing.T) {
	var s sdk.Source = source{}
	a := s.Baseline(sdktest.Ctx(5), ts0)
	b := s.Baseline(sdktest.Ctx(5), ts0)
	ra, _ := json.Marshal(a.Record)
	rb, _ := json.Marshal(b.Record)
	if string(ra) != string(rb) {
		t.Fatal("same seed must give the same record")
	}
}

// TestPayloadCompact closes the protojson detrand hole: protobuf-go deliberately inserts random whitespace
// seeded per binary, so raw protojson bytes can differ across builds. Every protojson-derived byte in a
// record must equal its compacted form.
func TestPayloadCompact(t *testing.T) {
	c := sdktest.Ctx(4)
	var s sdk.Source = source{}
	check := func(e sdk.Ev) {
		rec := e.Record.(map[string]any)
		raw := rec["protoPayload"].(json.RawMessage)
		var buf bytes.Buffer
		if err := json.Compact(&buf, raw); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, buf.Bytes()) {
			t.Fatalf("protoPayload is not compact: %s", raw)
		}
		for _, k := range []string{"timestamp", "receiveTimestamp"} {
			if s := rec[k].(string); strings.ContainsAny(s, " \t\n") {
				t.Fatalf("%s contains whitespace: %q", k, s)
			}
		}
	}
	for i := 0; i < 20; i++ {
		check(s.Baseline(c, ts0+float64(i)))
	}
	for _, sc := range s.Scenarios() {
		for _, e := range sdk.GenerateIncident(c, sc, ts0, sc.Name+"-1") {
			check(e)
		}
	}
}

// TestSpecConformance runs the strict check in sources/gcp/conformance (Google's LogEntry protobuf through protojson,
// unknown fields rejected, AuditLog registered so protoPayload is checked too) over many baseline records and
// every scenario, after a Retime as the engine does.
func TestSpecConformance(t *testing.T) {
	c := sdktest.Ctx(11)
	var evs []sdk.Ev
	for i := 0; i < 300; i++ {
		evs = append(evs, source{}.Baseline(c, ts0+float64(i)))
	}
	for _, sc := range (source{}).Scenarios() {
		evs = append(evs, sdk.GenerateIncident(c, sc, ts0, sc.Name+"-1")...)
	}
	for i := range evs {
		source{}.Retime(&evs[i], ts0+1000+float64(i), 1000)
	}
	for _, e := range evs {
		b, err := json.Marshal(e.Record)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range conformance.GCP(b) {
			t.Errorf("%s: %s\n%s", v.Check, v.Detail, b)
		}
	}
}

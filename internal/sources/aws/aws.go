// Package aws is the AWS CloudTrail management-event source: actors, baseline traffic, scenarios and the output
// formats (raw CloudTrail records, EventBridge envelopes and LookupEvents items).
//
// The record shape follows the CloudTrail record contents (eventVersion 1.10, as in recent real records). Global
// services (IAM, STS global, CloudFront) are recorded in us-east-1, as in AWS. AWS publishes no Go type for the
// record, so records are plain maps; internal/sources/aws tests check them against the shapes in corpus/.
package aws

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Kind is the event source id carried in records and labels.
const Kind = "aws.cloudtrail"

type source struct{}

func init() { core.Default.Register(source{}) }

func (source) Name() string           { return "aws" }
func (source) Kind() string           { return Kind }
func (source) DefaultWeight() float64 { return 0.7 }

// Available: the source needs the aws section of the configuration.
func (source) Available(w *world.World) bool { return w.HasAWS }

// Retime moves e to ts. eventTime follows; so do the timestamps that sit a fixed distance from it (session
// creation and credential expiry), so a session never starts after the call it makes.
func (source) Retime(e *core.Ev, ts, delta float64) {
	r := e.Record.(map[string]any)
	r["eventTime"] = core.ISO(ts, false)
	shift(sub(sub(sub(r, "userIdentity"), "sessionContext"), "attributes"), "creationDate", delta)
	shift(sub(sub(r, "responseElements"), "credentials"), "expiration", delta)
}

// sub returns m[k] as a map, or nil when absent.
func sub(m map[string]any, k string) map[string]any {
	if m == nil {
		return nil
	}
	v, _ := m[k].(map[string]any)
	return v
}

func shift(m map[string]any, k string, delta float64) {
	if m == nil {
		return
	}
	s, _ := m[k].(string)
	if s == "" {
		return
	}
	if t, err := core.ParseISO(s); err == nil {
		m[k] = core.ISO(t+delta, false)
	}
}

// Render re-shapes a record on output: "eventbridge" wraps it in an EventBridge envelope, "lookup" renders one
// item of a CloudTrail LookupEvents response. Any other format (raw) leaves the record unchanged.
func (source) Render(c *core.Ctx, e *core.Ev, format string) any {
	r, ok := e.Record.(map[string]any)
	if !ok {
		return e.Record
	}
	switch format {
	case "eventbridge":
		dt := "AWS API Call via CloudTrail"
		if r["eventType"] == "AwsConsoleSignIn" {
			dt = "AWS Console Sign In via CloudTrail"
		}
		return map[string]any{"version": "0", "id": c.UUID(), "detail-type": dt, "source": "aws." + hostPrefix(str(r, "eventSource")),
			"account": r["recipientAccountId"], "time": r["eventTime"], "region": r["awsRegion"], "resources": []any{}, "detail": r}
	case "lookup":
		return lookupItem(r)
	}
	return e.Record
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// lookupItem is the shape of one item in a CloudTrail LookupEvents response.
func lookupItem(r map[string]any) map[string]any {
	ident := sub(r, "userIdentity")
	user := str(ident, "userName")
	if user == "" {
		arn := str(ident, "arn")
		user = arn[strings.LastIndex(arn, "/")+1:]
	}
	if user == "" {
		user = str(ident, "invokedBy")
	}
	res := []any{}
	rs, _ := r["resources"].([]any)
	for _, x := range rs {
		m, _ := x.(map[string]any)
		res = append(res, map[string]any{"ResourceType": m["type"], "ResourceName": m["ARN"]})
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(r) // plain JSON values cannot fail to encode
	ro, _ := r["readOnly"].(bool)
	return map[string]any{"EventId": r["eventID"], "EventName": r["eventName"], "ReadOnly": strconv.FormatBool(ro),
		"AccessKeyId": str(ident, "accessKeyId"), "EventTime": r["eventTime"], "EventSource": r["eventSource"],
		"Username": user, "Resources": res, "CloudTrailEvent": string(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))}
}

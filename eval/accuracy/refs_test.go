package accuracy

// Real-world reference checks. Each source's records are tested against the strictest public reference there is:
//   - aws.cloudtrail: shapes of real, published CloudTrail records and the botocore API models (corpus/).
//   - gcp.audit: Google's protobuf types, through protojson with unknown fields NOT discarded.
//   - github.audit: go-github's AuditEntry (the vendor type), decoded with DisallowUnknownFields.
//   - google.workspace: the Admin SDK Reports Activity type, decoded with DisallowUnknownFields.
//
// The AWS shape comparison reuses internal/shapes (Decode, Skel, Merge, Types). The comparison walks
// (mismatches, extraKeys) and the lists of known gaps mirror internal/sources/aws/conformance_test.go, whose
// helpers are unexported test code in another package and so cannot be imported.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	gogithub "github.com/google/go-github/v89/github"
	reports "google.golang.org/api/admin/reports/v1"

	"github.com/LuD1161/SimpleEvents/internal/shapes"
)

// Checker validates one emitted record. It returns the names of the checks that failed, with a detail each.
type Checker interface {
	Reference() string
	Check(line []byte) []violation
}

type violation struct{ Check, Detail string }

func checkerFor(root, kind string) (Checker, error) {
	switch kind {
	case "aws.cloudtrail":
		return newAWSChecker(root)
	case "gcp.audit":
		return gcpChecker{}, nil
	case "github.audit":
		return githubChecker{}, nil
	case "google.workspace":
		return workspaceChecker{}, nil
	}
	return nil, nil // no real-world reference for this source (example): label integrity only
}

// ---- GitHub ----

type githubChecker struct{}

func (githubChecker) Reference() string {
	return "go-github AuditEntry, DisallowUnknownFields, plus the documented extras repo/ip/hashed_ip/user_agent"
}

func (githubChecker) Check(line []byte) []violation {
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		return []violation{{"json", err.Error()}}
	}
	var out []violation
	// Fields GitHub documents on audit-log entries that AuditEntry does not model.
	for _, k := range []string{"repo", "ip", "hashed_ip", "user_agent"} {
		if v, ok := m[k]; ok {
			if _, isStr := v.(string); !isStr {
				out = append(out, violation{"extra_type", k + " is not a string"})
			}
			delete(m, k)
		}
	}
	b, _ := json.Marshal(m)
	var e gogithub.AuditEntry
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return append(out, violation{"strict_decode", err.Error()})
	}
	if e.CreatedAt == nil || e.Timestamp == nil || e.DocumentID == nil || e.Action == nil || e.Actor == nil ||
		e.ActorID == nil || e.Org == nil || e.OrgID == nil {
		out = append(out, violation{"typed_fields", "a typed AuditEntry field did not decode"})
	}
	return out
}

// ---- Workspace ----

type workspaceChecker struct{}

func (workspaceChecker) Reference() string {
	return "google.golang.org/api/admin/reports/v1 Activity, DisallowUnknownFields"
}

func (workspaceChecker) Check(line []byte) []violation {
	var a reports.Activity
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return []violation{{"strict_decode", err.Error()}}
	}
	if a.Id == nil || a.Actor == nil || len(a.Events) == 0 {
		return []violation{{"typed_fields", "id, actor or events missing"}}
	}
	return nil
}

// ---- AWS ----

// Identity types AWS documents but no public dataset used for the corpus contains yet (same list as the
// package test). They are counted, not checked.
var unverifiedIdentityTypes = map[string]bool{"WebIdentityUser": true, "SAMLUser": true}

// Fields AWS documents that the public datasets happen not to show.
var documentedExtras = map[string]map[string]bool{"AssumedRole": {
	".sessionContext.webIdFederationData.federatedProvider": true,
	".sessionContext.webIdFederationData.attributes":        true}}

// CloudTrail logs the SAML assertion's ID, not an API input member.
var unmodelledParams = map[string]bool{"sts.amazonaws.com:AssumeRoleWithSAML.samlAssertionID": true}

// Events in neither the corpus nor the checked API models (S3 and EC2 are not in the model check).
var allowedUnverifiedEvents = map[string]bool{
	"s3.amazonaws.com:ListBuckets": true, "s3.amazonaws.com:GetBucketPolicy": true, "s3.amazonaws.com:PutBucketTagging": true,
	"s3.amazonaws.com:DeleteBucketPublicAccessBlock": true,
	"ec2.amazonaws.com:DescribeSecurityGroups":       true, "ec2.amazonaws.com:DescribeVpcs": true,
	"ec2.amazonaws.com:RevokeSecurityGroupIngress": true, "ec2.amazonaws.com:CreateTags": true,
	"ec2.amazonaws.com:ModifyInstanceAttribute": true,
}

var opSuffix = regexp.MustCompile(`\d{8}(v\d+)?$`)

type awsChecker struct {
	always, optional []string
	versions, ident  *shapes.Obj
	events           *shapes.Obj
	api              struct {
		Services map[string]struct {
			Operations map[string][]string `json:"operations"`
		} `json:"services"`
	}
	// Counters of what was compared, so "0 violations" can be read next to "N checked".
	Stats map[string]int
}

func newAWSChecker(root string) (*awsChecker, error) {
	c := &awsChecker{Stats: map[string]int{}}
	b, err := os.ReadFile(filepath.Join(root, "corpus", "aws_cloudtrail_shapes.json"))
	if err != nil {
		return nil, err
	}
	d, err := shapes.DecodeBytes(b)
	if err != nil {
		return nil, err
	}
	top := d.(*shapes.Obj)
	tl := obj(top, "top_level")
	c.always, c.optional = strs(tl, "always"), strs(tl, "optional")
	c.versions, c.ident, c.events = obj(top, "event_versions"), obj(top, "user_identity"), obj(top, "events")
	ab, err := os.ReadFile(filepath.Join(root, "corpus", "api_input_members.json"))
	if err != nil {
		return nil, err
	}
	return c, json.Unmarshal(ab, &c.api)
}

func (c *awsChecker) Reference() string {
	return "corpus/aws_cloudtrail_shapes.json (real record shapes) and corpus/api_input_members.json (botocore models)"
}

func obj(o *shapes.Obj, k string) *shapes.Obj {
	v, _ := o.Get(k)
	r, _ := v.(*shapes.Obj)
	return r
}

func strs(o *shapes.Obj, k string) []string {
	v, _ := o.Get(k)
	var out []string
	for _, e := range v.([]any) {
		out = append(out, e.(string))
	}
	return out
}

func str(o *shapes.Obj, k string) string {
	v, _ := o.Get(k)
	s, _ := v.(string)
	return s
}

func (c *awsChecker) Check(line []byte) []violation {
	d, err := shapes.DecodeBytes(line)
	rec, ok := d.(*shapes.Obj)
	if err != nil || !ok {
		return []violation{{"json", fmt.Sprint(err)}}
	}
	var out []violation
	add := func(check, f string, a ...any) { out = append(out, violation{check, fmt.Sprintf(f, a...)}) }
	name := str(rec, "eventSource") + ":" + str(rec, "eventName")

	known := map[string]bool{}
	for _, k := range slices.Concat(c.always, c.optional) {
		known[k] = true
	}
	for _, k := range rec.Keys() {
		if !known[k] {
			add("top_level_keys", "%s: key %s is in no real record", name, k)
		}
	}
	for _, k := range c.always {
		if !rec.Has(k) {
			add("top_level_keys", "%s: missing always-present key %s", name, k)
		}
	}
	if !c.versions.Has(str(rec, "eventVersion")) {
		add("event_version", "%s: eventVersion %q never seen in real data", name, str(rec, "eventVersion"))
	}

	if ui := obj(rec, "userIdentity"); ui != nil {
		typ := str(ui, "type")
		switch {
		case unverifiedIdentityTypes[typ]:
			c.Stats["identity_unverified_type"]++
		case !c.ident.Has(typ):
			add("identity_shape", "identity type %s never seen in real data", typ)
		default:
			c.Stats["identity_checked"]++
			real, _ := c.ident.Get(typ)
			sk := shapes.Skel(ui)
			for _, k := range extraKeys(sk, real, "") {
				if !documentedExtras[typ][k] {
					add("identity_shape", "%s: key %s is in no real record", typ, k)
				}
			}
			for _, m := range mismatches(sk, real, "") {
				add("identity_shape", "%s: %s", typ, m)
			}
		}
	} else {
		add("identity_shape", "%s: userIdentity is not an object", name)
	}

	if real := obj(c.events, name); real != nil {
		c.Stats["events_compared_with_real_records"]++
		for _, f := range []string{"requestParameters", "responseElements", "additionalEventData"} {
			rv, has := real.Get(f)
			gv, _ := rec.Get(f)
			if has && gv != nil {
				for _, m := range mismatches(shapes.Skel(gv), rv, "") {
					add("event_params", "%s %s: %s", name, f, m)
				}
			}
		}
	} else {
		op := opSuffix.ReplaceAllString(str(rec, "eventName"), "")
		if _, modelled := c.api.Services[str(rec, "eventSource")].Operations[op]; modelled {
			c.Stats["events_known_from_api_model_only"]++
		} else if allowedUnverifiedEvents[name] {
			c.Stats["events_allowed_unverified"]++
		} else {
			add("event_name_known", "%s exists in no public dataset or API model", name)
		}
	}

	if svc, ok := c.api.Services[str(rec, "eventSource")]; ok {
		if params := obj(rec, "requestParameters"); params != nil {
			op := opSuffix.ReplaceAllString(str(rec, "eventName"), "")
			members := map[string]bool{}
			for _, m := range svc.Operations[op] {
				members[strings.ToLower(m)] = true
			}
			for _, k := range params.Keys() {
				if !members[strings.ToLower(k)] && !unmodelledParams[str(rec, "eventSource")+":"+op+"."+k] {
					add("request_params_api", "%s:%s.%s is not an input member of the API model", str(rec, "eventSource"), op, k)
				}
			}
			c.Stats["request_params_checked_against_api_model"]++
		}
	}
	return out
}

// mismatches lists type disagreements on keys both skeletons have. Keys only one side has are not errors here.
func mismatches(gen, real any, path string) []string {
	var out []string
	gm, gok := gen.(*shapes.Obj)
	rm, rok := real.(*shapes.Obj)
	if gok && rok {
		for _, k := range gm.Keys() {
			if rv, ok := rm.Get(k); ok {
				gv, _ := gm.Get(k)
				out = append(out, mismatches(gv, rv, path+"."+k)...)
			}
		}
		return out
	}
	gl, gok := gen.([]any)
	rl, rok := real.([]any)
	if gok && rok {
		if len(gl) > 0 && len(rl) > 0 {
			return mismatches(gl[0], rl[0], path+"[]")
		}
		return nil
	}
	g, r := shapes.Types(gen), shapes.Types(real)
	// null on either side means "absent in that record": not a type conflict.
	subset := true
	for _, k := range g {
		if k != "null" && !slices.Contains(r, k) {
			subset = false
		}
	}
	if !subset && !slices.Contains(r, "null") {
		out = append(out, fmt.Sprintf("%s: generated %v vs real %v", path, g, r))
	}
	return out
}

// extraKeys lists the keys the generator emits that real records never have (recursive, objects only).
func extraKeys(gen, real any, path string) []string {
	var out []string
	gm, gok := gen.(*shapes.Obj)
	rm, rok := real.(*shapes.Obj)
	if gok && rok {
		for _, k := range gm.Keys() {
			gv, _ := gm.Get(k)
			if rv, ok := rm.Get(k); !ok {
				out = append(out, path+"."+k)
			} else {
				out = append(out, extraKeys(gv, rv, path+"."+k)...)
			}
		}
	}
	return out
}

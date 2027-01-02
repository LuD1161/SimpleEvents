package aws

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/ctmodel"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// postureAddedNames are the calls the added changes make, each with a harmless and a weakening form.
var postureAddedNames = []string{"UpdateTrail", "AuthorizeSecurityGroupEgress", "CreateLaunchTemplateVersion", "EnableSnapshotBlockPublicAccess",
	"ModifyVpcEndpoint", "ReplaceRoute", "UpdateService", "CreateDetector", "DeactivateMFADevice", "PutGroupPolicy", "PutCompositeAlarm",
	"DeleteDBInstance", "CreateBucket", "PutBucketLifecycle", "PutBucketReplication"}

// postureWeakening names the weakening form a record is, or "": the signature of every weakening change, read from
// the record alone. Normal traffic must write none of them.
func postureWeakening(r map[string]any) string {
	p, _ := r["requestParameters"].(map[string]any)
	js, _ := json.Marshal(p)
	q := string(js)
	switch r["eventName"] {
	case "UpdateTrail":
		if p["enableLogFileValidation"] == false || p["isMultiRegionTrail"] == false {
			return "trail weakened"
		}
	case "AuthorizeSecurityGroupEgress":
		if strings.Contains(q, `"ipProtocol":"-1"`) && strings.Contains(q, `"0.0.0.0/0"`) {
			return "egress to the internet on every port"
		}
	case "CreateLaunchTemplateVersion":
		if strings.Contains(q, `"HttpTokens":"optional"`) {
			return "IMDSv1 launch template version"
		}
	case "EnableSnapshotBlockPublicAccess":
		if strings.Contains(q, `"unblocked"`) {
			return "snapshot public access unblocked"
		}
	case "ModifyVpcEndpoint":
		if strings.Contains(q, `\"Action\": \"*\"`) {
			return "full-access endpoint policy"
		}
	case "ReplaceRoute":
		if strings.HasPrefix(str0(p, "gatewayId"), "igw-") && p["destinationCidrBlock"] == "0.0.0.0/0" {
			return "default route to an internet gateway"
		}
	case "UpdateService":
		if strings.Contains(q, `"assignPublicIp":"ENABLED"`) {
			return "ECS service public IP"
		}
	case "CreateDetector":
		if strings.Contains(q, `"DISABLED"`) {
			return "detector features off"
		}
	case "DeactivateMFADevice":
		return "MFA deactivated" // in normal traffic, any: the replacement pair is a posture_drift form only
	case "PutGroupPolicy":
		if strings.Contains(q, `\"Action\": \"*\"`) {
			return "group policy Allow *"
		}
	case "PutCompositeAlarm":
		if p["actionsEnabled"] == false {
			return "composite alarm actions off"
		}
	case "DeleteDBInstance":
		if p["skipFinalSnapshot"] == true && p["deleteAutomatedBackups"] == true {
			return "delete without final snapshot or backups"
		}
	case "CreateBucket":
		if strings.Contains(q, `"public-read`) {
			return "public-read bucket"
		}
	case "PutBucketLifecycle":
		if strings.Contains(q, `"NoncurrentDays":1}`) {
			return "noncurrent versions expire after a day"
		}
	case "PutBucketReplication":
		if strings.Contains(q, `"Account":`) {
			return "cross-account replication"
		}
	}
	return ""
}

// Every added call is written in its harmless form with no detection and in its weakening form with its checks,
// and the signature above tells the two apart.
func TestPostureDriftAddedForms(t *testing.T) {
	sc := postureScenario(t)
	p := sdktest.World().AWS.PostureDriftSettings()
	var added []string
	for _, ch := range postureChangesAdded {
		added = append(added, ch.name)
	}
	p.Changes = added
	c := sdktest.Ctx(4)
	c.World = postureDriftWorld(p)
	harmless, weak := map[string]int{}, map[string]int{}
	for _, e := range sdk.GenerateIncident(c, sc, end, postureDriftName+"-1")[1:] {
		r := rec(e)
		name, ok := r["eventName"].(string)
		if !ok {
			t.Fatalf("record without eventName: %v", r)
		}
		sig := postureWeakening(r)
		switch {
		case len(e.Label.Detections) == 0 && sig == "":
			harmless[name]++
		case len(e.Label.Detections) > 0 && sig != "":
			weak[name]++
		case name == "DeactivateMFADevice" && len(e.Label.Detections) == 0:
			harmless[name]++ // the replacement's deactivation: harmless in context, not from the record alone
		case name == "PutBucketVersioning":
		default:
			t.Errorf("%s: detections %v but weakening signature %q", name, e.Label.Detections, sig)
		}
	}
	for _, n := range postureAddedNames {
		if harmless[n] == 0 || weak[n] == 0 {
			t.Errorf("%s: %d harmless and %d weakening records, want both", n, harmless[n], weak[n])
		}
	}
}

// Ordinary traffic over four weeks writes no weakening form. The API coverage replays (api_run) are the captured
// calls of a test account, reported here and kept out of the rule: SimpleEvents replays them as captured.
func TestPostureWeakeningFormsNotInNormalTraffic(t *testing.T) {
	if testing.Short() {
		t.Skip("four weeks of traffic")
	}
	plan := sdktest.Plan{Count: 60000, Start: end - 28*86400, End: end, Mix: []sdktest.Weighted{{Name: "aws", Weight: 1}}}
	it, err := sdktest.Generate(sdktest.Ctx(11), plan)
	if err != nil {
		t.Fatal(err)
	}
	replayed := map[string]int{}
	for _, e := range it {
		if e.NoEvent || e.Source != Kind {
			continue
		}
		sig := postureWeakening(rec(*e))
		switch {
		case sig == "":
		case e.Label.Lookalike == "api_run":
			replayed[sig]++
		default:
			t.Errorf("normal traffic wrote a weakening form (%s): %v", sig, rec(*e)["requestParameters"])
		}
	}
	t.Logf("weakening-shaped records among the coverage replays: %v", replayed)
}

// Every request and response key of the added records is a member of the operation in its botocore model, where
// sdk/ctmodel carries the model (monitoring's is not among them), under the name CloudTrail logs it. The keys the
// captures show and the model does not list are named here, each with the capture that settles it.
func TestPostureDriftAddedKeysInModel(t *testing.T) {
	sc := postureScenario(t)
	p := sdktest.World().AWS.PostureDriftSettings()
	p.Changes = nil
	for _, ch := range postureChangesAdded {
		p.Changes = append(p.Changes, ch.name)
	}
	c := sdktest.Ctx(6)
	c.World = postureDriftWorld(p)
	// keys a capture logs that the model's members do not give, by operation
	captured := map[string][]string{
		"UpdateTrail response":  {"recursiveLogging"}, // cloudtrail.json and the test-account capture
		"UpdateService request": {"dryrun"},           // ecs.json
		"UpdateService response": {"service.deployments.failedLaunchTaskCount", "service.deployments.healthyTaskCount",
			"service.deployments.replacedTaskCount", "service.deployments.stabilityStatus", "service.deployments.totalFailedTasks"}, // ecs.json
		"ReplaceRoute request":                  {"localTarget"},          // vpc.json logs the member by its name lowered
		"CreateBucket request":                  {"Host"},                 // every captured S3 call
		"PutBucketLifecycle request":            {"Host", "lifecycle"},    // s3.json
		"PutBucketReplication request":          {"Host", "replication"},  // s3.json
		"PutBucketVersioning request":           {"Host", "versioning"},   // s3.json
		"AuthorizeSecurityGroupEgress response": {"securityGroupRuleSet"}, // vpc.json
	}
	for _, e := range sdk.GenerateIncident(c, sc, end, postureDriftName+"-1")[1:] {
		r := rec(e)
		name, ok1 := r["eventName"].(string)
		src, ok2 := r["eventSource"].(string)
		if !ok1 || !ok2 {
			t.Fatalf("record without eventName or eventSource: %v", r)
		}
		m, err := ctmodel.Load(src)
		if err != nil {
			continue // monitoring: no model in sdk/ctmodel
		}
		for _, out := range []bool{false, true} {
			members, err := ctmodel.Members(src, name, out)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			paths := map[string]bool{}
			for _, mi := range members {
				paths[strings.ReplaceAll(strings.ReplaceAll(mi.Path, "[]", ""), "{}", "")] = true
			}
			field, what := "requestParameters", " request"
			if out {
				field, what = "responseElements", " response"
			}
			obj, _ := r[field].(map[string]any)
			for _, k := range ctFlatKeys(obj, "") {
				top, _, _ := strings.Cut(k, ".")
				wrapper := (strings.HasSuffix(top, "Request") || strings.HasSuffix(top, "Response")) && m.Protocol == "ec2"
				if wrapper {
					if k == top || strings.HasSuffix(k, ".tag") || strings.HasSuffix(k, ".content") || strings.HasSuffix(k, ".item") ||
						k == top+".xmlns" || k == top+".requestId" {
						continue
					}
				}
				if paths[k] || slices.Contains(captured[name+what], k) || k == "xmlns" || strings.HasSuffix(k, ".xmlns") ||
					strings.HasSuffix(k, ".items") || out && m.Protocol == "ec2" && (k == "requestId" || k == "_return") ||
					m.Protocol == "rest-xml" && k == "Host" {
					continue
				}
				t.Errorf("%s%s: key %s is not a member of the model", name, what, k)
			}
		}
	}
}

// ctFlatKeys lists every key path of v, a dot between members; list elements and EC2's {"items": [...]} and
// {"item": ...} wrappers add no step of their own but the wrapper key.
func ctFlatKeys(v any, path string) []string {
	var out []string
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			p := k
			if path != "" {
				p = path + "." + k
			}
			out = append(out, p)
			next := p
			if k == "items" || k == "item" {
				next = path
			}
			out = append(out, ctFlatKeys(x, next)...)
		}
	case []any:
		for _, x := range t {
			out = append(out, ctFlatKeys(x, path)...)
		}
	}
	return out
}

package aws

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// s3DecryptWorld is the default world with every read an S3 kms:Decrypt for the IAM user (asRole false) or for a
// workload's assumed role, plus edit.
func s3DecryptWorld(t *testing.T, asRole bool, edit func(*cfg.Config)) *sdk.World {
	t.Helper()
	w, err := sdktest.NewWorld(func(c *cfg.Config) {
		c.AWS.Baseline.Readers = cfg.AWSReaders{S3UserOnBehalf: 1}
		if asRole {
			c.AWS.Baseline.Readers = cfg.AWSReaders{S3RoleOnBehalf: 1}
		}
		if edit != nil {
			edit(c)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

var keyMaterialRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// TestS3DecryptShape: the record has the documented shape of KMS Decrypt that S3 calls on behalf of a reader of
// an SSE-KMS object: no keyId in the request (the ciphertext names the key), the encryption context with the
// object's ARN and the algorithm, a null response, the key in resources and its keyMaterialId. The IAM user calls
// with temporary credentials: an ASIA key and sessionContext.attributes.
func TestS3DecryptShape(t *testing.T) {
	for _, asRole := range []bool{false, true} {
		c := sdk.NewCtx(1, s3DecryptWorld(t, asRole, nil))
		material := map[string]string{}
		for i := 0; i < 500; i++ {
			ts := end - float64(i)*37
			e := s3OnBehalfDecrypt(c, ts, prod(c), asRole)
			r, id := rec(e), ident(e)
			params := r["requestParameters"].(map[string]any)
			if _, ok := params["keyId"]; ok {
				t.Fatalf("requestParameters has keyId: %v", params)
			}
			if params["encryptionAlgorithm"] != "SYMMETRIC_DEFAULT" {
				t.Fatalf("encryptionAlgorithm %v", params["encryptionAlgorithm"])
			}
			arn, _ := params["encryptionContext"].(map[string]any)["aws:s3:arn"].(string)
			if !strings.HasPrefix(arn, "arn:aws:s3:::") || strings.ContainsAny(arn, "{}") {
				t.Fatalf("aws:s3:arn %q", arn)
			}
			if v, ok := r["responseElements"]; !ok || v != nil {
				t.Fatalf("responseElements %v (present %v), want null", v, ok)
			}
			res, _ := r["resources"].([]any)
			if len(res) != 1 {
				t.Fatalf("resources %v", r["resources"])
			}
			key := res[0].(map[string]any)
			region, _ := r["awsRegion"].(string)
			if key["type"] != "AWS::KMS::Key" || key["accountId"] != prod(c) || key["ARN"] != kmsKeyARN(c, prod(c), region) {
				t.Fatalf("resource %v", key)
			}
			km, _ := r["additionalEventData"].(map[string]any)["keyMaterialId"].(string)
			if !keyMaterialRe.MatchString(km) {
				t.Fatalf("keyMaterialId %q", km)
			}
			if prev, ok := material[key["ARN"].(string)]; ok && prev != km {
				t.Fatalf("key %v has two key material ids: %s and %s", key["ARN"], prev, km)
			}
			material[key["ARN"].(string)] = km
			k := str0(id, "accessKeyId")
			if !strings.HasPrefix(k, "ASIA") || !strings.Contains(k, "EXAMPLE") {
				t.Fatalf("accessKeyId %q, want a temporary ASIA key", k)
			}
			attrs, _ := id["sessionContext"].(map[string]any)["attributes"].(map[string]any)
			created, _ := attrs["creationDate"].(string)
			if created == "" || created > r["eventTime"].(string) || attrs["mfaAuthenticated"] != "false" {
				t.Fatalf("sessionContext.attributes %v at %v", attrs, r["eventTime"])
			}
			if want := map[bool]string{false: "IAMUser", true: "AssumedRole"}[asRole]; str0(id, "type") != want {
				t.Fatalf("identity type %q, want %q", str0(id, "type"), want)
			}
			if !asRole {
				if _, ok := id["sessionContext"].(map[string]any)["sessionIssuer"]; ok {
					t.Fatal("an IAM user's session has a sessionIssuer")
				}
				if e.Label.Attribution.Kind != "person" && e.Label.Attribution.Kind != "none" {
					t.Fatalf("attribution %+v", e.Label.Attribution)
				}
			}
		}
	}
}

// TestS3DecryptKeyDiversity: at the default s3_on_behalf, 100,000 of the IAM user's records spread over six hours
// (about 400,000 a day) carry at least a thousand distinct temporary access keys, and every key lasts at most
// session_minutes.
func TestS3DecryptKeyDiversity(t *testing.T) {
	const n, span = 100_000, 6 * 3600.0
	c := sdk.NewCtx(1, s3DecryptWorld(t, false, nil))
	first := map[string]float64{}
	last := map[string]float64{}
	for i := 0; i < n; i++ {
		ts := end - span + float64(i)*span/n
		k := str0(ident(s3OnBehalfDecrypt(c, ts, prod(c), false)), "accessKeyId")
		if _, ok := first[k]; !ok {
			first[k] = ts
		}
		last[k] = ts
	}
	if len(first) < 1000 {
		t.Fatalf("%d distinct access keys in %d records, want >= 1000", len(first), n)
	}
	for k, f := range first {
		if last[k]-f > (*cfg.AWSS3OnBehalf)(nil).Minutes()*60 {
			t.Fatalf("key %s used for %.0f s, longer than a session", k, last[k]-f)
		}
	}
	t.Logf("%d distinct access keys in %d records over %.0f hours", len(first), n, span/3600)
}

// TestS3DecryptOverride: session_minutes, sessions and object_keys are honoured. One client with two-hour sessions
// holds at most two keys in two hours, and every object key follows the one template.
func TestS3DecryptOverride(t *testing.T) {
	m, one := 120.0, 1
	c := sdk.NewCtx(1, s3DecryptWorld(t, false, func(c *cfg.Config) {
		c.AWS.Baseline.S3OnBehalf = &cfg.AWSS3OnBehalf{SessionMinutes: &m, Sessions: &one, ObjectKeys: []string{"fixed/{yyyy}-{mm}-{dd}T{hh}/{part}"}}
	}))
	keys := map[string]bool{}
	objRe := regexp.MustCompile(`^arn:aws:s3:::[a-z0-9.-]+/fixed/2026-10-31T2[23]/[0-9]{5}$`)
	for i := 0; i < 2000; i++ {
		ts := end - 7200 + float64(i)*3.6
		r := rec(s3OnBehalfDecrypt(c, ts, prod(c), false))
		keys[str0(r["userIdentity"].(map[string]any), "accessKeyId")] = true
		arn, _ := r["requestParameters"].(map[string]any)["encryptionContext"].(map[string]any)["aws:s3:arn"].(string)
		if !objRe.MatchString(arn) {
			t.Fatalf("object ARN %q does not follow the template", arn)
		}
	}
	if len(keys) < 1 || len(keys) > 2 {
		t.Fatalf("%d keys for one client with two-hour sessions over two hours, want 1 or 2", len(keys))
	}
	// A template without placeholders is used as it is.
	c = sdk.NewCtx(1, s3DecryptWorld(t, false, func(c *cfg.Config) {
		c.AWS.Baseline.S3OnBehalf = &cfg.AWSS3OnBehalf{ObjectKeys: []string{"static/object.bin"}}
	}))
	r := rec(s3OnBehalfDecrypt(c, end, prod(c), false))
	if arn := r["requestParameters"].(map[string]any)["encryptionContext"].(map[string]any)["aws:s3:arn"].(string); !strings.HasSuffix(arn, "/static/object.bin") {
		t.Fatalf("object ARN %q", arn)
	}
}

// TestS3DecryptDeterministic: the same seed gives the same bytes; another seed gives other keys.
func TestS3DecryptDeterministic(t *testing.T) {
	run := func(seed int64) []byte {
		c := sdk.NewCtx(seed, s3DecryptWorld(t, false, nil))
		var b bytes.Buffer
		for i := 0; i < 300; i++ {
			j, err := json.Marshal(rec(s3OnBehalfDecrypt(c, end-float64(i)*61, prod(c), false)))
			if err != nil {
				t.Fatal(err)
			}
			b.Write(j)
			b.WriteByte('\n')
		}
		return b.Bytes()
	}
	a, b := run(7), run(7)
	if !bytes.Equal(a, b) {
		t.Fatal("same seed, different bytes")
	}
	if bytes.Equal(a, run(8)) {
		t.Fatal("seeds 7 and 8 gave the same bytes")
	}
}

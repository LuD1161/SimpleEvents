package aws

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// Each client kind's user agent names the service of the call, in the order the client writes its parts.
func TestUserAgentPerCall(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(1)
	u := c.World.AWS.UserAgents
	for _, tc := range []struct {
		name          string
		a             *Actor
		source, event string
		want          string
	}{
		{"cli", &Actor{UA: cliUA}, "ec2.amazonaws.com", "DescribeInstances", u.CLI + " md/command#ec2.describe-instances"},
		{"cli s3", &Actor{UA: cliUA}, "s3.amazonaws.com", "ListBuckets", u.CLI + " md/command#s3api.list-buckets"},
		{"cli lambda", &Actor{UA: cliUA}, "lambda.amazonaws.com", "GetFunction20150331v2", u.CLI + " md/command#lambda.get-function"},
		{"go", &Actor{UA: sdkUA}, "logs.amazonaws.com", "FilterLogEvents", u.SDKGo + " api/cloudwatchlogs#1.41.2"},
		{"go ecs", &Actor{UA: sdkUA, ExecEnv: ecsExecEnv}, "kms.amazonaws.com", "Decrypt", u.SDKGo + " exec-env/AWS_ECS_FARGATE api/kms#1.37.2"},
		{"go unknown service", &Actor{UA: sdkUA}, "x.amazonaws.com", "Get", u.SDKGo},
		{"terraform", &Actor{UA: tfUA}, "iam.amazonaws.com", "GetRole", u.Terraform + " " + u.SDKGo + " api/iam#1.37.2"},
		{"js", &Actor{UA: jsUA}, "sts.amazonaws.com", "AssumeRoleWithWebIdentity", u.SDKJS + " api/sts#3.665.0"},
		{"console", &Actor{UA: consoleUA}, "s3.amazonaws.com", "ListBuckets", u.Console},
		{"service", &Actor{UA: "config.amazonaws.com"}, "s3.amazonaws.com", "ListBuckets", "config.amazonaws.com"},
	} {
		if got := userAgent(c, tc.a, tc.source, tc.event); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
	for in, want := range map[string]string{"DescribeVpcs": "describe-vpcs", "ListMFADevices": "list-mfa-devices",
		"GetCallerIdentity": "get-caller-identity", "Decrypt": "decrypt", "GenerateDataKey": "generate-data-key"} {
		if got := kebab(in); got != want {
			t.Errorf("kebab(%s) = %s, want %s", in, got, want)
		}
	}
}

// A person reads with a permission set that grants the call; with none that does, the read is denied with the
// service's denied code, except sts:GetCallerIdentity, which needs no permission.
func TestPermissionSetsAndErrors(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(2)
	for i := 0; i < 200; i++ {
		if set, denied := readPermissionSet(c, "kms:Decrypt"); set != "PowerUserAccess" || denied {
			t.Fatalf("kms:Decrypt read with %s (denied %v), want PowerUserAccess", set, denied)
		}
		if set, denied := readPermissionSet(c, "iam:GetRole"); set != "ReadOnlyAccess" || denied {
			t.Fatalf("iam:GetRole read with %s (denied %v), want ReadOnlyAccess", set, denied)
		}
	}
	w, err := sdktest.NewWorld(func(cf *cfg.Config) { cf.AWS.Baseline.PermissionSet.Reads = []string{"ReadOnlyAccess"} })
	if err != nil {
		t.Fatal(err)
	}
	ro := sdk.NewCtx(3, w)
	set, denied := readPermissionSet(ro, "secretsmanager:GetSecretValue")
	if set != "ReadOnlyAccess" || !denied {
		t.Fatalf("only ReadOnlyAccess: %s denied %v, want denied", set, denied)
	}
	a := &Actor{Identity: map[string]any{"arn": "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_ReadOnlyAccess_2c3d4e5f6a7b8c9d/x@example.com"}}
	find := func(source, name string) read {
		for _, r := range reads {
			if r.source == source && r.name == name {
				return r
			}
		}
		t.Fatalf("no read %s %s", source, name)
		return read{}
	}
	e := readError(ro, a, find("secretsmanager.amazonaws.com", "GetSecretValue"), nil, true)
	if e == nil || e.Code != "AccessDenied" || !strings.Contains(e.Message, "secretsmanager:GetSecretValue because no identity-based policy") ||
		!strings.Contains(e.Message, "AWSReservedSSO_ReadOnlyAccess") {
		t.Fatalf("denied GetSecretValue: %+v", e)
	}
	if e := readError(ro, a, find("ec2.amazonaws.com", "DescribeVpcs"), nil, true); e == nil || e.Code != "Client.UnauthorizedOperation" {
		t.Fatalf("denied ec2 read: %+v", e)
	}
	for i := 0; i < 500; i++ {
		if e := readError(ro, a, find("sts.amazonaws.com", "GetCallerIdentity"), nil, true); e != nil {
			t.Fatalf("GetCallerIdentity failed: %+v", e)
		}
	}
	// No rows configured for a service: a denied call still fails, any other call succeeds.
	bare, err := sdktest.NewWorld(func(cf *cfg.Config) { cf.AWS.Baseline.Errors.Codes = nil; cf.AWS.Baseline.Errors.Share = 1 })
	if err != nil {
		t.Fatal(err)
	}
	bc := sdk.NewCtx(4, bare)
	if e := readError(bc, a, find("kms.amazonaws.com", "Decrypt"), nil, true); e == nil || e.Code != "AccessDenied" {
		t.Fatalf("denied without rows: %+v", e)
	}
	if e := readError(bc, a, find("kms.amazonaws.com", "Decrypt"), nil, false); e != nil {
		t.Fatalf("no rows, not denied: %+v", e)
	}
	svc := &Actor{Identity: map[string]any{"type": "AWSService", "invokedBy": "config.amazonaws.com"}}
	if got := errorMessage("{caller} {action} {p.name} {p.missing}", svc, "ssm:GetParameter", map[string]any{"name": "/app/x"}); got != "config.amazonaws.com ssm:GetParameter /app/x {p.missing}" {
		t.Fatalf("errorMessage: %q", got)
	}
}

// With the aws source linked, error rows and not_granted entries are checked against the read catalog.
func TestErrorRowsFollowTheCatalog(t *testing.T) {
	t.Parallel()
	def := string(sdktest.DefaultConfigYAML())
	for _, tc := range []struct{ old, new, want string }{
		{"{call: s3:GetBucketPolicy, code: NoSuchBucketPolicy", "{call: s3:GetBucketPolcy, code: NoSuchBucketPolicy",
			`"s3:GetBucketPolcy" is neither a service nor a call of the read catalog`},
		{"not_granted: [kms:Decrypt,", "not_granted: [kms:Decrypts,", `"kms:Decrypts" is not a call of the read catalog`},
	} {
		if !strings.Contains(def, tc.old) {
			t.Fatalf("default.yaml has no %q", tc.old)
		}
		err := sdktest.CheckConfig("default.yaml", []byte(strings.Replace(def, tc.old, tc.new, 1)))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", tc.new, err, tc.want)
		}
	}
}

// A call-specific error share applies even when the global share disables errors.
func TestCallErrorShareOverridesGlobal(t *testing.T) {
	t.Parallel()
	one := 1.0
	w, err := sdktest.NewWorld(func(cf *cfg.Config) {
		cf.AWS.Baseline.Errors.Share = 0
		cf.AWS.Baseline.Errors.Codes = []cfg.AWSErrorCode{{
			Call: "ecr:DescribeImageScanFindings", Code: "ThrottlingException", Message: "Rate exceeded", Weight: 1, Share: &one,
		}}
	})
	if err != nil {
		t.Fatal(err)
	}
	c := sdk.NewCtx(7, w)
	a := &Actor{Identity: map[string]any{"arn": "arn:aws:iam::111111111111:user/ci"}}
	r := read{source: "ecr.amazonaws.com", name: "DescribeImageScanFindings"}
	for i := 0; i < 20; i++ {
		if e := readError(c, a, r, nil, false); e == nil || e.Code != "ThrottlingException" {
			t.Fatalf("call share ignored global zero: %+v", e)
		}
	}
}

// rootEvents runs four weeks of AWS baseline on w and returns every record whose identity is the root user.
func rootEvents(t *testing.T, w *sdk.World) []sdk.Ev {
	t.Helper()
	plan := sdktest.Plan{Count: 20000, Start: end - 28*86400, End: end, Mix: []sdktest.Weighted{{Name: "aws", Weight: 1}}}
	it, err := sdktest.Generate(sdk.NewCtx(5, w), plan)
	if err != nil {
		t.Fatal(err)
	}
	var out []sdk.Ev
	for _, e := range it {
		if id, _ := rec(*e)["userIdentity"].(map[string]any); id["type"] == "Root" {
			out = append(out, *e)
		}
	}
	return out
}

// The baseline holds the root user's break-glass check (aws.lookalikes.root_account_check), so a rule on the Root
// identity alone pays for it: unlabelled, signed in with MFA from the VPN egress, reads only, and never the
// root access key the planted root_account_used creates. Its configured rate is the only source: rate 0 leaves
// the baseline without root activity.
func TestRootCheckLookalike(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	evs := rootEvents(t, w)
	logins := 0
	for _, e := range evs {
		r := rec(e)
		if e.Label.Lookalike != "root_account_check" || e.Label.Scenario != "baseline" || len(e.Label.Detections) != 0 {
			t.Fatalf("root event %s labelled %+v", r["eventName"], e.Label)
		}
		if ip, err := netip.ParseAddr(str0(r, "sourceIPAddress")); err != nil || !w.Net.VPN.Contains(ip) {
			t.Fatalf("root check from %v, want the VPN egress %s", r["sourceIPAddress"], w.Net.VPN)
		}
		switch r["eventName"] {
		case "ConsoleLogin":
			logins++
			if sanity.Str(r, "additionalEventData.MFAUsed") != "Yes" {
				t.Fatal("the root check signs in without MFA")
			}
		case "DescribeTrails", "GetTrailStatus":
			if r["readOnly"] != true || r["sessionCredentialFromConsole"] != "true" {
				t.Fatalf("%s: readOnly %v, console %v", r["eventName"], r["readOnly"], r["sessionCredentialFromConsole"])
			}
		default:
			t.Fatalf("root check calls %s", r["eventName"])
		}
	}
	if logins == 0 || len(evs) != 3*logins {
		t.Fatalf("four weeks: %d root sign-ins, %d root events", logins, len(evs))
	}

	off, err := sdktest.NewWorld(func(cf *cfg.Config) { zero := 0.0; cf.AWS.Lookalikes.RootCheck.PerWeek = &zero })
	if err != nil {
		t.Fatal(err)
	}
	if evs := rootEvents(t, off); len(evs) != 0 {
		t.Fatalf("root_account_check per_week 0: %d root events in the baseline", len(evs))
	}
}

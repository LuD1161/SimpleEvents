package sanity_test

import (
	"net/netip"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

func TestValidators(t *testing.T) {
	type tc struct {
		name string
		f    func(string) error
		good []string
		bad  []string
	}
	for _, c := range []tc{
		{"ValidARN", sanity.ValidARN,
			[]string{
				"arn:aws:iam::111111111111:role/app", "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0a1b",
				"arn:aws:iam::aws:policy/AdministratorAccess", "arn:aws:iam::aws:policy/service-role/AWSLambdaRole",
				"arn:aws:iam::111111111111:user/deploy", "arn:aws:iam::111111111111:root", "arn:aws:iam::111111111111:mfa/deploy",
				"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com", "arn:aws:iam::111111111111:saml-provider/ExampleIdP",
				"arn:aws:sts::111111111111:assumed-role/app/session@example.com", "arn:aws:sts::111111111111:federated-user/portal",
				"arn:aws:sts::111111111111:assumed-role/aws:ec2-instance/i-0123456789abcdef0", "arn:aws:iam::111111111111:role/aws:ec2-instance",
				"arn:aws:s3:::example-bucket", "arn:aws:s3:::example-bucket/*", "arn:aws:s3:::example-bucket/a/b.csv",
				"arn:aws:lambda:us-east-1:111111111111:function:orders-api", "arn:aws:lambda:us-east-1:111111111111:function:orders-api:$LATEST",
				"arn:aws:lambda:us-east-1:111111111111:function:orders-api:1/durable-execution/run-1/4f1c2a9e-0b7d-4c55-9a1e-2d6f3b8c7e10",
				"arn:aws:lambda:us-east-1:111111111111:layer:shared-libs", "arn:aws:lambda:us-east-1:111111111111:layer:shared-libs:3",
				"arn:aws:lambda:us-east-1:111111111111:event-source-mapping:4f1c2a9e-0b7d-4c55-9a1e-2d6f3b8c7e10",
				"arn:aws:lambda:us-east-1:111111111111:code-signing-config:csc-0a1b2c3d4e5f60718", "arn:aws:lambda:us-east-1:111111111111:capacity-provider:batch-cp",
				"arn:aws:ssm:us-east-1:111111111111:parameter/app/db/url", "arn:aws:ssm:eu-west-1:111111111111:parameter/flag",
				"arn:aws:ssm:us-east-1:111111111111:document/ssm-smoke-doc", "arn:aws:ssm:us-east-1:111111111111:managed-instance/mi-0123456789abcdef0",
				"arn:aws:ssm:us-east-1:111111111111:opsmetadata/aws/ssm/app", "arn:aws:ssm:us-east-1:111111111111:opsmetadata/*",
				"arn:aws:ssm:us-east-1:111111111111:managed-instance-inventory/mi-0123456789abcdef0",
				"arn:aws:ssm:us-east-1:111111111111:managed-instance-inventory/i-0123456789abcdef0", "arn:aws:ssm:us-east-1:111111111111:*",
				"arn:aws:ssm:us-east-1::parameter/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64",
				"arn:aws:ec2:us-west-2:111111111111:instance/i-0123456789abcdef0", "arn:aws:ec2:us-west-2:111111111111:instance/i-01234567",
				"arn:aws:ec2:us-west-2:111111111111:security-group/sg-013a1b2c3d4e5f6a7",
				"arn:aws:kms:us-east-1:111111111111:key/1d3653e2-42af-4c67-8d36-53e242afac67", "arn:aws:kms:us-east-1:111111111111:alias/app",
				"arn:aws:secretsmanager:us-east-1:111111111111:secret:prod/app/db-AbC123",
				"arn:aws:cloudtrail:us-east-1:111111111111:trail/org-trail",
				"arn:aws:cloudtrail:us-east-1:111111111111:eventdatastore/1d3653e2-42af-4c67-8d36-53e242afac67",
				"arn:aws:cloudtrail:us-east-1:111111111111:eventdatastore/*", "arn:aws:cloudtrail:us-east-1:111111111111:dashboard/ops",
				"arn:aws:cloudtrail:us-east-1:111111111111:channel/aws-service-channel/resource-explorer-2",
				"arn:aws:cloudformation:us-east-1:111111111111:stack/app/1d3653e2-42af-4c67-8d36-53e242afac67",
				"arn:aws:cloudformation:us-east-1:111111111111:stackset/app:1d3653e2-42af-4c67-8d36-53e242afac67",
				"arn:aws:cloudformation:us-east-1:111111111111:changeSet/cs1/1d3653e2-42af-4c67-8d36-53e242afac67",
				"arn:aws:cloudformation:us-east-1:111111111111:type/hook/Example-Hook/*",
				"arn:aws:cloudformation:us-east-1:111111111111:resourceScan/1d3653e2-42af-4c67-8d36-53e242afac67",
				"arn:aws:cloudformation:us-east-1:111111111111:generatedTemplate/gen",
				"arn:aws-us-gov:iam::111111111111:role/app",
			},
			[]string{
				"", "arn:aws:iam", "role/app", "arn:aws-mars:iam::111111111111:role/app",
				"arn:aws:iam:us-east-1:111111111111:role/app", "arn:aws:iam::11111111111:role/app", "arn:aws:iam::aws:role/x",
				"arn:aws:iam::111111111111:role/", "arn:aws:iam::111111111111:widget/x", "arn:aws:iam::111111111111:root/x",
				"arn:aws:iam::111111111111:role/bad name", "arn:aws:iam::111111111111:user/aws:ec2-instance",
				"arn:aws:sts::111111111111:assumed-role/aws:lambda/x", "arn:aws:sts::111111111111:federated-user/aws:ec2-instance",
				"arn:aws:sts::111111111111:assumed-role/app", "arn:aws:sts:us-east-1:111111111111:assumed-role/app/s",
				"arn:aws:s3:us-east-1::example-bucket", "arn:aws:s3:::111111111111:x", "arn:aws:s3:::Bad_Bucket", "arn:aws:s3:::a..b",
				"arn:aws:lambda::111111111111:function:x", "arn:aws:lambda:us-east-1:111111111111:fn/x",
				"arn:aws:lambda:us-east-1:111111111111:layer:x:v1", "arn:aws:lambda:us-east-1:111111111111:event-source-mapping:x",
				"arn:aws:lambda:us-east-1:111111111111:code-signing-config:x", "arn:aws:lambda:us-east-1:111111111111:function:x/durable-execution/a",
				"arn:aws:ssm:us-east-1:111111111111:parameter//app", "arn:aws:ssm:us-east-1:111111111111:param/x", "arn:aws:ssm:us-east-1::parameter/app/db/url",
				"arn:aws:ssm:us-east-1:111111111111:document/", "arn:aws:ssm:us-east-1:111111111111:managed-instance/i-0123456789abcdef0", "arn:aws:ssm:us-east-1:111111111111:managed-instance/mi-0123456789",
				"arn:aws:ssm:us-east-1:111111111111:widget/x",
				"arn:aws:ssm:us-east-1:111111111111:managed-instance-inventory/i-0123456789", "arn:aws:ssm:us-east-1:111111111111:*/x",
				"arn:aws:ec2:us-east-1:111111111111:instance/i-010f00dbabe1234567", "arn:aws:ec2:us-east-1:111111111111:security-group/web",
				"arn:aws:ec2:moon-1:111111111111:instance/i-01234567",
				"arn:aws:kms:us-east-1:111111111111:key/not-a-key", "arn:aws:secretsmanager:us-east-1:111111111111:secret:db",
				"arn:aws:cloudtrail:us-east-1:111111111111:trail/",
				"arn:aws:cloudtrail:us-east-1:111111111111:dashboard/", "arn:aws:cloudtrail:us-east-1:111111111111:widget/x", "arn:aws:cloudtrail::111111111111:trail/x",
				"arn:aws:cloudformation:us-east-1:111111111111:widget/x", "arn:aws:cloudformation:us-east-1:111111111111:stack",
				"arn:aws:cloudformation::111111111111:stack/app/x",
			}},
		{"ValidAccountID", sanity.ValidAccountID, []string{"111111111111", "012345678901"}, []string{"", "11111111111", "1111111111111", "11111111111a"}},
		{"ValidRegion", sanity.ValidRegion, []string{"us-east-1", "eu-west-1", "ap-southeast-5", "us-gov-west-1"}, []string{"", "us-east-7", "US-EAST-1", "global"}},
		{"ValidUUID", sanity.ValidUUID, []string{"875f755e-6169-4c45-a05b-8215f6d53645"}, []string{"", "875F755E-6169-4C45-A05B-8215F6D53645", "875f755e61694c45a05b8215f6d53645", "x"}},
		{"ValidAccessKeyID", sanity.ValidAccessKeyID, []string{"AKIAEXAMPLEABCDEFGHI", "ASIAEXAMPLE3XA54FZUY"}, []string{"", "AIDAEXAMPLEABCDEFGHI", "AKIAEXAMPLE", "AKIAEXAMPLEABCDEFGH1"}},
		{"ValidEmail", sanity.ValidEmail, []string{"priya.sharma@example.com", "a+b@sub.example.org", "service-1@gcp-sa-logging.iam.gserviceaccount.com"},
			[]string{"", "priya", "@example.com", "a@b", "a b@example.com", "a@example..com"}},
		{"ValidCIDR", sanity.ValidCIDR, []string{"203.0.113.0/24", "192.0.2.128/25", "2001:db8::/32"}, []string{"", "203.0.113.5/24", "203.0.113.0", "300.0.0.0/8", "203.0.113.0/33"}},
		{"ValidGCPProjectID", sanity.ValidGCPProjectID, []string{"example-prod-111111", "abcdef"}, []string{"", "abc", "Example-prod", "1example", "example-", "example_prod"}},
		{"ValidGCPProjectNumber", sanity.ValidGCPProjectNumber, []string{"111111111111", "1"}, []string{"", "0123", "12a", "-1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, s := range c.good {
				if err := c.f(s); err != nil {
					t.Errorf("%q rejected: %v", s, err)
				}
			}
			for _, s := range c.bad {
				if c.f(s) == nil {
					t.Errorf("%q accepted", s)
				}
			}
		})
	}
}

func TestSyntheticPredicates(t *testing.T) {
	for d, want := range map[string]bool{"example.com": true, "corp.example.net": true, "example.org": true, "a.example": true,
		"x.test": true, "gmail.com": false, "example.com.evil.io": false, "notexample.com": false} {
		if got := sanity.SyntheticDomain(d); got != want {
			t.Errorf("SyntheticDomain(%q) = %v", d, got)
		}
	}
	for e, want := range map[string]bool{"a@example.com": true, "a@gmail.com": false, "example.com": false} {
		if got := sanity.SyntheticEmail(e); got != want {
			t.Errorf("SyntheticEmail(%q) = %v", e, got)
		}
	}
	for a, want := range map[string]bool{"192.0.2.1": true, "198.51.100.200": true, "203.0.113.9": true, "2001:db8::1": true,
		"8.8.8.8": false, "10.0.0.1": false, "198.51.101.1": false, "::ffff:203.0.113.9": true} {
		if got := sanity.SyntheticIP(netip.MustParseAddr(a)); got != want {
			t.Errorf("SyntheticIP(%s) = %v", a, got)
		}
	}
	for p, want := range map[string]bool{"203.0.113.0/24": true, "203.0.113.128/25": true, "203.0.112.0/23": false, "10.0.0.0/8": false} {
		if got := sanity.SyntheticPrefix(netip.MustParsePrefix(p)); got != want {
			t.Errorf("SyntheticPrefix(%s) = %v", p, got)
		}
	}
	for n, want := range map[int64]bool{64496: true, 64511: true, 65536: true, 65551: true, 64495: false, 64512: false, 13335: false, 65552: false} {
		if got := sanity.SyntheticASN(n); got != want {
			t.Errorf("SyntheticASN(%d) = %v", n, got)
		}
	}
	for id, want := range map[string]bool{"123456789012": true, "111122223333": true, "444455556666": true, "100000000001": false, "aws": false} {
		if got := sanity.SyntheticAccount(id); got != want {
			t.Errorf("SyntheticAccount(%s) = %v", id, got)
		}
	}
}

// The validators accept the built-in default configuration's own values.
func TestDefaultWorldValuesValid(t *testing.T) {
	w := sdktest.World()
	for _, a := range w.AWSAccountIDs {
		if err := sanity.ValidAccountID(a); err != nil {
			t.Error(err)
		}
	}
	for _, r := range w.AWSRegions {
		if err := sanity.ValidRegion(r); err != nil {
			t.Error(err)
		}
	}
	for id, num := range w.GCPProjects {
		if err := sanity.ValidGCPProjectID(id); err != nil {
			t.Error(err)
		}
		if err := sanity.ValidGCPProjectNumber(num); err != nil {
			t.Error(err)
		}
	}
	for _, p := range w.People {
		if err := sanity.ValidEmail(p.Email()); err != nil || !sanity.SyntheticEmail(p.Email()) {
			t.Errorf("%s: %v", p.Email(), err)
		}
	}
	for _, p := range []netip.Prefix{w.Net.People, w.Net.VPN, w.Net.Carrier, w.Net.Hotels, w.Net.Servers, w.Net.CI, w.Net.Platform, w.Net.FarAway, w.Net.Unfamiliar} {
		if err := sanity.ValidCIDR(p.String()); err != nil || !sanity.SyntheticPrefix(p) {
			t.Errorf("%s: %v", p, err)
		}
	}
}

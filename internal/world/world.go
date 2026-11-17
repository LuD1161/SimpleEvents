// Package world is the fictional company every generated event happens in.
//
// The world is fixed (not seeded) so fixtures derived from it, such as the Terraform state files, stay
// stable across runs. Only events vary by seed. Every identifier is synthetic: example.com, AWS accounts
// 111111111111 and 222222222222, documentation IP ranges (RFC 5737).
package world

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"strings"
)

const (
	Domain    = "example.com"
	GithubOrg = "example-org"
	OktaOrg   = "example.okta.com"
	alnum     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

// OktaID returns an Okta-style 20-character id ("00u..." users, "0oa..." apps), stable for a given seed.
func OktaID(prefix, seed string) string {
	n := new(big.Int).SetBytes(func() []byte { h := sha256.Sum256([]byte(seed)); return h[:] }())
	base, r := big.NewInt(int64(len(alnum))), new(big.Int)
	var sb strings.Builder
	sb.WriteString(prefix)
	for i := 0; i < 20-len(prefix); i++ {
		n.DivMod(n, base, r)
		sb.WriteByte(alnum[r.Int64()])
	}
	return sb.String()
}

// Person is someone who works at the fictional company.
type Person struct {
	Handle     string
	Team       string
	Offboarded bool
}

// Email is the person's address, identical in every source.
func (p Person) Email() string { return p.Handle + "@" + Domain }

// OktaID is the person's Okta user id. The id exists only in Okta.
func (p Person) OktaID() string { return OktaID("00u", "user:"+p.Handle) }

// DisplayName is "Alice Example".
func (p Person) DisplayName() string {
	return strings.ToUpper(p.Handle[:1]) + strings.ToLower(p.Handle[1:]) + " Example"
}

// IamUser is a long-lived AWS IAM user.
type IamUser struct {
	Name        string
	Owner       string // email from the `owner` tag, "" when untagged
	DisplayName string // `display-name` tag; two untagged users can share one (ambiguous attribution)
}

// Resource is a cloud resource.
type Resource struct {
	Kind    string // aws_s3_bucket, google_compute_firewall, ...
	Name    string // human name / id
	ARN     string // ARN for AWS, full resource name for GCP
	Region  string
	Account string // AWS account id or GCP project id
	Managed bool   // present in Terraform state
	TFName  string // Terraform resource name when managed
	Extra   map[string]string
}

var People = func() []Person {
	var out []Person
	for _, p := range [][2]string{
		{"alice", "platform"}, {"bob", "platform"}, {"carol", "security"}, {"dave", "backend"},
		{"erin", "backend"}, {"frank", "data"}, {"grace", "security"}, {"heidi", "frontend"},
		{"ivan", "backend"}, {"judy", "data"}, {"niaj", "platform"}, {"olivia", "backend"},
		{"peggy", "frontend"}, {"rupert", "data"}, {"sybil", "platform"}, {"trent", "backend"},
	} {
		out = append(out, Person{Handle: p[0], Team: p[1]})
	}
	return append(out, Person{"mallory", "backend", true})
}()

// AWSAccounts maps account id to environment, in a fixed order (AWSAccountIDs).
var (
	AWSAccountIDs      = []string{"111111111111", "222222222222"}
	AWSAccounts        = map[string]string{"111111111111": "prod", "222222222222": "staging"}
	AWSRegions         = []string{"us-east-1", "us-west-2", "eu-west-1"}
	PermissionSetNames = []string{"AdministratorAccess", "PowerUserAccess", "ReadOnlyAccess"}
	PermissionSets     = map[string]string{"AdministratorAccess": "0a1b2c3d4e5f6a7b", "PowerUserAccess": "1b2c3d4e5f6a7b8c", "ReadOnlyAccess": "2c3d4e5f6a7b8c9d"}
	CIRepos            = []CIRepo{{GithubOrg + "/infra", "refs/heads/main"}, {GithubOrg + "/platform-api", "refs/heads/main"}, {GithubOrg + "/infra", "refs/heads/release"}}
	CIRole             = "github-actions-terraform"
	RemediationRole    = "simplified-remediation"
	IamUsers           = []IamUser{
		{"deploy-legacy", "bob@" + Domain, ""}, {"svc-reporting", "", ""},
		{"mallory-cli", "mallory@" + Domain, ""},
		{"sam.lee", "", "Sam Lee"}, {"slee-ops", "", "Sam Lee"},
	}
	GCPProjectIDs = []string{"example-prod-111111", "example-staging-222222"}
	GCPProjects   = map[string]string{"example-prod-111111": "111111111111", "example-staging-222222": "222222222222"}
	GCPRegions    = []string{"us-central1", "europe-west1"}
	GCPWifPool    = "github"
)

// CIRepo is a repository whose CI assumes the Terraform role.
type CIRepo struct{ Repo, Ref string }

func awsResources() []Resource {
	var out []Resource
	for _, acct := range AWSAccountIDs {
		env := AWSAccounts[acct]
		for _, b := range []struct {
			n string
			m bool
		}{{"assets", true}, {"logs", true}, {"backups", true}, {"scratch", false}} {
			name := "example-" + env + "-" + b.n
			out = append(out, Resource{"aws_s3_bucket", name, "arn:aws:s3:::" + name, "us-east-1", acct, b.m, b.n, nil})
		}
		for i, r := range []struct {
			region string
			m      bool
		}{{"us-east-1", true}, {"us-east-1", true}, {"us-west-2", true}, {"eu-west-1", false}} {
			sg := fmt.Sprintf("sg-0%c%da1b2c3d4e5f6a7", acct[0], i)
			out = append(out, Resource{"aws_security_group", sg, fmt.Sprintf("arn:aws:ec2:%s:%s:security-group/%s", r.region, acct, sg), r.region, acct, r.m, fmt.Sprintf("sg_%d", i), nil})
		}
		for _, r := range []struct {
			n string
			m bool
		}{{"app-api-role", true}, {"data-pipeline-role", true}, {"break-glass", false}} {
			out = append(out, Resource{"aws_iam_role", r.n, fmt.Sprintf("arn:aws:iam::%s:role/%s", acct, r.n), "us-east-1", acct, r.m, strings.ReplaceAll(r.n, "-", "_"), nil})
		}
		for _, f := range [][2]string{{"orders-api", "us-east-1"}, {"thumbnailer", "us-west-2"}} {
			out = append(out, Resource{"aws_lambda_function", f[0], fmt.Sprintf("arn:aws:lambda:%s:%s:function:%s", f[1], acct, f[0]), f[1], acct, true, strings.ReplaceAll(f[0], "-", "_"), nil})
		}
		for _, p := range []string{"/app/db/url", "/app/feature-flags"} {
			tf := strings.ReplaceAll(strings.ReplaceAll(strings.Trim(p, "/"), "/", "_"), "-", "_")
			out = append(out, Resource{"aws_ssm_parameter", p, fmt.Sprintf("arn:aws:ssm:us-east-1:%s:parameter%s", acct, p), "us-east-1", acct, true, tf, nil})
		}
		out = append(out, Resource{"aws_cloudtrail", "org-trail", fmt.Sprintf("arn:aws:cloudtrail:us-east-1:%s:trail/org-trail", acct), "us-east-1", acct, true, "org_trail", nil})
		for i, region := range []string{"us-east-1", "us-west-2"} {
			iid := fmt.Sprintf("i-0%c%df00dbabe1234567", acct[0], i)
			out = append(out, Resource{"aws_instance", iid, fmt.Sprintf("arn:aws:ec2:%s:%s:instance/%s", region, acct, iid), region, acct, true, fmt.Sprintf("worker_%d", i), nil})
		}
	}
	return out
}

func gcpResources() []Resource {
	var out []Resource
	for _, proj := range GCPProjectIDs {
		env := strings.Split(proj, "-")[1]
		for _, b := range []struct {
			n string
			m bool
		}{{"media", true}, {"exports", true}, {"tmp", false}} {
			name := "example-" + env + "-" + b.n
			out = append(out, Resource{"google_storage_bucket", name, "projects/_/buckets/" + name, "us", proj, b.m, b.n, nil})
		}
		for _, f := range []struct {
			n string
			m bool
		}{{"allow-internal", true}, {"allow-health-checks", true}, {"debug-temp", false}} {
			out = append(out, Resource{"google_compute_firewall", f.n, fmt.Sprintf("projects/%s/global/firewalls/%s", proj, f.n), "global", proj, f.m, strings.ReplaceAll(f.n, "-", "_"), nil})
		}
		for i, region := range GCPRegions {
			zone, vm := region+"-b", fmt.Sprintf("worker-%d", i)
			out = append(out, Resource{"google_compute_instance", vm, fmt.Sprintf("projects/%s/zones/%s/instances/%s", proj, zone, vm), zone, proj, true, strings.ReplaceAll(vm, "-", "_"),
				map[string]string{"instance_id": fmt.Sprintf("%s%013d", proj[len(proj)-6:], i)}})
		}
		for _, sa := range []string{"app-runtime", "etl"} {
			email := fmt.Sprintf("%s@%s.iam.gserviceaccount.com", sa, proj)
			out = append(out, Resource{"google_service_account", email, fmt.Sprintf("projects/%s/serviceAccounts/%s", proj, email), "global", proj, true, strings.ReplaceAll(sa, "-", "_"), nil})
		}
		out = append(out, Resource{"google_logging_project_sink", "siem-export", fmt.Sprintf("projects/%s/sinks/siem-export", proj), "global", proj, true, "siem_export", nil})
	}
	return out
}

// World holds lookup helpers over the fixed world.
type World struct {
	People       []Person
	ActivePeople []Person
	Offboarded   []Person
	Resources    []Resource
}

// New builds the world.
func New() *World {
	w := &World{People: People, Resources: append(awsResources(), gcpResources()...)}
	for _, p := range People {
		if p.Offboarded {
			w.Offboarded = append(w.Offboarded, p)
		} else {
			w.ActivePeople = append(w.ActivePeople, p)
		}
	}
	return w
}

// Query filters Res. Zero values match everything.
type Query struct {
	Account string
	Region  string
	Managed *bool
}

// Managed returns a pointer for Query.Managed.
func Managed(b bool) *bool { return &b }

// Res lists the resources of a kind that match q.
func (w *World) Res(kind string, q Query) []Resource {
	var out []Resource
	for _, r := range w.Resources {
		if r.Kind == kind && (q.Account == "" || r.Account == q.Account) && (q.Region == "" || r.Region == q.Region) &&
			(q.Managed == nil || r.Managed == *q.Managed) {
			out = append(out, r)
		}
	}
	return out
}

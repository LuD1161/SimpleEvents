package aws

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// runWorld generates n AWS events, baseline only, over the three days before end on a world edit changes.
func runWorld(t *testing.T, n int, edit func(*cfg.Config)) []sdk.Ev {
	t.Helper()
	w, err := sdktest.NewWorld(edit)
	if err != nil {
		t.Fatal(err)
	}
	plan := sdktest.Plan{Count: n, Start: end - 3*86400, End: end, Mix: []sdktest.Weighted{{Name: "aws", Weight: 1}}}
	it, err := sdktest.Generate(sdk.NewCtx(1, w), plan)
	if err != nil {
		t.Fatal(err)
	}
	var out []sdk.Ev
	for _, e := range it {
		if !e.NoEvent {
			out = append(out, *e)
		}
	}
	return out
}

// With every repository on GitHub's immutable subject, each AssumeRoleWithWebIdentity names the repository as
// repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:<ref> in the response, the identity's userName and its principalId,
// and the label keeps owner/name@ref.
func TestCIImmutableSubject(t *testing.T) {
	immutable := regexp.MustCompile(`^repo:([a-z0-9-]+)@(\d+)/([a-z0-9._-]+)@(\d+):ref:(refs/\S+)$`)
	seen := 0
	for _, e := range runWorld(t, 6000, func(c *cfg.Config) { c.GitHubOIDC.ImmutableSubjectShare = 1 }) {
		r := rec(e)
		if r["eventName"] != "AssumeRoleWithWebIdentity" {
			continue
		}
		seen++
		sub := str0(r["responseElements"].(map[string]any), "subjectFromWebIdentityToken")
		m := immutable.FindStringSubmatch(sub)
		if m == nil {
			t.Fatalf("subject %q is not the immutable form", sub)
		}
		repo := m[1] + "/" + m[3]
		if m[2] != strconv.Itoa(sdk.GitHubOrgID) || m[4] != strconv.FormatInt(sdk.GitHubRepoID(repo), 10) {
			t.Fatalf("subject %q: ids are not the organization's and the repository's", sub)
		}
		if str0(ident(e), "userName") != sub || !strings.HasSuffix(str0(ident(e), "principalId"), ":sts.amazonaws.com:"+sub) {
			t.Fatalf("identity %v does not carry the subject %q", ident(e), sub)
		}
		if e.Label.Attribution.Kind != "repo" || e.Label.Attribution.Value != repo+"@"+m[5] {
			t.Fatalf("label %+v, want repo %s@%s", e.Label.Attribution, repo, m[5])
		}
	}
	if seen == 0 {
		t.Fatal("no AssumeRoleWithWebIdentity generated")
	}
}

func TestS3KMSDecryptOnBehalfReaderShapes(t *testing.T) {
	for _, tc := range []struct {
		name, identity string
		edit           func(*cfg.Config)
	}{
		{"iam_user", "IAMUser", func(c *cfg.Config) { c.AWS.Baseline.Readers = cfg.AWSReaders{S3UserOnBehalf: 1} }},
		{"role", "AssumedRole", func(c *cfg.Config) { c.AWS.Baseline.Readers = cfg.AWSReaders{S3RoleOnBehalf: 1} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, err := sdktest.NewWorld(tc.edit)
			if err != nil {
				t.Fatal(err)
			}
			c := sdk.NewCtx(1, w)
			for i := 0; i < 100; i++ {
				e := baselineRead(c, end-float64(i), prod(c))
				r := rec(e)
				if r["eventSource"] != "kms.amazonaws.com" || r["eventName"] != "Decrypt" {
					t.Fatalf("unexpected call %s:%s", r["eventSource"], r["eventName"])
				}
				if got := str0(ident(e), "type"); got != tc.identity {
					t.Fatalf("identity type %q, want %q", got, tc.identity)
				}
				if got := str0(ident(e), "invokedBy"); got != "fas.s3.amazonaws.com" {
					t.Fatalf("invokedBy %q", got)
				}
				if r["sourceIPAddress"] != "fas.s3.amazonaws.com" || r["userAgent"] != "fas.s3.amazonaws.com" {
					t.Fatalf("service caller fields: IP %v, UA %v", r["sourceIPAddress"], r["userAgent"])
				}
				if _, ok := r["tlsDetails"]; ok {
					t.Fatal("service-on-behalf call has tlsDetails")
				}
				params := r["requestParameters"].(map[string]any)
				ctx := params["encryptionContext"].(map[string]any)
				if !strings.HasPrefix(ctx["aws:s3:arn"].(string), "arn:aws:s3:::") {
					t.Fatalf("S3 encryption context %v", ctx)
				}
			}
		})
	}
}

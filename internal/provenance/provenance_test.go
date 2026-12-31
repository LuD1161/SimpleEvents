package provenance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func goodRecord() Record {
	return Record{
		ID: "okta-real", Kind: KindCapture, Source: "okta", Files: []string{"records.json"},
		Summary: "records", Tenant: "dedicated developer org, synthetic users", Recipe: "admin API run",
		Captured: "2026-12-01", FormatVersion: "System Log API v1", Outcomes: []string{"SUCCESS"},
		Scrub: "consistent placeholder mapping", Reviewed: "2026-12-02", ReviewEveryDays: 90, NextReviewDue: "2027-03-02",
	}
}

func joined(errs []error) string {
	var s []string
	for _, e := range errs {
		s = append(s, e.Error())
	}
	return strings.Join(s, "\n")
}

func TestValidateAcceptsAGoodFile(t *testing.T) {
	f := File{Schema: Schema, Fixtures: []Record{goodRecord()}}
	if errs := f.Validate(); len(errs) != 0 {
		t.Fatal(joined(errs))
	}
	syn := Record{ID: "s", Kind: KindSynthetic, Source: "aws", Files: []string{"*.yaml"}, Summary: "x", Recipe: "written by hand",
		Captured: "2026-12-01", Reviewed: "2026-12-01", ReviewEveryDays: 180, NextReviewDue: "2027-05-30"}
	if errs := (File{Schema: Schema, Fixtures: []Record{syn}}).Validate(); len(errs) != 0 {
		t.Fatal(joined(errs))
	}
}

func TestValidateRejects(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*File)
		want string
	}{
		{"schema", func(f *File) { f.Schema = 2 }, "schema is 2"},
		{"no fixtures", func(f *File) { f.Fixtures = nil }, "no fixtures"},
		{"empty id", func(f *File) { f.Fixtures[0].ID = "" }, "fixtures[0]: id is empty"},
		{"duplicate id", func(f *File) { f.Fixtures = append(f.Fixtures, f.Fixtures[0]) }, "duplicate id"},
		{"kind", func(f *File) { f.Fixtures[0].Kind = "real" }, `kind "real"`},
		{"tenant", func(f *File) { f.Fixtures[0].Tenant = " " }, "tenant is required"},
		{"format", func(f *File) { f.Fixtures[0].FormatVersion = "" }, "format_version is required"},
		{"scrub", func(f *File) { f.Fixtures[0].Scrub = "" }, "scrub is required"},
		{"recipe", func(f *File) { f.Fixtures[0].Recipe = "" }, "recipe is required"},
		{"outcomes", func(f *File) { f.Fixtures[0].Outcomes = nil }, "outcomes is required"},
		{"files", func(f *File) { f.Fixtures[0].Files = nil }, "files is empty"},
		{"abs pattern", func(f *File) { f.Fixtures[0].Files = []string{"/etc/x"} }, "must be a relative path"},
		{"dotdot pattern", func(f *File) { f.Fixtures[0].Files = []string{"../x"} }, "must be a relative path"},
		{"bad glob", func(f *File) { f.Fixtures[0].Files = []string{"[x"} }, "must be a relative path"},
		{"captured", func(f *File) { f.Fixtures[0].Captured = "Dec 1" }, "captured \"Dec 1\""},
		{"reviewed", func(f *File) { f.Fixtures[0].Reviewed = "" }, "reviewed \"\""},
		{"order", func(f *File) { f.Fixtures[0].Captured = "2026-12-03" }, "before captured"},
		{"interval", func(f *File) { f.Fixtures[0].ReviewEveryDays = 91; f.Fixtures[0].NextReviewDue = "2027-03-03" }, "outside 1..90"},
		{"zero interval", func(f *File) { f.Fixtures[0].ReviewEveryDays = 0 }, "outside 1..90"},
		{"due", func(f *File) { f.Fixtures[0].NextReviewDue = "2027-03-03" }, "want 2027-03-02"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := File{Schema: Schema, Fixtures: []Record{goodRecord()}}
			tc.edit(&f)
			if got := joined(f.Validate()); !strings.Contains(got, tc.want) {
				t.Fatalf("errors %q do not mention %q", got, tc.want)
			}
		})
	}
}

func TestOverdueAndLatestReview(t *testing.T) {
	r := goodRecord()
	bad := goodRecord()
	bad.ID, bad.NextReviewDue = "unparsed", "soon"
	f := File{Schema: Schema, Fixtures: []Record{r, bad}}
	if errs := f.Overdue(time.Date(2027, 3, 2, 0, 0, 0, 0, time.UTC)); len(errs) != 0 {
		t.Fatalf("due today is not overdue: %v", errs)
	}
	errs := f.Overdue(time.Date(2027, 3, 3, 0, 0, 0, 0, time.UTC))
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "okta-real: review was due 2027-03-02") {
		t.Fatalf("got %v", errs)
	}
	if got := LatestReview([]File{f, {}}).Format(dateLayout); got != "2026-12-02" {
		t.Fatalf("LatestReview = %s", got)
	}
	if !LatestReview(nil).IsZero() {
		t.Fatal("LatestReview(nil) is not zero")
	}
}

func TestParse(t *testing.T) {
	if _, err := Parse([]byte(`{"schema":1,"fixtures":[],"extra":1}`)); err == nil {
		t.Error("unknown field accepted")
	}
	if _, err := Parse([]byte(`{"schema":1} {}`)); err == nil {
		t.Error("trailing data accepted")
	}
	if _, err := Parse([]byte(`{`)); err == nil {
		t.Error("broken JSON accepted")
	}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeProvenance(t *testing.T, dir string, f File) {
	t.Helper()
	b, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, FileName), string(b))
}

func TestCheckAndCoverage(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "records.json"), "[]")
	write(t, filepath.Join(dir, "README.md"), "notes")
	write(t, filepath.Join(dir, "drift", "a.yaml"), "x")
	r := goodRecord()
	syn := Record{ID: "drift", Kind: KindSynthetic, Source: "aws", Files: []string{"drift/*.yaml"}, Summary: "x", Recipe: "by hand",
		Captured: "2026-12-01", Reviewed: "2026-12-01", ReviewEveryDays: 180, NextReviewDue: "2027-05-30"}
	writeProvenance(t, dir, File{Schema: Schema, Fixtures: []Record{r, syn}})
	if _, errs := Check(dir); len(errs) != 0 {
		t.Fatal(joined(errs))
	}

	// An unlisted file, a pattern that matches nothing, a file two records claim and a leaked address.
	write(t, filepath.Join(dir, "extra.json"), "[]")
	dup := syn
	dup.ID, dup.Files = "dup", []string{"drift/a.yaml", "gone.json"}
	r.Summary = "captured from 10.1.2.3"
	writeProvenance(t, dir, File{Schema: Schema, Fixtures: []Record{r, syn, dup}})
	_, errs := Check(dir)
	got := joined(errs)
	for _, want := range []string{
		"extra.json: no provenance record lists this file",
		"drift/a.yaml: listed by more than one pattern (drift, dup)",
		`dup: file pattern "gone.json" matches no file`,
		"real-looking identifier in PROVENANCE.json: IP address 10.1.2.3",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}

	if _, errs := Check(t.TempDir()); len(errs) != 1 || !strings.Contains(errs[0].Error(), FileName) {
		t.Errorf("missing file: %v", errs)
	}
	broken := t.TempDir()
	write(t, filepath.Join(broken, FileName), "{")
	if _, errs := Check(broken); len(errs) != 1 {
		t.Errorf("broken file: %v", errs)
	}
	if _, err := (File{}).Coverage(filepath.Join(dir, "missing")); err == nil {
		t.Error("Coverage of a missing directory did not fail")
	}
}

func TestDiscover(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"sources/okta/testdata/real", "sources/aws/apidata", "sources/_template/testdata", "corpus", "sdk/ctmodel/models"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(root, "sources/gcp/testdata"), "a file, not a directory")
	dirs, err := Discover(root)
	if err != nil {
		t.Fatal(err)
	}
	var rel []string
	for _, d := range dirs {
		r, _ := filepath.Rel(root, d)
		rel = append(rel, filepath.ToSlash(r))
	}
	if got, want := strings.Join(rel, ","), "corpus,sdk/ctmodel/models,sources/aws/apidata,sources/okta/testdata"; got != want {
		t.Fatalf("Discover = %s, want %s", got, want)
	}
	if _, err := Discover("[bad"); err == nil {
		t.Error("bad glob root accepted")
	}
}

func TestLeaks(t *testing.T) {
	clean := `{"a":"user1@example.com admin@sub.example.org 192.0.2.10 198.51.100.7 203.0.113.9 0.0.0.0/0 127.0.0.1",
	 "b":"arn:aws:iam::111111111111:role/x 123456789012 example.okta.com developer.okta.com cloudtrail.amazonaws.com",
	 "c":"projects/se-capture-example update_required_approving_review_count route53resolver 1.08 999.1.2.3 aws-api-run-ec2-instance-connect-and-more google.cloud.audit.AuditLog",
	 "d":["github.com/DataDog/stratus-red-team", "flaws.cloud", 3, true, null]}`
	if l := Leaks([]byte(clean)); len(l) != 0 {
		t.Fatalf("clean document flagged: %v", l)
	}
	dirty := `{"x":"alice@acme-corp.com 10.0.0.1 arn:aws:iam::749300000001:role/x 6f1c2d3e-0000-4000-8000-123456789abc",
	 "y":["AKIAABCDEFGHIJKLMNOP", "tok A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7", "acme.okta.com", "intranet.acme.io", "0123456789abcdef0123456789abcdef"],
	 "projects/prod-billing-7": "key"}`
	got := strings.Join(Leaks([]byte(dirty)), "\n")
	for _, want := range []string{
		"email alice@acme-corp.com", "IP address 10.0.0.1", "12-digit account id 749300000001", "UUID 6f1c2d3e",
		"AWS key or principal id AKIAABCDEFGHIJKLMNOP", "opaque token A1b2C3d4", "tenant host acme.okta.com",
		"host name intranet.acme.io", "opaque token 0123456789abcdef", "host name acme-corp.com", "GCP project prod-billing-7",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if l := Leaks([]byte("{")); len(l) != 1 || !strings.HasPrefix(l[0], "not JSON") {
		t.Errorf("broken JSON: %v", l)
	}
}

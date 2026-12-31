// Package provenance reads and checks the PROVENANCE.json records that describe where each set of checked-in
// fixtures came from: the synthetic tenant it was captured in, what was done to produce it, when, against which
// vendor API or log format version, which outcomes it exercises, how it was scrubbed, and when it is next due for
// review.
//
// Fixture tests compare generated records with these files, so a test can pass while the vendor's format has
// moved on. The records make a fixture's age and scope visible, and the review cadence makes someone look at it
// again before it goes stale. See docs/fixture-provenance.md.
package provenance

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// FileName is the name of the provenance record in each fixture directory.
const FileName = "PROVENANCE.json"

// Schema is the version of the PROVENANCE.json format this package reads.
const Schema = 1

// The kinds of fixture set. A capture comes from a dedicated test tenant or account; a public set is derived
// from a third-party dataset or model; a synthetic set is written or generated in this repository.
const (
	KindCapture   = "capture"
	KindPublic    = "public"
	KindSynthetic = "synthetic"
)

// MaxReviewDays is the longest review interval allowed per kind. Captures drift with the vendor, so they are
// looked at most often; public datasets are frozen releases; synthetic sets only drift with this repository.
var MaxReviewDays = map[string]int{
	KindCapture:   90,
	KindPublic:    365,
	KindSynthetic: 180,
}

const dateLayout = "2006-01-02"

// File is one PROVENANCE.json.
type File struct {
	Schema   int      `json:"schema"`
	Fixtures []Record `json:"fixtures"`
}

// Record describes one fixture set: the files it covers and where they came from.
type Record struct {
	ID              string   `json:"id"`
	Kind            string   `json:"kind"`
	Source          string   `json:"source"`
	Files           []string `json:"files"`
	Summary         string   `json:"summary"`
	Tenant          string   `json:"tenant,omitempty"`
	Recipe          string   `json:"recipe"`
	Captured        string   `json:"captured"`
	FormatVersion   string   `json:"format_version,omitempty"`
	Outcomes        []string `json:"outcomes,omitempty"`
	Scrub           string   `json:"scrub,omitempty"`
	Reviewed        string   `json:"reviewed"`
	ReviewEveryDays int      `json:"review_every_days"`
	NextReviewDue   string   `json:"next_review_due"`
}

// Parse decodes a PROVENANCE.json strictly: unknown fields and trailing data are errors.
func Parse(b []byte) (File, error) {
	var f File
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return File{}, err
	}
	if dec.More() {
		return File{}, errors.New("trailing data after the provenance object")
	}
	return f, nil
}

func date(s string) (time.Time, error) { return time.Parse(dateLayout, s) }

// Validate checks the fields of every record: required fields per kind, dates, the review interval and its due
// date, and unique ids.
func (f File) Validate() []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if f.Schema != Schema {
		bad("schema is %d, want %d", f.Schema, Schema)
	}
	if len(f.Fixtures) == 0 {
		bad("no fixtures listed")
	}
	seen := map[string]bool{}
	for i, r := range f.Fixtures {
		name := r.ID
		if name == "" {
			name = fmt.Sprintf("fixtures[%d]", i)
			bad("%s: id is empty", name)
		} else if seen[r.ID] {
			bad("%s: duplicate id", name)
		}
		seen[r.ID] = true
		maxDays, ok := MaxReviewDays[r.Kind]
		if !ok {
			bad("%s: kind %q is not one of capture, public, synthetic", name, r.Kind)
		}
		required := map[string]string{"source": r.Source, "summary": r.Summary, "recipe": r.Recipe}
		if r.Kind == KindCapture || r.Kind == KindPublic {
			required["format_version"] = r.FormatVersion
			required["scrub"] = r.Scrub
		}
		if r.Kind == KindCapture {
			required["tenant"] = r.Tenant
		}
		for _, k := range sortedKeys(required) {
			if strings.TrimSpace(required[k]) == "" {
				bad("%s: %s is required for a %s set", name, k, r.Kind)
			}
		}
		if (r.Kind == KindCapture || r.Kind == KindPublic) && len(r.Outcomes) == 0 {
			bad("%s: outcomes is required for a %s set", name, r.Kind)
		}
		if len(r.Files) == 0 {
			bad("%s: files is empty", name)
		}
		for _, p := range r.Files {
			if _, err := filepath.Match(p, ""); err != nil || p == "" || filepath.IsAbs(p) || strings.Contains(p, "..") {
				bad("%s: file pattern %q must be a relative path or glob inside the directory", name, p)
			}
		}
		captured, errC := date(r.Captured)
		if errC != nil {
			bad("%s: captured %q is not a YYYY-MM-DD date", name, r.Captured)
		}
		reviewed, errR := date(r.Reviewed)
		if errR != nil {
			bad("%s: reviewed %q is not a YYYY-MM-DD date", name, r.Reviewed)
		}
		if errC == nil && errR == nil && reviewed.Before(captured) {
			bad("%s: reviewed %s is before captured %s", name, r.Reviewed, r.Captured)
		}
		if r.ReviewEveryDays < 1 || (ok && r.ReviewEveryDays > maxDays) {
			bad("%s: review_every_days %d is outside 1..%d for a %s set", name, r.ReviewEveryDays, maxDays, r.Kind)
		}
		if errR == nil {
			if want := reviewed.AddDate(0, 0, r.ReviewEveryDays).Format(dateLayout); r.NextReviewDue != want {
				bad("%s: next_review_due is %q, want %s (reviewed + review_every_days)", name, r.NextReviewDue, want)
			}
		}
	}
	return errs
}

// Overdue lists the records whose next review is before asOf.
func (f File) Overdue(asOf time.Time) []error {
	var errs []error
	for _, r := range f.Fixtures {
		due, err := date(r.NextReviewDue)
		if err != nil {
			continue // Validate reports it
		}
		if due.Before(asOf) {
			errs = append(errs, fmt.Errorf("%s: review was due %s (as of %s); re-capture or re-review it, then move reviewed and next_review_due",
				r.ID, r.NextReviewDue, asOf.Format(dateLayout)))
		}
	}
	return errs
}

// LatestReview is the most recent reviewed date across files, or the zero time when none parses.
func LatestReview(files []File) time.Time {
	var latest time.Time
	for _, f := range files {
		for _, r := range f.Fixtures {
			if t, err := date(r.Reviewed); err == nil && t.After(latest) {
				latest = t
			}
		}
	}
	return latest
}

// Coverage checks that every fixture file under dir is listed by exactly one record and that every pattern
// matches at least one file. PROVENANCE.json itself and Markdown notes are not fixtures.
func (f File) Coverage(dir string) ([]error, error) {
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Name() == FileName || strings.HasSuffix(d.Name(), ".md") {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	var errs []error
	used := map[string]bool{}
	for _, file := range files {
		var owners []string
		for _, r := range f.Fixtures {
			for _, p := range r.Files {
				if ok, _ := filepath.Match(p, file); ok {
					owners = append(owners, r.ID)
					used[r.ID+"\x00"+p] = true
				}
			}
		}
		switch len(owners) {
		case 0:
			errs = append(errs, fmt.Errorf("%s: no provenance record lists this file", file))
		case 1:
		default:
			errs = append(errs, fmt.Errorf("%s: listed by more than one pattern (%s)", file, strings.Join(owners, ", ")))
		}
	}
	for _, r := range f.Fixtures {
		for _, p := range r.Files {
			if !used[r.ID+"\x00"+p] {
				errs = append(errs, fmt.Errorf("%s: file pattern %q matches no file", r.ID, p))
			}
		}
	}
	return errs, nil
}

// Check reads dir/PROVENANCE.json and runs every check but the overdue one: parse, fields, file coverage and
// the identifier scan.
func Check(dir string) (File, []error) {
	b, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		return File{}, []error{fmt.Errorf("%s: %w", dir, err)}
	}
	f, err := Parse(b)
	if err != nil {
		return File{}, []error{fmt.Errorf("%s: %w", filepath.Join(dir, FileName), err)}
	}
	errs := f.Validate()
	cov, err := f.Coverage(dir)
	if err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, cov...)
	for _, l := range Leaks(b) {
		errs = append(errs, fmt.Errorf("real-looking identifier in %s: %s", FileName, l))
	}
	return f, errs
}

// Discover lists the fixture directories under a SimpleEvents checkout: every sources/<name>/testdata and
// sources/<name>/apidata directory, every sdk/<name>/models directory (data an SDK package embeds), and corpus/. Template folders (names starting with an underscore) are
// skipped, as ./... skips them.
func Discover(root string) ([]string, error) {
	var dirs []string
	for _, pattern := range []string{"sources/*/testdata", "sources/*/apidata", "sdk/*/models"} {
		m, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(pattern)))
		if err != nil {
			return nil, err
		}
		for _, d := range m {
			if strings.HasPrefix(filepath.Base(filepath.Dir(d)), "_") {
				continue
			}
			if st, err := os.Stat(d); err == nil && st.IsDir() {
				dirs = append(dirs, d)
			}
		}
	}
	if st, err := os.Stat(filepath.Join(root, "corpus")); err == nil && st.IsDir() {
		dirs = append(dirs, filepath.Join(root, "corpus"))
	}
	sort.Strings(dirs)
	return dirs, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

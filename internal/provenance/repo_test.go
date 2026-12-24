package provenance

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The overdue check needs a date. A normal run must not depend on the wall clock (the suite is deterministic),
// so by default it uses the most recent reviewed date across the repository: a set left behind while others
// were refreshed fails, and nothing turns red on its own overnight. The scheduled CI job sets
// SIMPLE_EVENTS_PROVENANCE_ASOF=today to compare with the real date; a YYYY-MM-DD value pins any other date.
// SIMPLE_EVENTS_PROVENANCE_DIR checks one other directory instead of this repository's fixture directories,
// such as a private store of full captures that uses the same format.
const (
	envAsOf = "SIMPLE_EVENTS_PROVENANCE_ASOF"
	envDir  = "SIMPLE_EVENTS_PROVENANCE_DIR"
)

func asOf(t *testing.T, files []File, value string, now time.Time) time.Time {
	t.Helper()
	switch value {
	case "":
		return LatestReview(files)
	case "today":
		y, m, d := now.UTC().Date()
		return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	}
	d, err := date(value)
	if err != nil {
		t.Fatalf("%s=%q: want today or YYYY-MM-DD", envAsOf, value)
	}
	return d
}

func TestFixtureProvenance(t *testing.T) {
	dirs := []string{os.Getenv(envDir)}
	if dirs[0] == "" {
		var err error
		dirs, err = Discover(filepath.Join("..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		if len(dirs) == 0 {
			t.Fatal("no fixture directories found")
		}
	}
	var files []File
	for _, dir := range dirs {
		f, errs := Check(dir)
		for _, err := range errs {
			t.Errorf("%s: %v", dir, err)
		}
		files = append(files, f)
	}
	when := asOf(t, files, os.Getenv(envAsOf), time.Now())
	t.Logf("fixture directories: %d, review dates checked as of %s", len(dirs), when.Format(dateLayout))
	for i, f := range files {
		for _, err := range f.Overdue(when) {
			t.Errorf("%s: %v", dirs[i], err)
		}
	}
}

func TestAsOf(t *testing.T) {
	files := []File{{Fixtures: []Record{{Reviewed: "2026-01-02"}, {Reviewed: "2026-03-04"}, {Reviewed: "bad"}}}}
	now := time.Date(2026, 5, 6, 23, 59, 0, 0, time.FixedZone("x", -8*3600))
	for _, tc := range []struct{ in, want string }{{"", "2026-03-04"}, {"today", "2026-05-07"}, {"2026-07-08", "2026-07-08"}} {
		if got := asOf(t, files, tc.in, now).Format(dateLayout); got != tc.want {
			t.Errorf("asOf(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

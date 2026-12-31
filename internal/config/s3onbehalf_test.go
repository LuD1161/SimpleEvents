package config

import (
	"slices"
	"strings"
	"testing"
)

// TestS3OnBehalfDefaults: the block is optional; left out, or with a key left out, each key has its default, and
// a key that is set wins.
func TestS3OnBehalfDefaults(t *testing.T) {
	var none *AWSS3OnBehalf
	if none.Minutes() != DefaultS3OnBehalfSessionMinutes || none.Count() != DefaultS3OnBehalfSessions || !slices.Equal(none.Keys(), DefaultS3ObjectKeys) {
		t.Fatalf("nil block: %v minutes, %v sessions, %v keys", none.Minutes(), none.Count(), none.Keys())
	}
	if d := Default().AWS.Baseline.S3OnBehalf; d.Minutes() != 15 || d.Count() != 64 || len(d.Keys()) != len(DefaultS3ObjectKeys) {
		t.Fatalf("built-in default: %v minutes, %v sessions, %d keys", d.Minutes(), d.Count(), len(d.Keys()))
	}
	empty := &AWSS3OnBehalf{}
	if empty.Minutes() != 15 || empty.Count() != 64 || !slices.Equal(empty.Keys(), DefaultS3ObjectKeys) {
		t.Fatal("empty block does not take the defaults")
	}
	m, n := 60.0, 3
	set := &AWSS3OnBehalf{SessionMinutes: &m, Sessions: &n, ObjectKeys: []string{"a/{uuid}"}}
	if set.Minutes() != 60 || set.Count() != 3 || !slices.Equal(set.Keys(), []string{"a/{uuid}"}) {
		t.Fatalf("override: %v minutes, %v sessions, %v keys", set.Minutes(), set.Count(), set.Keys())
	}
	for _, k := range DefaultS3ObjectKeys {
		if r := s3KeyRest(k); r == "" || slices.Contains([]rune(r), '{') {
			t.Fatalf("default template %q has an unknown placeholder", k)
		}
	}
}

// TestS3OnBehalfLoads: the block decodes from a configuration file with every key, and a bad value is an error
// that names the key.
func TestS3OnBehalfLoads(t *testing.T) {
	const line = "    # s3_on_behalf:"
	d := string(DefaultYAML())
	if strings.Count(d, line) != 1 {
		t.Fatalf("default.yaml has %q %d times, want once", line, strings.Count(d, line))
	}
	block := func(minutes string) []byte {
		return []byte(strings.Replace(d, line, "    s3_on_behalf:\n      session_minutes: "+minutes+
			"\n      sessions: 8\n      object_keys: [\"logs/{yyyy}/{mm}/{dd}/{hh}/{part}-{uuid}.gz\"]\n    #", 1))
	}
	c, err := Parse("test.yaml", block("30"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	b := c.AWS.Baseline.S3OnBehalf
	if b.Minutes() != 30 || b.Count() != 8 || !slices.Equal(b.Keys(), []string{"logs/{yyyy}/{mm}/{dd}/{hh}/{part}-{uuid}.gz"}) {
		t.Fatalf("decoded %v minutes, %v sessions, %v keys", b.Minutes(), b.Count(), b.Keys())
	}
	if _, err := Parse("test.yaml", block("3000"), Options{}); err == nil || !strings.Contains(err.Error(), "aws.baseline.s3_on_behalf.session_minutes") {
		t.Fatalf("session_minutes 3000 accepted or unnamed: %v", err)
	}
}

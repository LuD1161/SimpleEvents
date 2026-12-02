package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/ui"
)

// Help wraps every line to the width it is given, with descriptions indented under their flag.
func TestHelpWrapsToWidth(t *testing.T) {
	env := &Env{Registry: coreRegistry()}
	for _, c := range Commands(env) {
		for _, width := range []int{60, 100} {
			var b bytes.Buffer
			c.writeUsage(&b, ui.Style{Width: width}, false)
			for _, ln := range strings.Split(b.String(), "\n") {
				// A flag wider than its column, the usage synopsis (a command to copy whole), or one unbreakable word
				// may pass the width; nothing else does.
				if len(ln) > width && strings.Contains(strings.TrimSpace(ln), " ") && !strings.HasPrefix(ln, "  --") &&
					!strings.HasPrefix(ln, "  simple-events ") {
					t.Errorf("%s at %d: %d columns: %q", c.Name, width, len(ln), ln)
				}
			}
		}
	}
}

func TestClosest(t *testing.T) {
	names := []string{"generate", "replay", "scenarios", "world", "config", "score", "completion"}
	for word, want := range map[string][]string{
		"genrate": {"generate"}, "gen": {"generate"}, "socre": {"score"}, "wrold": {"world"}, "xyz": nil, "scor": {"score"},
	} {
		if got := closest(word, names); !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", word, got, want)
		}
	}
	if editDistance("abc", "abc") != 0 || editDistance("ab", "ba") != 1 || editDistance("", "abc") != 3 {
		t.Fatal("editDistance")
	}
}

// generate's help puts the HTTP flags in their own section, after the main ones, and the root help lists the
// logging flags once.
func TestHelpSections(t *testing.T) {
	r := run(t, "generate", "--help")
	main, http, ok := strings.Cut(r.out, "Sending to a SIEM")
	if !ok || !strings.Contains(main, "--seed N") || strings.Contains(main, "--http-rps") || !strings.Contains(http, "--http-format NAME") ||
		strings.Contains(r.out, "--elastic-index") || strings.Contains(r.out, "--hec-sourcetype") {
		t.Fatalf("%s", r.out)
	}
	if r := run(t, "--help"); strings.Count(r.out, "--log-level LEVEL") != 1 || !strings.Contains(r.out, "Global flags") {
		t.Fatalf("%s", r.out)
	}
}

// --color always styles help and the score report; never, and the default for a non-terminal, keep them plain.
func TestColorFlag(t *testing.T) {
	if r := run(t, "generate", "--help", "--color", "always"); !strings.Contains(r.out, "\x1b[1mFlags:\x1b[0m") {
		t.Fatalf("%q", r.out)
	}
	for _, args := range [][]string{{"generate", "--help"}, {"generate", "--help", "--color=never"}} {
		if r := run(t, args...); strings.Contains(r.out, "\x1b[") {
			t.Fatalf("%v: %q", args, r.out)
		}
	}
	if r := run(t, "scenarios", "--color", "always"); !strings.Contains(r.out, "\x1b[2mSCENARIO") {
		t.Fatalf("%q", r.out)
	}
	if r := run(t, "scenarios", "--color", "sometimes"); r.code != 2 || !strings.Contains(r.err, "--color must be auto, always or never") {
		t.Fatalf("%+v", r)
	}
	if r := run(t, "generate", "--bogus", "--color", "always"); strings.Contains(r.err, "\x1b[") {
		t.Fatalf("error before the flags are parsed is plain: %q", r.err)
	}
	r := run(t, "generate", "-n", "50", "--sources", "example=1", "--end", fixed, "--duplicates", "0.5", "--color", "always")
	if !strings.Contains(r.err, "\x1b[1;33mwarning:\x1b[0m") {
		t.Fatalf("warning label not styled: %q", r.err)
	}
}

// Every flag has a one-line summary for -h, and at the default width each fits on one line with its default
// (except --sources, whose default mix is long, and a flag wider than the flag column).
func TestShortHelp(t *testing.T) {
	for _, c := range Commands(&Env{Registry: coreRegistry()}) {
		for _, s := range append(slices.Clone(c.Specs), logSpecs...) {
			_, own := shortHelp[c.Name+"."+s.Long]
			if _, shared := shortHelp[s.Long]; !own && !shared {
				t.Errorf("%s --%s has no short help in shortHelp", c.Name, s.Long)
			}
		}
		var b bytes.Buffer
		c.writeUsage(&b, ui.Style{Width: ui.DefaultWidth}, true)
		out := b.String()
		if !strings.Contains(strings.Join(strings.Fields(out), " "), "Run `simple-events "+c.Name+" --help` for the full description of each flag") {
			t.Errorf("%s -h lacks the pointer to --help:\n%s", c.Name, out)
		}
		if strings.Contains(out, "\n\n  -") {
			t.Errorf("%s -h has blank lines between flags:\n%s", c.Name, out)
		}
		for _, ln := range strings.Split(out, "\n") {
			if strings.HasPrefix(ln, strings.Repeat(" ", flagColumn)) && !strings.Contains(ln, "aws=") && !strings.Contains(ln, "(default 1s)") {
				t.Errorf("%s -h wraps a flag's summary: %q", c.Name, ln)
			}
		}
	}
	short, long := run(t, "generate", "-h"), run(t, "generate", "--help")
	if short.code != 0 || long.code != 0 || len(short.out) >= len(long.out) || !strings.Contains(strings.Join(strings.Fields(long.out), " "), "the default comes from delivery.duplicates") ||
		strings.Contains(short.out, "the default comes from") {
		t.Fatalf("-h:\n%s\n--help:\n%s", short.out, long.out)
	}
	if r := run(t, "-h"); !strings.Contains(r.out, "-h` for a command's flags, one line each") {
		t.Fatal(r.out)
	}
	for args, want := range map[string]bool{"-h": true, "generate -h": true, "--help": false, "-h --help": false, "x -- -h": false, "": false} {
		if got := wantsShortHelp(strings.Fields(args)); got != want {
			t.Errorf("%q: %v", args, got)
		}
	}
}

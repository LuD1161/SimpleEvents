package ui

import (
	"bytes"
	"os"
	"slices"
	"testing"
)

func TestStyleOnAndOff(t *testing.T) {
	on, off := Style{Color: true}, Style{}
	for _, c := range []struct {
		f    func(Style, string) string
		code string
	}{{Style.Bold, "1"}, {Style.Dim, "2"}, {Style.Red, "31"}, {Style.Green, "32"}, {Style.Yellow, "33"},
		{Style.BoldRed, "1;31"}, {Style.BoldYellow, "1;33"}, {Style.BoldGreen, "1;32"}} {
		if got := c.f(on, "x"); got != "\x1b["+c.code+"mx\x1b[0m" {
			t.Errorf("%s: %q", c.code, got)
		}
		if got := c.f(off, "x"); got != "x" {
			t.Errorf("%s off: %q", c.code, got)
		}
		if got := c.f(on, ""); got != "" {
			t.Errorf("%s empty: %q", c.code, got)
		}
	}
}

func TestVisibleLenAndPad(t *testing.T) {
	s := Style{Color: true}.Green("1.000")
	if VisibleLen(s) != 5 || VisibleLen("héllo") != 5 {
		t.Fatal(VisibleLen(s))
	}
	if got := PadLeft(s, 7); got != "  "+s {
		t.Fatalf("%q", got)
	}
	if got := PadRight(s, 7); got != s+"  " {
		t.Fatalf("%q", got)
	}
	if PadLeft("abcdef", 3) != "abcdef" {
		t.Fatal("pad must not cut")
	}
}

func TestWrap(t *testing.T) {
	if got := Wrap("aa bb cc dd", 5); !slices.Equal(got, []string{"aa bb", "cc dd"}) {
		t.Fatal(got)
	}
	if got := Wrap("averyveryverylongword x", 5); !slices.Equal(got, []string{"averyveryverylongword", "x"}) {
		t.Fatal(got)
	}
	if got := Wrap("  ", 5); got != nil {
		t.Fatal(got)
	}
	if got := Wrap(" a  b ", 0); !slices.Equal(got, []string{"a b"}) {
		t.Fatal(got)
	}
	if got := Wrap(" ", 0); got != nil {
		t.Fatal(got)
	}
}

// COLUMNS sets the width, kept within bounds; without it a pipe or file gets the default.
func TestWidth(t *testing.T) {
	t.Setenv("COLUMNS", "")
	if w := Width(&bytes.Buffer{}); w != DefaultWidth {
		t.Fatal(w)
	}
	f := tempFile(t)
	if w := Width(f); w != DefaultWidth {
		t.Fatal(w)
	}
	for v, want := range map[string]int{"80": 80, "20": MinWidth, "500": MaxWidth, "abc": DefaultWidth} {
		t.Setenv("COLUMNS", v)
		if w := Width(&bytes.Buffer{}); w != want {
			t.Errorf("COLUMNS=%s: %d, want %d", v, w, want)
		}
	}
}

// Colour is on for always, off for never, and off in auto for anything that is not a terminal.
func TestFor(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	f := tempFile(t)
	if IsTerminal(f) {
		t.Fatal("a file is not a terminal")
	}
	for _, c := range []struct {
		w    any
		mode string
		want bool
	}{{f, ColorAlways, true}, {f, ColorNever, false}, {f, ColorAuto, false}, {f, "", false}, {&bytes.Buffer{}, ColorAuto, false},
		{&bytes.Buffer{}, ColorAlways, true}} {
		var st Style
		switch w := c.w.(type) {
		case *os.File:
			st = For(w, c.mode)
		case *bytes.Buffer:
			st = For(w, c.mode)
		}
		if st.Color != c.want || st.Width == 0 {
			t.Errorf("%T %q: %+v", c.w, c.mode, st)
		}
	}
}

func tempFile(t *testing.T) *os.File {
	f, err := os.CreateTemp(t.TempDir(), "x")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

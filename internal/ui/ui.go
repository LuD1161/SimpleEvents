// Package ui styles the text simple-events prints for people: bold section titles, dim notes, and colour that
// carries meaning (green passes, red fails, yellow is uncertain). Styling is on only for a terminal, never for a
// pipe or a file, and never when NO_COLOR is set (https://no-color.org), unless --color always asks for it.
// Anything a program reads (--json, --log-format json, events, labels) is never styled.
package ui

import (
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Color modes of the --color flag.
const (
	ColorAuto   = "auto"
	ColorAlways = "always"
	ColorNever  = "never"
)

// ColorModes lists the --color values in help order.
var ColorModes = []string{ColorAuto, ColorAlways, ColorNever}

// Width bounds: COLUMNS when the shell exports it, else the width of the terminal, else DefaultWidth (a pipe or a
// file). The result is kept between MinWidth and MaxWidth so a very narrow or very wide window still gives
// readable lines.
const (
	DefaultWidth = 100
	MinWidth     = 60
	MaxWidth     = 120
)

// Style turns styling on or off and carries the width to wrap prose to. The zero value is plain text at
// DefaultWidth semantics left to the caller (Width 0 means no wrapping).
type Style struct {
	Color bool
	Width int
}

// Plain is unstyled output that is not wrapped.
var Plain = Style{}

// For returns the style for writing to w under the --color mode: colour when mode is always, or when it is auto,
// w is a terminal, NO_COLOR is unset or empty, and TERM is not dumb.
func For(w io.Writer, mode string) Style {
	f, _ := w.(*os.File)
	on := false
	switch mode {
	case ColorAlways:
		on = true
	case ColorAuto, "":
		on = f != nil && IsTerminal(f) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	}
	return Style{Color: on, Width: Width(w)}
}

// Width is the column count to wrap text for w to.
func Width(w io.Writer) int {
	n := 0
	if v, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && v > 0 {
		n = v
	} else if f, ok := w.(*os.File); ok {
		n = terminalColumns(f)
	}
	if n <= 0 {
		n = DefaultWidth
	}
	return min(max(n, MinWidth), MaxWidth)
}

// Columns is the width of the terminal f is attached to, unclamped, or 0 when it is not a terminal or does not
// report a size. A line redrawn in place must fit it exactly, so Width's bounds do not apply.
func Columns(f *os.File) int { return terminalColumns(f) }

// IsTerminal reports whether f is a terminal.
func IsTerminal(f *os.File) bool { return isTerminal(f) }

func (s Style) sgr(code, text string) string {
	if !s.Color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

// Bold is for section titles and the numbers that matter.
func (s Style) Bold(t string) string { return s.sgr("1", t) }

// Dim is for column headers, labels and notes: text to read after the data.
func (s Style) Dim(t string) string { return s.sgr("2", t) }

// Red marks a failure: a metric below its gate, a count that must be zero and is not.
func (s Style) Red(t string) string { return s.sgr("31", t) }

// Green marks a pass: a metric at or above its gate.
func (s Style) Green(t string) string { return s.sgr("32", t) }

// Yellow marks a result too uncertain to trust either way, and warnings.
func (s Style) Yellow(t string) string { return s.sgr("33", t) }

// BoldRed and BoldYellow are the diagnostic labels (error:, warning:).
func (s Style) BoldRed(t string) string { return s.sgr("1;31", t) }

// BoldYellow is the warning label.
func (s Style) BoldYellow(t string) string { return s.sgr("1;33", t) }

// BoldGreen is a passing summary.
func (s Style) BoldGreen(t string) string { return s.sgr("1;32", t) }

// Wrap breaks s into lines of at most width characters at spaces; a word longer than width gets a line of its own.
// Width 0 or less returns s as one line.
func Wrap(s string, width int) []string {
	if width <= 0 {
		if strings.TrimSpace(s) == "" {
			return nil
		}
		return []string{strings.Join(strings.Fields(s), " ")}
	}
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		switch {
		case line == "":
			line = word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) <= width:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// VisibleLen is the length of s on screen: its runes without the styling escape sequences.
func VisibleLen(s string) int {
	n := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && s[j] != 'm' {
				j++
			}
			i = j + 1
			continue
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
		n++
	}
	return n
}

// PadLeft right-aligns s in width columns, counting only its visible characters.
func PadLeft(s string, width int) string {
	return strings.Repeat(" ", max(width-VisibleLen(s), 0)) + s
}

// PadRight left-aligns s in width columns, counting only its visible characters.
func PadRight(s string, width int) string {
	return s + strings.Repeat(" ", max(width-VisibleLen(s), 0))
}

// Command gendocs writes the generated documentation: docs/cli.md (CLI reference), docs/label.schema.json (the
// label JSON Schema), docs/timeline.schema.json (the change-timeline row schema), docs/config.md and docs/config.schema.json (the configuration reference and schema, with
// the built-in default.yaml inside the reference), the scenarios table inside docs/scenarios.md, the NoEvent reasons
// table inside docs/scoring.md, and the "What's covered" table and the count badges inside README.md. Run it through
// `go generate ./...`.
// CI fails when the committed files differ from what it writes.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/cli"
	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/noevent"
	_ "github.com/LuD1161/SimpleEvents/sources/all"
)

const (
	begin = "<!-- BEGIN GENERATED: scenarios (go generate; do not edit) -->"
	end   = "<!-- END GENERATED: scenarios -->"

	neBegin = "<!-- BEGIN GENERATED: no-event reasons (go generate; do not edit) -->"
	neEnd   = "<!-- END GENERATED: no-event reasons -->"
)

func main() { os.Exit(gendocs(os.Args[1:], os.Stderr)) }

// gendocs runs the command with its arguments and returns the exit code: 0 on success, 1 when generation fails,
// 2 for bad flags.
func gendocs(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("gendocs", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "repository root")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := run(*root); err != nil {
		_, _ = fmt.Fprintln(stderr, "gendocs:", err)
		return 1
	}
	return 0
}

// checkCatalog is CatalogCoverage; tests of run's file handling replace it to skip the slow emission sweep.
var checkCatalog = CatalogCoverage

// coverageTable is CoverageTable; tests of run's file handling replace it to skip the sweep.
var coverageTable = CoverageTable

func run(root string) error {
	reg := core.Default
	if err := os.WriteFile(filepath.Join(root, "docs", "cli.md"), []byte(CLIReference(reg)), 0o644); err != nil {
		return err
	}
	if err := checkCatalog(reg); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "events.md"), []byte(EventsDoc(reg)), 0o644); err != nil {
		return err
	}
	schema, err := core.LabelSchema()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "label.schema.json"), schema, 0o644); err != nil {
		return err
	}
	tlSchema, err := core.TimelineSchema()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "timeline.schema.json"), tlSchema, 0o644); err != nil {
		return err
	}
	cfgSchema, err := config.Schema()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "config.schema.json"), cfgSchema, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "config.md"), []byte(config.Reference()), 0o644); err != nil {
		return err
	}
	large, err := config.LargeCompanyYAML()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(root, "docs", "examples"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "examples", "large-company.yaml"), large, 0o644); err != nil {
		return err
	}
	posture, err := config.PostureNoiseYAML()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "examples", "posture-noise.yaml"), posture, 0o644); err != nil {
		return err
	}
	if err := replaceInFile(filepath.Join(root, "docs", "scenarios.md"), begin, end, ScenarioTable(reg)); err != nil {
		return err
	}
	if err := replaceInFile(filepath.Join(root, "docs", "scoring.md"), neBegin, neEnd, NoEventTable()); err != nil {
		return err
	}
	cov, err := coverageTable(reg)
	if err != nil {
		return err
	}
	if err := replaceInFile(filepath.Join(root, "README.md"), covBegin, covEnd, cov); err != nil {
		return err
	}
	return replaceInFile(filepath.Join(root, "README.md"), badgeBegin, badgeEnd, Badges(reg))
}

// replaceInFile rewrites the generated block between begin and end in the file at path.
func replaceInFile(path, begin, end, body string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	out, err := replaceBetween(string(b), begin, end, body)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return os.WriteFile(path, []byte(out), 0o644)
}

// ReplaceBlock swaps the text between the generated-scenarios markers.
func ReplaceBlock(doc, body string) (string, error) { return replaceBetween(doc, begin, end, body) }

func replaceBetween(doc, begin, end, body string) (string, error) {
	i, j := strings.Index(doc, begin), strings.Index(doc, end)
	if i < 0 || j < i {
		return "", fmt.Errorf("markers %q and %q not found", begin, end)
	}
	return doc[:i+len(begin)] + "\n" + body + doc[j:], nil
}

// labelledOn draws a scenario several times and returns, per detection, the events that carry it, so the table
// says which step a detector is expected to flag. Events labelled in every draw are joined with "and"; when draws
// differ (a scenario that picks a variant, for example StopLogging or DeleteTrail) they are joined with "or".
func labelledOn(s core.Scenario) (on map[string]string, always map[string]bool) {
	union := map[string]map[string]bool{}
	every := map[string]map[string]bool{}
	always = map[string]bool{}
	const runs = 8
	seenIn := map[string]int{}
	c := core.NewCtx(17)
	for run := 0; run < runs; run++ {
		this := map[string]map[string]bool{}
		for _, e := range core.GenerateIncident(c, s, 1793491200, s.Name+"-doc") {
			rec, ok := e.Record.(map[string]any)
			if !ok {
				continue
			}
			id, ok := eventID(e.Source, rec)
			if !ok {
				continue
			}
			id = "`" + strings.TrimPrefix(strings.TrimPrefix(id, "AwsApiCall/"), "AwsConsoleSignIn/") + "`"
			for _, d := range e.Label.Detections {
				for _, m := range []map[string]map[string]bool{union, this} {
					if m[d] == nil {
						m[d] = map[string]bool{}
					}
					m[d][id] = true
				}
			}
		}
		for d := range this {
			seenIn[d]++
		}
		for d, ids := range union {
			if run == 0 {
				every[d] = maps.Clone(ids)
				continue
			}
			for id := range every[d] {
				if !this[d][id] {
					delete(every[d], id)
				}
			}
		}
	}
	on = map[string]string{}
	for d, n := range seenIn {
		always[d] = n == runs
	}
	for d, ids := range union {
		names := slices.Sorted(maps.Keys(ids))
		sep := " or "
		if len(every[d]) == len(ids) {
			sep = " and "
		}
		on[d] = strings.Join(names, sep)
	}
	return on, always
}

func esc(s string) string { return strings.ReplaceAll(s, "|", "\\|") }

// ScenarioTable renders every registered scenario.
func ScenarioTable(reg *core.Registry) string {
	var sb strings.Builder
	sb.WriteString("| Scenario | Class | Source | What happens | Should trigger, on which event | Technique |\n|---|---|---|---|---|---|\n")
	for _, s := range reg.Scenarios() {
		det := "none"
		on, always := labelledOn(s)
		var parts []string
		for _, d := range s.Detections {
			part := "`" + d + "`"
			if evs := on[d]; evs != "" {
				part += " on " + evs
			}
			if a := s.Anchors[d]; len(a) > 0 {
				var names []string
				for _, n := range a {
					names = append(names, "`"+strings.TrimPrefix(strings.TrimPrefix(n, "AwsApiCall/"), "AwsConsoleSignIn/")+"`")
				}
				part += " (also accepted on " + strings.Join(names, ", ") + ")"
			}
			parts = append(parts, part)
		}
		// A detection the scenario adds only for some resources (for example a managed one) is listed too, marked.
		for _, d := range slices.Sorted(maps.Keys(on)) {
			if !slices.Contains(s.Detections, d) {
				part := "`" + d + "` on " + on[d]
				if !always[d] {
					part += " (in some incidents, depending on the resource picked)"
				}
				parts = append(parts, part)
			}
		}
		if len(parts) > 0 {
			det = strings.Join(parts, "; ")
		}
		var tech []string
		if s.Stratus != "" {
			tech = append(tech, "Stratus `"+s.Stratus+"`")
		}
		if s.Attack != "" {
			tech = append(tech, "ATT&CK "+s.Attack)
		}
		t := "none"
		if len(tech) > 0 {
			t = strings.Join(tech, ", ")
		}
		fmt.Fprintf(&sb, "| `%s` | %s | `%s` | %s | %s | %s |\n", s.Name, s.Class, strings.ReplaceAll(s.Source, "+", "` + `"), esc(s.Summary), det, esc(t))
	}
	return sb.String()
}

// CLIReference renders docs/cli.md.
func CLIReference(reg *core.Registry) string {
	var sb strings.Builder
	sb.WriteString("<!-- Code generated by `go generate ./...` from the command definitions in internal/cli. DO NOT EDIT. -->\n\n")
	sb.WriteString("# simple-events CLI reference\n\n```\nsimple-events <command> [flags]\nsimple-events --version\n```\n\n")
	cmds := cli.Commands(&cli.Env{Registry: reg})
	sb.WriteString("| Command | What it does |\n|---|---|\n")
	for _, c := range cmds {
		fmt.Fprintf(&sb, "| [`%s`](#%s) | %s |\n", c.Name, c.Name, esc(c.Summary))
	}
	sb.WriteString("\nLong flags take two dashes (`--seed 1` or `--seed=1`) and one-letter aliases one (`-n 100`). Flags and positional arguments may be mixed. " +
		"`simple-events <command> -h` prints one line per flag; `--help` prints the full descriptions below.\n")
	sb.WriteString("\n## Global flags\n\nEvery command takes these, before or after its name, as in `simple-events -q generate`.\n")
	specTable(&sb, cli.GlobalSpecs())
	for _, c := range cmds {
		fmt.Fprintf(&sb, "\n## %s\n\n%s.\n\n```\nsimple-events %s\n```\n", c.Name, strings.ToUpper(c.Summary[:1])+c.Summary[1:], c.Usage)
		for _, sec := range c.Sections() {
			if sec.Title != "" {
				fmt.Fprintf(&sb, "\n%s:\n", sec.Title)
			}
			specTable(&sb, sec.Specs)
		}
	}
	return sb.String()
}

// specTable renders flags as a Markdown table.
func specTable(sb *strings.Builder, specs []cli.Spec) {
	sb.WriteString("\n| Flag | Default | Description |\n|---|---|---|\n")
	for _, s := range specs {
		def := "none"
		if s.Default != "" {
			def = "`" + s.Default + "`"
		}
		fmt.Fprintf(sb, "| `%s` | %s | %s |\n", s.Flag(), esc(def), esc(s.Help))
	}
}

// NoEventTable renders the docs/scoring.md table of NoEvent reasons with the documentation behind each.
func NoEventTable() string {
	var sb strings.Builder
	sb.WriteString("| Reason | What it means | Modelled as | Documentation |\n|---|---|---|---|\n")
	for _, d := range noevent.Docs {
		var links []string
		for _, u := range d.Sources {
			links = append(links, "<"+u+">")
		}
		fmt.Fprintf(&sb, "| `%s` | %s | %s | %s |\n", d.Reason, esc(d.Meaning), esc(d.Modelled), strings.Join(links, "<br>"))
	}
	return sb.String()
}

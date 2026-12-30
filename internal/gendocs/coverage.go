package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

const (
	covBegin = "<!-- BEGIN GENERATED: coverage (go generate; do not edit) -->"
	covEnd   = "<!-- END GENERATED: coverage -->"

	badgeBegin = "<!-- BEGIN GENERATED: badges (go generate; do not edit) -->"
	badgeEnd   = "<!-- END GENERATED: badges -->"
)

// Badges renders the README's log-source and scenario count badges from the registry, the same counts the
// coverage table and `simple-events scenarios` show, so the header cannot fall behind them.
func Badges(reg *core.Registry) string {
	ns, nsc := len(reg.Sources()), len(reg.Scenarios())
	return fmt.Sprintf("  <img src=\"https://img.shields.io/badge/log%%20sources-%d-2443FF\" alt=\"%d log sources\">\n"+
		"  <a href=\"docs/scenarios.md#scenarios\"><img src=\"https://img.shields.io/badge/scenarios-%d-F5A300\" alt=\"%d scenarios\"></a>\n",
		ns, ns, nsc, nsc)
}

// gcpStreams names the Cloud Audit Logs streams by the last part of their log name.
var gcpStreams = map[string]string{
	"activity":     "Admin Activity",
	"data_access":  "Data Access",
	"system_event": "System Event",
	"policy":       "Policy Denied",
}

// gcpStreamOrder is the order Google's documentation lists the streams in.
var gcpStreamOrder = []string{"activity", "data_access", "system_event", "policy"}

// family is the service or event family a record belongs to, as the README coverage table groups it: the
// eventSource of a CloudTrail record, the serviceName of a Cloud Audit Logs record, the application of a
// Workspace activity, and the first part of an Okta event type or a GitHub action.
func family(source string, rec map[string]any) string {
	switch source {
	case "aws.cloudtrail":
		s, _ := rec["eventSource"].(string)
		return strings.TrimSuffix(s, ".amazonaws.com")
	case "gcp.audit":
		s, _ := gcpPayload(rec)["serviceName"].(string)
		return s
	case "google.workspace":
		id, _ := rec["id"].(map[string]any)
		s, _ := id["applicationName"].(string)
		return s
	}
	id, ok := eventID(source, rec)
	if !ok {
		return ""
	}
	first, _, _ := strings.Cut(id, ".")
	return first + ".*"
}

// gcpPayload decodes a Cloud Audit Logs record's protoPayload, which a source may hold raw.
func gcpPayload(rec map[string]any) map[string]any {
	switch pp := rec["protoPayload"].(type) {
	case map[string]any:
		return pp
	case json.RawMessage:
		var m map[string]any
		if json.Unmarshal(pp, &m) == nil {
			return m
		}
	}
	return nil
}

// gcpStream is the stream key (activity, data_access, ...) in a Cloud Audit Logs record's logName.
func gcpStream(rec map[string]any) string {
	ln, _ := rec["logName"].(string)
	_, s, _ := strings.Cut(ln, "cloudaudit.googleapis.com%2F")
	return s
}

// sourceCoverage is what the sweep saw of one source.
type sourceCoverage struct {
	baseline, apiRun, scenario map[string]bool
	streams                    map[string]bool
}

func set(m map[string]bool) string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if k != "" {
			out = append(out, "`"+k+"`")
		}
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}

// CoverageTable renders the README's "What's covered" table: per source, the services or event families its
// everyday traffic and its planted scenarios emit (from the same sweep that checks docs/events.md), the number
// of documented event names, and the scenarios it owns plus the cross-source stories it takes part in.
func CoverageTable(reg *core.Registry) (string, error) {
	cov := map[string]*sourceCoverage{}
	for _, src := range reg.Sources() {
		cov[src.Kind()] = &sourceCoverage{baseline: map[string]bool{}, apiRun: map[string]bool{}, scenario: map[string]bool{}, streams: map[string]bool{}}
	}
	var unknown []string
	sweep(reg, func(o origin, e core.Ev) {
		rec, ok := e.Record.(map[string]any)
		sc := cov[e.Source]
		if !ok || sc == nil {
			return
		}
		f := family(e.Source, rec)
		switch {
		case o == originScenario:
			sc.scenario[f] = true
		case e.Label.Lookalike == "api_run":
			sc.apiRun[f] = true
		default:
			sc.baseline[f] = true
		}
		if e.Source == "gcp.audit" {
			s := gcpStream(rec)
			if _, ok := gcpStreams[s]; !ok {
				unknown = append(unknown, s)
			}
			sc.streams[s] = true
		}
	})
	if len(unknown) > 0 {
		return "", fmt.Errorf("coverage: Cloud Audit Logs records in streams the README cannot name: %v", slices.Compact(slices.Sorted(slices.Values(unknown))))
	}
	rows := map[string]int{}
	for k := range catalog() {
		source, _, _ := strings.Cut(k, "\x1f")
		rows[source]++
	}
	stories := map[string]int{}
	total, nStories := 0, 0
	for _, s := range reg.Scenarios() {
		total++
		if !s.Story() {
			continue
		}
		nStories++
		for _, k := range strings.Split(s.Source, "+") {
			stories[k]++
		}
	}
	var sb strings.Builder
	sb.WriteString("| Source | `--sources` | Everyday traffic | Planted scenarios | Event names | Scenarios |\n|---|---|---|---|---|---|\n")
	for _, src := range reg.Sources() {
		k := src.Kind()
		c := cov[k]
		every := set(c.baseline)
		if len(c.apiRun) > 0 {
			every += "<br>API coverage replays: " + set(c.apiRun)
		}
		if k == "gcp.audit" {
			var names []string
			for _, s := range gcpStreamOrder {
				if c.streams[s] {
					names = append(names, gcpStreams[s])
				}
			}
			every = "Audit log streams: " + strings.Join(names, ", ") + "<br>Services: " + every
		}
		n := fmt.Sprint(len(src.Scenarios()))
		if s := stories[k]; s > 0 {
			n += fmt.Sprintf(", plus %d cross-source %s", s, map[bool]string{true: "story", false: "stories"}[s == 1])
		}
		title := catalogs()[k].Title
		if title == "" {
			title = k
		}
		fmt.Fprintf(&sb, "| %s<br>`%s` | `%s` | %s | %s | %d | %s |\n", title, k, src.Name(), every, set(c.scenario), rows[k], n)
	}
	fmt.Fprintf(&sb, "\n%d scenarios in all, %d of them cross-source stories.\n", total, nStories)
	return sb.String(), nil
}

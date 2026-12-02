package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/version"
)

// ManifestSuffix is appended to the --labels path to name the run manifest written next to it.
const ManifestSuffix = ".manifest.json"

// labelManifest records what produced a labels file, so a score can be traced back to the exact run and a
// labels file from an incompatible generator is noticed. It is written by `generate --labels` and read (and
// echoed under "truth_manifest") by `score` when present. Labels rows stay unchanged: the manifest is the header
// the JSONL format has no room for.
type labelManifest struct {
	LabelSchemaVersion int            `json:"label_schema_version"`
	Generator          string         `json:"generator"`
	GeneratorVersion   string         `json:"generator_version"`
	GitCommit          *string        `json:"git_commit"`
	Seed               int64          `json:"seed"`
	Window             manifestWindow `json:"window"`
	ConfigSHA256       any            `json:"config_sha256"`
	Args               map[string]any `json:"args"`
}

type manifestWindow struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

// manifestPath is where the manifest of a labels file lives.
func manifestPath(labels string) string { return labels + ManifestSuffix }

// writeLabelManifest writes the manifest of the labels file at labels. args are the run arguments as the
// telemetry records them (secrets already redacted, config_sha256 included). A labels stream on stdout has no
// place for a manifest and gets none.
func writeLabelManifest(labels string, seed int64, args map[string]any, start, end float64) error {
	if labels == "" || labels == "-" {
		return nil
	}
	m := labelManifest{LabelSchemaVersion: core.LabelSchemaVersion, Generator: "simple-events",
		GeneratorVersion: version.String(), Seed: seed, Args: args, ConfigSHA256: args["config_sha256"],
		Window: manifestWindow{Start: core.ISO(start, false), End: core.ISO(end, false)}}
	if c := version.Commit(); c != "" {
		m.GitCommit = &c
	}
	if err := writeJSON(manifestPath(labels), m); err != nil {
		return fmt.Errorf("write labels manifest: %w", err)
	}
	return nil
}

// readLabelManifest returns the manifest next to the truth file, or nil when there is none. It is read as a
// plain object so fields from a newer generator are echoed, not dropped.
func readLabelManifest(truth string) (map[string]any, error) {
	b, err := os.ReadFile(manifestPath(truth))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: not valid JSON (%w)", manifestPath(truth), err)
	}
	return m, nil
}

// manifestWarning explains a manifest whose label schema version this build does not read, or "" when it fits.
func manifestWarning(m map[string]any, truth string) string {
	v, ok := m["label_schema_version"].(float64)
	switch {
	case !ok:
		return fmt.Sprintf("%s has no label_schema_version; scoring it as version %d", manifestPath(truth), core.LabelSchemaVersion)
	case int(v) != core.LabelSchemaVersion:
		return fmt.Sprintf("%s was written with label schema version %d by %v; this build reads version %d, so scores may be wrong: score with the version that generated it",
			truth, int(v), m["generator_version"], core.LabelSchemaVersion)
	}
	return ""
}

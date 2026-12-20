package config

import (
	"slices"
	"sync"

	yaml "go.yaml.in/yaml/v3"
)

// builtinGCloudCommands is gcp.gcloud_commands of the embedded default.yaml, read once. It is the one place the
// built-in commands live: a configuration that leaves a method out gets its command from here.
var builtinGCloudCommands = sync.OnceValue(func() []GCloudCommand {
	var doc struct {
		GCP struct {
			GCloudCommands []GCloudCommand `yaml:"gcloud_commands"`
		} `yaml:"gcp"`
	}
	if err := yaml.Unmarshal(defaultYAML, &doc); err != nil {
		panic("config: embedded default.yaml: " + err.Error()) // the embedded file is tested; failing here is a build defect
	}
	return doc.GCP.GCloudCommands
})

// fillGCloudCommands appends, for every method the built-in table names and c's gcp.gcloud_commands does not, the
// built-in entry. A configuration written before the gcp source learned a method (for example the Secret Manager
// methods) keeps loading, and its own entries always win.
func fillGCloudCommands(c *Config) {
	if c.GCP == nil {
		return
	}
	for _, d := range builtinGCloudCommands() {
		if !slices.ContainsFunc(c.GCP.GCloudCommands, func(x GCloudCommand) bool { return x.Method == d.Method }) {
			c.GCP.GCloudCommands = append(c.GCP.GCloudCommands, d)
		}
	}
}

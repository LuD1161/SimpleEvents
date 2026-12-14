package sdk

import (
	"fmt"
	"io/fs"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/scenario"
)

// A scenario file, checked and compiled, in the form a source renders (docs/scenario-language.md). The source
// resolves it once per incident (Resolve, with the incident's own stream) and renders the events that occur.
type (
	ScenarioFile = scenario.Compiled
	FileEntity   = scenario.CEntity
	FileEvent    = scenario.CEvent
	FileField    = scenario.CField
	FileTime     = scenario.CTime
)

// CompileScenarioFile checks the scenario file at path against the given provider schemas (provider id to its
// schema folder, such as a source's embedded schema.FS) and compiles it. A file that fails the checker is an
// error that lists the checker's errors.
func CompileScenarioFile(path string, schemas map[string]fs.FS) (*ScenarioFile, error) {
	reg, err := scenario.NewRegistry(schemas)
	if err != nil {
		return nil, err
	}
	res, err := scenario.CheckFile(reg, path, scenario.Options{})
	if err != nil {
		return nil, err
	}
	if !res.OK() {
		var msgs []string
		for _, d := range res.Diagnostics {
			if d.Severity == scenario.Error {
				msgs = append(msgs, d.String())
			}
		}
		return nil, fmt.Errorf("%s does not pass the checker:\n%s", path, strings.Join(msgs, "\n"))
	}
	return res.Compile(), nil
}

// FileCall is one event of a scenario file outside AWS, in plain values: what a source's file renderer gets. The
// file plumbing (sources/aws/file.go) binds the file's entities to the world, draws the times and hands each
// event to the renderer of its provider, so a source renders file events without reading the compiled model.
type FileCall struct {
	Action     string            // the action id without its provider, such as user.lifecycle.deactivate
	Actor      *Person           // the person who acted; nil when no person did (a bot, or the provider itself)
	Bot        string            // a bot actor's name (GitHub)
	User       *Person           // the account the event is about
	Created    bool              // User is an account the file created: no world person is behind it
	Token      bool              // the call was made with a token the file names (GitHub)
	Names      map[string]string // the names of the event's other entities by field: group, app, team, repo, branch, name, pull_request
	Values     map[string]string // the event's value fields by key
	Failed     bool              // the declared result is failure (a mistyped password)
	Scenario   string
	Incident   string
	Detections []string
}

// FileRenderer renders the events of one provider of the scenario language for its source.
type FileRenderer struct {
	Provider string // the schema's provider id, such as okta
	Kind     string // the source's event kind
	// Renders reports whether Render renders action (the action id without its provider).
	Renders func(action string) bool
	Render  func(c *Ctx, ts float64, f FileCall) (Ev, error)
	// Account is the account of the source's events, for a NoEvent label.
	Account func(w *World) string
	// Unseen says where a call refused at authentication could still be seen (NoEvent.WouldBeVisibleVia).
	Unseen string
	// Pick names a bound entity of type typ whose bind names none, or "" to use the entity's own name.
	Pick func(c *Ctx, typ string) string
	// Leaves are the actions that end a person's account; OwnLeave, when set, makes the departure of person m at
	// time at the incident's, when accept agrees, so the run's plan does not end the account a second time.
	Leaves   map[string]bool
	OwnLeave func(p *Planner, m Person, at float64, accept func() bool) error
}

var fileRenderers = map[string]FileRenderer{}

// RegisterFileRenderer adds a provider's file renderer. Sources call it from init.
func RegisterFileRenderer(r FileRenderer) {
	if _, dup := fileRenderers[r.Provider]; dup {
		panic("sdk: two file renderers for provider " + r.Provider)
	}
	fileRenderers[r.Provider] = r
}

// FileRendererOf is the file renderer of provider, if a linked source registered one.
func FileRendererOf(provider string) (FileRenderer, bool) {
	r, ok := fileRenderers[provider]
	return r, ok
}

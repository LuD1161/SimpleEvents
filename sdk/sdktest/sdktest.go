// Package sdktest holds test helpers for source authors: the built-in default world, a context over it, the
// plain-JSON contract checks every source must pass, and a way to run the generator over the registered sources.
//
// It is the one sdk package that drives the engine. Its API takes and returns only sdk types.
//
// Experimental: may change before v1.0.
package sdktest

import (
	"iter"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/core/coretest"
	"github.com/LuD1161/SimpleEvents/internal/engine"
	"github.com/LuD1161/SimpleEvents/internal/world"
	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// Plan says what to generate; Weighted is one entry of its source mix.
type (
	Plan     = engine.Plan
	Weighted = core.Weighted
)

// NewWorld builds a private world from the built-in default configuration after edit changes it (edit may be
// nil). Tests that change rates or other knobs use it so the shared default world is never modified.
func NewWorld(edit func(*cfg.Config)) (*sdk.World, error) {
	c := config.Default()
	if edit != nil {
		edit(c)
	}
	return world.New(c)
}

// LargeCompanyWorld builds a private world from the large-company preset (docs/examples/large-company.yaml):
// the default plus bulk resources, workload roles, EKS pods, more calls and machine writes. edit changes it first,
// and may be nil.
func LargeCompanyWorld(edit func(*cfg.Config)) (*sdk.World, error) {
	b, err := config.LargeCompanyYAML()
	if err != nil {
		return nil, err
	}
	c, err := config.Parse("large-company.yaml", b, config.Options{})
	if err != nil {
		return nil, err
	}
	if edit != nil {
		edit(c)
	}
	return world.New(c)
}

// PostureNoiseWorld builds a private world from the posture-noise preset (docs/examples/posture-noise.yaml): the
// default plus routine posture writes by CI. edit changes it first, and may be nil.
func PostureNoiseWorld(edit func(*cfg.Config)) (*sdk.World, error) {
	b, err := config.PostureNoiseYAML()
	if err != nil {
		return nil, err
	}
	c, err := config.Parse("posture-noise.yaml", b, config.Options{})
	if err != nil {
		return nil, err
	}
	if edit != nil {
		edit(c)
	}
	return world.New(c)
}

// World returns the built-in default world.
func World() *sdk.World { return world.Default() }

// Ctx returns a context over the default world seeded from seed.
func Ctx(seed int64) *sdk.Ctx { return core.NewCtx(seed) }

// AssertSourcePlain fails t unless every record src emits is plain JSON.
func AssertSourcePlain(t testing.TB, src sdk.Source) { coretest.AssertSourcePlain(t, src) }

// AssertPlainJSON fails t unless ev's record is plain JSON.
func AssertPlainJSON(t testing.TB, ev sdk.Ev) { coretest.AssertPlainJSON(t, ev) }

// CheckPlainJSON returns an error unless v is plain JSON.
func CheckPlainJSON(v any) error { return coretest.CheckPlainJSON(v) }

// Generate runs plan over every registered source and returns the events in delivery order.
func Generate(c *sdk.Ctx, p Plan) (iter.Seq2[float64, *sdk.Ev], error) {
	return engine.Generate(core.Default, c, p)
}

// Selectable lists the registered scenarios a run over the given source names can inject, as the engine selects
// them for a plan.
func Selectable(names map[string]bool) []string { return core.Default.Selectable(names) }

// DefaultConfigYAML returns the built-in default configuration file.
func DefaultConfigYAML() []byte { return config.DefaultYAML() }

// CheckConfig parses and validates a configuration file named name with the default options, the way the
// generator loads one. A source uses it to test that its section's validation (for example its registered call
// catalogs) rejects what it should.
func CheckConfig(name string, data []byte) error {
	_, err := config.Parse(name, data, config.Options{})
	return err
}

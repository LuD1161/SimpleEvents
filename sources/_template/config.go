package acme

// Configuration: where realism goes.
//
// The generator encodes mechanics; the configuration encodes realism (docs/decisions.md, "The generator encodes
// mechanics; the configuration encodes realism"). How often something happens, how many, how fast, from which
// network and by whom is a configuration key with a doc tag, validation and a default. It is never a literal in
// this folder: TestNoMagicRates in sources/all fails on floating-point literals and on literals passed to draw
// helpers (Uniform, Range, Intn, Poisson, Times, PersonFor, PickFree).
//
// Every source uses the same shape. For this source it would be:
//
//	mix:
//	  acme: 0                          # opt-in: runs only when --sources names it
//	acme:
//	  baseline:
//	    actions:                       # routine actions and their relative weights
//	      user.session.start: 3
//	      project.view: 5
//	      project.update: 1
//	  schedule:                        # how planned objects fit into the event count
//	    max_share: 0.1
//	    max_wait_minutes: 120
//	    counts: exact
//	  events:
//	    api_key_rotation:              # a planned object that follows the clock, not -n
//	      per_month: 2
//
// Today, per-source configuration sections are not pluggable. The configuration file is decoded strictly into
// one Config struct in internal/config, so an "acme:" key, or "acme" under "mix:", is rejected as unknown, and
// a source folder cannot declare its own section. Until that changes:
//
//   - This template has no section and no Available method. It is always available and opt-in: it runs only
//     when --sources names it (generate --sources acme=1). Its baseline picks actions uniformly with sdk.Pick.
//   - A source that needs keys today adds them in internal/config and internal/world, as the five built-in
//     sources do: a section type and an optional pointer field on Config (config.go), its validation
//     (validate.go), its defaults (default.yaml), a weight on Mix and a line in Mix.Weights (traffic.go), the
//     fields the source reads on World plus a Has<Name> flag set in world.Build (internal/world/world.go), and
//     type aliases in sdk/cfg. The source then implements Available(w) returning w.Has<Name> and reads its
//     keys from the World. docs/adding-a-source.md lists these edits.
//
// The next step (docs/decisions.md, "Public sdk and one folder per source") is for each source to declare its
// own section type and embed its slice of the default configuration and its mix line in its own folder, so
// none of the edits above touch internal/. When that lands, this file holds the section type.
//
// TODO(realism): list here the keys your source needs and their defaults, with the evidence for each default
// (vendor documentation, a public dataset, a measurement). Record non-obvious choices in docs/decisions.md.

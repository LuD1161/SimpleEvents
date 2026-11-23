package cli

import (
	"flag"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

var (
	configSpec = Spec{"config", "", "FILE", "", "configuration file describing the fictional company; replaces the built-in default entirely " +
		"(nothing is merged). Without it the built-in default is used: see `simple-events config default` and docs/config.md"}
	allowRealSpec = Spec{"allow-real-values", "", "", "", "accept configuration values that look real (non-example domains, " +
		"addresses outside the RFC 5737 documentation ranges, account ids that are not obviously synthetic)"}
)

// loadWorld loads the one configuration in effect and builds the world from it.
func loadWorld(path string, allowReal bool) (*world.World, config.Origin, error) {
	c, origin, err := config.Load(path, config.Options{AllowReal: allowReal})
	if err != nil {
		return nil, origin, fail("%v", err)
	}
	w, err := world.New(c)
	if err != nil {
		return nil, origin, fail("%v", err)
	}
	return w, origin, nil
}

func isSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

func newConfig() *Command {
	var cfg string
	var allowReal bool
	specs := []Spec{configSpec, allowRealSpec}
	return &Command{Name: "config", Summary: "print, show or check the configuration (the fictional company)",
		Usage:      "config default | config show [--config FILE] | config check FILE",
		Positional: []string{"default|show|check", "FILE"}, Specs: specs,
		bind: func(fs *flag.FlagSet) {
			fs.StringVar(&cfg, "config", "", "")
			fs.BoolVar(&allowReal, "allow-real-values", false, "")
		},
		run: func(env *Env, pos []string) error {
			usage := &ExitError{Code: 2, Msg: "simple-events config: use `config default`, `config show [--config FILE]` or `config check FILE`"}
			if len(pos) == 0 {
				return usage
			}
			opts := config.Options{AllowReal: allowReal}
			switch {
			case pos[0] == "default" && len(pos) == 1 && cfg == "":
				_, err := env.Stdout.Write(config.DefaultYAML())
				return err
			case pos[0] == "show" && len(pos) == 1:
				c, origin, err := config.Load(cfg, opts)
				if err != nil {
					return fail("%v", err)
				}
				b, err := config.Marshal(c)
				if err != nil {
					return fail("%v", err)
				}
				say(env.Stderr, origin.Describe())
				_, err = env.Stdout.Write(b)
				return err
			case pos[0] == "check" && len(pos) == 2 && cfg == "":
				_, origin, err := config.Load(pos[1], opts)
				if err != nil {
					return fail("%v", err)
				}
				say(env.Stdout, pos[1]+": ok (sha256 "+origin.Short()+")")
				return nil
			}
			return usage
		}}
}

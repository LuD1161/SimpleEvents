package cli

import (
	"github.com/spf13/pflag"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

var (
	configSpec = Spec{"config", "", "FILE", "", "configuration file describing the fictional company; replaces the built-in default entirely " +
		"(nothing is merged). Without it the built-in default is used: see `simple-events config default` and docs/config.md"}
	allowRealSpec = Spec{"allow-real-values", "", "", "", "by default a configuration may hold only dummy values, so no real company, " +
		"person or address can end up in the output: domains reserved for examples (example.com, .example, .test), IP addresses in the " +
		"RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), account ids of one repeated digit " +
		"(111111111111). This flag accepts values that look real"}
)

// loadWorld loads the one configuration in effect and builds the world from it.
func loadWorld(path string, allowReal bool) (*world.World, config.Origin, error) {
	return loadWorldWith(path, allowReal, nil)
}

// loadWorldWith is loadWorld with a change a flag makes to the configuration (generate --coverage-once), applied
// after loading and validation: the change must keep the configuration valid.
func loadWorldWith(path string, allowReal bool, change func(*config.Config) error) (*world.World, config.Origin, error) {
	c, origin, err := config.Load(path, config.Options{AllowReal: allowReal})
	if err != nil {
		return nil, origin, fail("%v", err)
	}
	if change != nil {
		if err := change(c); err != nil {
			return nil, origin, fail("%v", err)
		}
	}
	w, err := world.New(c)
	if err != nil {
		return nil, origin, fail("%v", err)
	}
	return w, origin, nil
}

func newConfig() *Command {
	var cfg string
	var allowReal bool
	specs := []Spec{configSpec, allowRealSpec}
	return &Command{Name: "config", Summary: "print, show or check the configuration (the fictional company)",
		Usage:      "config default | config show [--config FILE] | config check FILE",
		Positional: []string{"default|show|check", "FILE"}, Specs: specs,
		bind: func(fs *pflag.FlagSet) {
			fs.StringVar(&cfg, "config", "", "")
			fs.BoolVar(&allowReal, "allow-real-values", false, "")
		},
		run: func(env *Env, pos []string) error {
			usage := &ExitError{Code: 2, Msg: "simple-events config: use `config default`, `config show [--config FILE]` or `config check FILE`"}
			if len(pos) == 0 {
				return usage
			}
			if pos[0] == "check" && len(pos) == 2 && pos[1] == "" {
				return &ExitError{Code: 2, Msg: "simple-events config: check needs a FILE; an empty path is not one"}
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
				env.log().Info(origin.Describe())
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

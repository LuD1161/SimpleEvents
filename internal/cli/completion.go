package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/pflag"
)

// shells are the shells `completion` writes a script for, using cobra's generators.
var shells = []string{"bash", "zsh", "fish", "powershell"}

func newCompletion() *Command {
	c := &Command{Name: "completion", Summary: "print a shell completion script for bash, zsh, fish or powershell",
		Usage:      "completion bash|zsh|fish|powershell",
		Positional: []string{strings.Join(shells, "|")},
		bind:       func(*pflag.FlagSet) {},
		validArgs:  shells,
	}
	c.run = func(env *Env, pos []string) error {
		if len(pos) != 1 {
			return &ExitError{Code: 2, Msg: "simple-events completion: give one shell: " + strings.Join(shells, ", ")}
		}
		var err error
		switch pos[0] {
		case "bash":
			err = c.root.GenBashCompletionV2(env.Stdout, true)
		case "zsh":
			err = c.root.GenZshCompletion(env.Stdout)
		case "fish":
			err = c.root.GenFishCompletion(env.Stdout, true)
		case "powershell":
			err = c.root.GenPowerShellCompletionWithDesc(env.Stdout)
		default:
			return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events completion: unknown shell %q; choose from %s", pos[0], strings.Join(shells, ", "))}
		}
		if err != nil {
			return fail("completion: %v", err)
		}
		return nil
	}
	return c
}

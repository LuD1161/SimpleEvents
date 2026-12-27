package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/pflag"

	"github.com/LuD1161/SimpleEvents/sources/aws"
)

// callSources are the sources `calls` lists.
var callSources = []string{"aws"}

func newCalls() *Command {
	var source, where string
	var asJSON bool
	specs := []Spec{
		{"source", "", "NAME", "aws", "the source whose calls to list (values: aws)"},
		{"where", "", "USE", "", "list only calls usable there: mix (aws.baseline.reads or aws.baseline.captured), scenario (a scenario file action) or coverage (a call the API coverage runs make)"},
		{"json", "", "", "", "print machine-readable JSON, one object per call, instead of a table"},
	}
	return &Command{Name: "calls", Summary: "list every call a source can emit and where each can be used: the traffic mix, scenario files or the coverage runs",
		Usage: "calls [--source aws] [--where mix|scenario|coverage] [--json]", Specs: specs,
		bind: func(fs *pflag.FlagSet) {
			fs.StringVar(&source, "source", "aws", "")
			fs.StringVar(&where, "where", "", "")
			fs.BoolVar(&asJSON, "json", false, "")
		},
		run: func(env *Env, _ []string) error {
			if source != "aws" {
				return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events calls: --source %q has no call list; choose from %v", source, callSources)}
			}
			keep := map[string]func(aws.CallUse) bool{
				"":         func(aws.CallUse) bool { return true },
				"mix":      func(u aws.CallUse) bool { return len(u.Mix) > 0 },
				"scenario": func(u aws.CallUse) bool { return u.Scenario != "" },
				"coverage": func(u aws.CallUse) bool { return u.Coverage },
			}[where]
			if keep == nil {
				return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events calls: --where %q is not one of mix, scenario, coverage", where)}
			}
			var uses []aws.CallUse
			for _, u := range aws.CallUses() {
				if keep(u) {
					uses = append(uses, u)
				}
			}
			if asJSON {
				enc := json.NewEncoder(env.Stdout)
				for _, u := range uses {
					if err := enc.Encode(u); err != nil {
						return err
					}
				}
				return nil
			}
			tw := tabwriter.NewWriter(env.Stdout, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "CALL\tMIX\tSCENARIO ACTION\tCOVERAGE")
			mix, scen, cov := 0, 0, 0
			for _, u := range uses {
				c := "-"
				if u.Coverage {
					c, cov = "yes", cov+1
				}
				if len(u.Mix) > 0 {
					mix++
				}
				if u.Scenario != "" {
					scen++
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.Call, orDash(strings.Join(u.Mix, ",")), orDash(u.Scenario), c)
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			env.log().Info(fmt.Sprintf("%d calls: %d in the mix (reads: aws.baseline.reads; captured: aws.baseline.captured; a call in both may be configured in one only), %d scenario actions, %d in the coverage runs",
				len(uses), mix, scen, cov))
			return nil
		}}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

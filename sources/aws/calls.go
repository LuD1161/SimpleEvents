package aws

import (
	"sort"
	"strings"

	"github.com/LuD1161/SimpleEvents/sources/aws/schema"
	yaml "go.yaml.in/yaml/v3"
)

// CallUse is where one AWS call can be used: in the read mix (Mix: reads, the hand-built catalog of
// aws.baseline.reads, and captured, aws.baseline.captured; a call can be both, configured in one of them), as a scenario file action (Scenario, its action id), and
// in the API coverage runs (Coverage: a call some capture made).
type CallUse struct {
	Call     string   `json:"call"`
	Mix      []string `json:"mix,omitempty"`
	Scenario string   `json:"scenario,omitempty"`
	Coverage bool     `json:"coverage"`
}

// CallUses lists every AWS call the source can emit somewhere, by name (service:eventName), sorted.
func CallUses() []CallUse {
	uses := map[string]*CallUse{}
	use := func(call string) *CallUse {
		if uses[call] == nil {
			uses[call] = &CallUse{Call: call}
		}
		return uses[call]
	}
	for _, svc := range apiServices() {
		spec := apiSpecSet()[svc]
		for _, call := range spec.Calls {
			use(hostPrefix(apiStepSource(spec, apiStep{Step: call.Step})) + ":" + firstNonEmpty(call.Name, call.Op)).Coverage = true
		}
	}
	for _, r := range reads {
		u := use(readName(r))
		u.Mix = append(u.Mix, "reads")
	}
	for _, n := range CapturedCalls() {
		u := use(n)
		u.Mix = append(u.Mix, "captured")
	}
	for action, call := range scenarioActionCalls() {
		u := use(call)
		if u.Scenario == "" || action < u.Scenario {
			u.Scenario = action
		}
	}
	out := make([]CallUse, 0, len(uses))
	for _, u := range uses {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Call < out[j].Call })
	return out
}

// scenarioActionCalls maps every scenario action of the AWS schema (its own and the captured ones) that names a
// catalog row to its call (service:eventName).
func scenarioActionCalls() map[string]string {
	out := map[string]string{}
	for _, file := range []string{"v1/schema.yaml", "v1/captured.actions.yaml"} {
		b, err := schema.FS.ReadFile(file)
		if err != nil {
			panic(err)
		}
		var f struct {
			Actions map[string]struct {
				Catalog string `yaml:"catalog"`
			} `yaml:"actions"`
		}
		if err := yaml.Unmarshal(b, &f); err != nil {
			panic("aws: schema/" + file + ": " + err.Error())
		}
		for action, a := range f.Actions {
			parts := strings.SplitN(action, ".", 3)
			_, name, ok := strings.Cut(a.Catalog, "/")
			if len(parts) != 3 || !ok {
				continue
			}
			svc := parts[1]
			if host, hand := fileHosts[svc]; hand {
				svc = hostPrefix(host)
			}
			out[action] = svc + ":" + name
		}
	}
	return out
}

package cli

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Same configuration and seed, same bytes: with the explicit default file and with the built-in one, when the
// mix and delivery come from the configuration (no --sources, --late, --duplicates or --profile).
func TestTrafficFromConfigIsDeterministic(t *testing.T) {
	path := writeConfig(t, nil)
	args := []string{"generate", "-n", "3000", "--seed", "3", "--days", "2", "--end", fixed, "--per-scenario", "1", "-q"}
	a := run(t, args...)
	b := run(t, append(append([]string{}, args...), "--config", path)...)
	c := run(t, append(append([]string{}, args...), "--config", path)...)
	if a.code != 0 || a.out == "" || a.out != b.out || b.out != c.out {
		t.Fatalf("runs differ (codes %d %d %d)", a.code, b.code, c.code)
	}
}

// mix: and delivery: in the configuration set the defaults, and the flags still win.
func TestMixAndDeliveryComeFromConfig(t *testing.T) {
	path := writeConfig(t, func(s string) string {
		s = strings.Replace(s, "  aws: 0.5 ", "  aws: 0   ", 1)
		s = strings.Replace(s, "  gcp: 0.25 ", "  gcp: 0    ", 1)
		s = strings.Replace(s, "  okta: 0.25 ", "  okta: 1    ", 1)
		return strings.Replace(s, "  late: 0.01 ", "  late: 0.5  ", 1)
	})
	count := func(extra ...string) (map[string]int, int) {
		labels := filepath.Join(t.TempDir(), "labels.jsonl")
		r := run(t, append([]string{"generate", "-n", "2000", "--seed", "1", "--end", fixed, "--days", "1", "--scenarios", "none",
			"-q", "--config", path, "--labels", labels}, extra...)...)
		if r.code != 0 {
			t.Fatalf("%+v", r)
		}
		sources, late := map[string]int{}, 0
		for _, l := range readLabels(t, labels) {
			sources[l["source"].(string)]++
			if l["delivered_late"] == true {
				late++
			}
		}
		return sources, late
	}
	sources, late := count()
	if len(sources) != 1 || sources["okta.system_log"] == 0 {
		t.Fatalf("mix okta: 1 must make an okta-only default mix, got %v", sources)
	}
	if late < 800 || late > 1200 {
		t.Fatalf("delivery.late 0.5 must make about half the events late, got %d of 2000", late)
	}
	if sources, late = count("--late", "0", "--sources", "gcp"); late != 0 || sources["okta.system_log"] != 0 {
		t.Fatalf("flags must override the configuration: %d late, %v", late, sources)
	}
}

// Across every source, a person's baseline events come from a small fixed set of addresses
// (identities.ips_per_person), and a person uses one address per day in every source.
func TestPersonAddressesAreStableAcrossSources(t *testing.T) {
	dir := t.TempDir()
	out, labels := filepath.Join(dir, "events.jsonl"), filepath.Join(dir, "labels.jsonl")
	r := run(t, "generate", "-n", "6000", "--seed", "1", "--end", fixed, "--days", "3", "--sources",
		"aws=1,gcp=1,okta=1,github=1,workspace=1", "--duplicates", "0", "-q", "-o", out, "--labels", labels)
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	evs, labs := readLabels(t, out), readLabels(t, labels)
	// Calls rejected for a dead key leave a NoEvent label and no record.
	labs = slices.DeleteFunc(labs, func(l map[string]any) bool { return l["no_event"] != nil })
	if len(evs) != len(labs) {
		t.Fatalf("%d events, %d labels", len(evs), len(labs))
	}
	ips := map[string]map[string]bool{}
	sources := map[string]bool{}
	for i, l := range labs {
		a, _ := l["attribution"].(map[string]any)
		if l["scenario"] != "baseline" || a == nil || a["kind"] != "person" || a["confidence"] != "high" {
			continue
		}
		ip := addressOf(l["source"].(string), evs[i])
		if ip == "" {
			continue
		}
		sources[l["source"].(string)] = true
		p := a["value"].(string)
		if ips[p] == nil {
			ips[p] = map[string]bool{}
		}
		ips[p][ip] = true
	}
	if len(sources) != 5 {
		t.Fatalf("person events with an address in %d sources, want 5: %v", len(sources), sources)
	}
	want := config.Default().Identities.PersonIPs
	c := core.NewCtx(1)
	end, _ := core.ParseISO(fixed)
	for p, set := range ips {
		var person world.Person
		for _, q := range c.World.People {
			if q.Email() == p {
				person = q
			}
		}
		away := core.AwayAddresses(c, person, end-3*86400, end) // VPN, carrier and travel days have their own address
		usual := 0
		for ip := range set {
			if !away[ip] {
				usual++
			}
		}
		if usual > want {
			t.Errorf("%s: %d usual baseline addresses, want at most %d", p, usual, want)
		}
	}
}

func addressOf(source string, r map[string]any) string {
	get := func(m any, k string) any {
		mm, _ := m.(map[string]any)
		return mm[k]
	}
	var v any
	switch source {
	case "aws.cloudtrail":
		if get(r["userIdentity"], "invokedBy") != nil { // a service called for the person: its address is the service's
			return ""
		}
		v = r["sourceIPAddress"]
	case "okta.system_log":
		v = get(r["client"], "ipAddress")
	case "github.audit":
		v = r["actor_ip"]
	case "google.workspace":
		v = r["ipAddress"]
	default:
		v = get(get(r["protoPayload"], "requestMetadata"), "callerIp")
	}
	s, _ := v.(string)
	return s
}

func readLabels(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

package config

import (
	"strings"
	"testing"
)

// A share group that does not sum to 1 is an error naming the group, its keys and the sum, at the group's line.
func TestShareGroupsMustSumToOne(t *testing.T) {
	src := edit(t, "      reads: 1                     # read-only calls", "      reads: 0.9                   # read-only calls")
	msg := parseErr(t, src)
	want := "aws.baseline.events: the shares reads + console_logins + eks must sum to 1, got 0.9"
	if !strings.Contains(msg, want) {
		t.Fatalf("got %q, want %q", msg, want)
	}
	if line := lineOf(t, src, "    events:                        # what a routine event is (sum to 1)\n      reads: 0.9"); !strings.Contains(msg, ":"+itoa(line)+": ") {
		t.Fatalf("the error must point at line %d: %q", line, msg)
	}
	for _, tc := range []struct{ old, new, want string }{
		{"      people: 0.65 ", "      people: 1.65 ", "github.baseline.actors.people: must be within [0, 1], got 1.65"},
		{"    deploy:                        # terraform apply by CI, per CI repository\n      per_workday: 3", "    deploy:                        # terraform apply by CI, per CI repository\n      per_workday: -1", "aws.events.deploy.per_workday: must be a number >= 0, got -1"},
		{"      resources: {min: 1, max: 3}  # resources one deploy changes", "      resources: {min: 0, max: 3}  # resources one deploy changes", "aws.events.deploy.resources.min: must be within [1, 50], got 0"},
		{"    deploy:                        # terraform apply by CI, per CI repository\n      per_workday: 3", "    deploy:                        # terraform apply by CI, per CI repository\n      per_workday: 3\n      per_week: 3", "aws.events.deploy: needs exactly one of per_day, per_workday, per_week, per_month, got 2"},
		{"  vpn_days: 0.05 ", "  vpn_days: 0.99 ", "identities: vpn_days + proxy_isp_days must be at most 1"},
		{"    trips_per_week: 2 ", "    trips_per_week: -2 ", "identities.travel.trips_per_week: must be a number >= 0"},
		{"    max_speed_kmh: 800 ", "    max_speed_kmh: 0 ", "identities.travel.max_speed_kmh: must be a number > 0"},
		{"    org_invite_member: {per_month: 3,", "    org_invite_member: {per_month: -3,", "github.events.org_invite_member.per_month: must be a number >= 0"},
		{"    org_invite_member: {per_month: 3,", "    org_invite_member: {per_month: .nan,", "github.events.org_invite_member.per_month: must be a number >= 0"},
		{"    login_types: {google_password: 0.67,", "    login_types: {google_password: 0.57,", "workspace.baseline.login_types: the shares google_password + reauth must sum to 1, got 0.9"},
		{"      - {call: ec2:DescribeInstances, weight: 7}", "      - {call: ec2:DescribeInstances, weight: -7}", "aws.baseline.reads[0].weight: must be a number >= 0"},
		{"    max_share: 0.1                 # most", "    max_share: 1.1                 # most", "aws.schedule.max_share: must be within [0, 1]"},
		{"    counts: exact                  # exact", "    counts: always                 # exact", `aws.schedule.counts: "always" is not one of exact, poisson`},
		{"  sign_in_networks: {far_away: 0.7, carrier: 0.2, people: 0.1}", "  sign_in_networks: {far_away: 0}", "attackers.sign_in_networks: needs at least one weight above 0"},
		{"  carrier: {asn: 64509,", "  carrier: {asn: 64999,", "network_owners.carrier.asn: 64999 to 64999 is outside the RFC 5398"},
		{"  hotels: 203.0.113.128/26 ", "  hotels: 203.0.113.0/26 ", "networks.hotels: 203.0.113.0/26 overlaps networks.people"},
		{"  admin_teams: [security]          # teams whose people administer", "  admin_teams: [helpdesk]          # teams whose people administer", `okta.admin_teams[0]: no active person is in team "helpdesk"`},
		{"      lambda_role: app-api-role", "      lambda_role: no-such-role", `aws.baseline.workloads.lambda_role: "no-such-role" is not an iam_roles entry`},
		{"    stay_days: {min: 2, max: 5} ", "    stay_days: {min: 2, max: 8} ", "identities.travel.stay_days.max: must be below 7"},
		{"    mfa_challenge: 0.10 ", "    mfa_challenge: -0.1 ", "okta.baseline.mfa_challenge: must be within [0, 1]"},
		{"    session_hours: 8 ", "    session_hours: 24 ", "aws.baseline.session_hours: must be within [1, 12]"},
		{"  profile: steady ", "  profile: bursty ", `delivery.profile: "bursty" is not one of steady, spiky, outage`},
		{"  ips_per_person: 2 ", "  ips_per_person: 0 ", "identities.ips_per_person: must be within [1, 16], got 0"},
		{"  aws: 0.5 ", "  aws: 0 ", ""}, // gcp and okta still make a mix
	} {
		_, err := Parse("test.yaml", []byte(edit(t, tc.old, tc.new)), Options{})
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.new, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: got %v, want %q", tc.new, err, tc.want)
		}
	}
	noMix := edit(t, "  aws: 0.5 ", "  aws: 0 ")
	noMix = strings.Replace(noMix, "  gcp: 0.25 ", "  gcp: 0 ", 1)
	noMix = strings.Replace(noMix, "  okta: 0.25 ", "  okta: 0 ", 1)
	if msg := parseErr(t, noMix); !strings.Contains(msg, "mix: needs a weight above 0") {
		t.Fatalf("got %q", msg)
	}
}

func TestChoose(t *testing.T) {
	for _, tc := range []struct {
		u    float64
		want int
	}{{0, 0}, {0.49, 0}, {0.5, 2}, {0.99, 2}, {1.5, 2}} {
		if got := Choose(tc.u, 0.5, 0, 0.5); got != tc.want {
			t.Errorf("Choose(%v) = %d, want %d", tc.u, got, tc.want)
		}
	}
}

// aws.events.api_run_once loads on its own, and set together with aws.events.api_run it is an error: the drawn
// runs would repeat the calls it replays once.
func TestAPIRunOnceExcludesAPIRun(t *testing.T) {
	const commented = "    # api_run_once: true "
	once := edit(t, commented, "    api_run_once: true   ")
	if msg := parseErr(t, once); !strings.Contains(msg, "aws.events.api_run_once: replays every captured and documented synthetic run once; leave aws.events.api_run out") {
		t.Fatalf("got %q", msg)
	}
	alone := strings.Replace(once, "    api_run:                       # API coverage runs", "    # api_run:                     # API coverage runs", 1)
	alone = strings.Replace(alone, "      per_week: 1  # runs a week", "      # per_week: 1  # runs a week", 1)
	c, err := Parse("test.yaml", []byte(alone), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !c.AWS.Events.APIRunOnce || c.AWS.Events.APIRun != nil {
		t.Fatalf("api_run_once %v, api_run %+v", c.AWS.Events.APIRunOnce, c.AWS.Events.APIRun)
	}
	if Default().AWS.Events.APIRunOnce {
		t.Error("the default replays every coverage run once")
	}
}

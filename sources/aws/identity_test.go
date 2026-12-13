package aws

import (
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// Routine traffic must not look like a new key or a new address every call: a long-lived IAM user signs with the
// keys its credential plan holds (one, or two around a rotation), a person calls from a few addresses, and an IAM
// Identity Center session keeps its key for the session. Scenario events sign with the same planned keys: a stolen
// key is a real key of the user, so what tells the attack apart is the address and the calls, not a key nobody
// has seen.
func TestBaselineIdentitiesAreStable(t *testing.T) {
	evs := run(t, 20000, 1, 1)
	owned := ownedUser(t)
	baseKeys, scenKeys := map[string]bool{}, map[string]bool{}
	ipsByPerson := map[string]map[string]bool{}
	ssoKeys, ssoEvents := map[string]bool{}, 0
	for _, e := range evs {
		id := ident(e)
		base := e.Label.Scenario == "baseline"
		if str0(id, "type") == "IAMUser" && str0(id, "userName") == owned {
			if base {
				baseKeys[str0(id, "accessKeyId")] = true
			} else {
				scenKeys[str0(id, "accessKeyId")] = true
			}
		}
		if base && e.Label.Attribution.Kind == "person" && e.Label.Attribution.Confidence == "high" && str0(id, "invokedBy") == "" {
			// a call a service made for the person (invokedBy) comes from the service, not one of the person's addresses
			p := e.Label.Attribution.Value
			if ipsByPerson[p] == nil {
				ipsByPerson[p] = map[string]bool{}
			}
			ipsByPerson[p][str0(rec(e), "sourceIPAddress")] = true
			ssoKeys[str0(id, "accessKeyId")] = true
			ssoEvents++
		}
	}
	if len(baseKeys) == 0 || len(baseKeys) > 2 {
		t.Fatalf("baseline IAM user %s signs with %d access keys in a day, want its planned one or two", owned, len(baseKeys))
	}
	if len(scenKeys) == 0 {
		t.Fatal("no scenario event by the owned IAM user; the test needs one")
	}
	for k := range scenKeys {
		if !baseKeys[k] && len(baseKeys) == 1 {
			t.Fatalf("scenario key %s is not the user's planned key %v: scenarios must not sign with fresh keys", k, baseKeys)
		}
	}
	perPerson := sdktest.World().Identities.PersonIPs
	c := sdktest.Ctx(1)
	for p, ips := range ipsByPerson {
		var person sdk.Person
		for _, q := range c.World.People {
			if q.Email() == p {
				person = q
			}
		}
		away := sdk.AwayAddresses(c, person, end-3*86400, end) // VPN, carrier and travel days have their own address
		usual := 0
		for ip := range ips {
			if !away[ip] {
				usual++
			}
		}
		if usual > perPerson {
			t.Errorf("%s calls from %d usual addresses in baseline traffic, want at most %d", p, usual, perPerson)
		}
	}
	if len(ssoKeys)*2 > ssoEvents {
		t.Errorf("%d session keys for %d session calls: sessions are not reusing their keys", len(ssoKeys), ssoEvents)
	}
}

func ownedUser(t *testing.T) string {
	t.Helper()
	return sdktest.World().OwnedIamUser().Name
}

// The read mix is configuration, checked against the calls this source can build.
func TestReadMixIsCheckedAgainstTheCatalog(t *testing.T) {
	src := strings.Replace(string(sdktest.DefaultConfigYAML()), "{call: ec2:DescribeInstances, weight: 7}", "{call: ec2:DescribeInstancez, weight: 7}", 1)
	err := sdktest.CheckConfig("t.yaml", []byte(src))
	if err == nil || !strings.Contains(err.Error(), `aws.baseline.reads[0].call: "ec2:DescribeInstancez" is not a call the source knows (did you mean "ec2:DescribeInstances"?)`) {
		t.Fatalf("got %v", err)
	}
}

// Lambda function and ECS task code calls as its role: AssumedRole with the configured role as session issuer,
// never the AWSService type and never invokedBy (docs/decisions.md cites the AWS pages).
func TestWorkloadsCallAsTheirRole(t *testing.T) {
	c := sdktest.Ctx(1)
	w := c.World.AWS.Baseline.Workloads
	for svc, role := range map[string]string{"lambda": w.LambdaRole, "ecs_task": w.ECSTaskRole} {
		a := workload(c, end, svc, c.World.AWSProd)
		id := a.Identity
		si := id["sessionContext"].(map[string]any)["sessionIssuer"].(map[string]any)
		if id["type"] != "AssumedRole" || si["userName"] != role || id["invokedBy"] != nil ||
			!strings.Contains(id["arn"].(string), ":assumed-role/"+role+"/") {
			t.Fatalf("%s identity %v", svc, id)
		}
	}
}

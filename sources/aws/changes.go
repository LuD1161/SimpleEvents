package aws

import (
	"encoding/base64"
	"encoding/json"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// Baseline writes follow the clock (aws.events): each CI repository deploys a few times a working day, people
// change resources outside Terraform now and then, Auto Scaling launches instances, and the security team creates
// the odd service IAM user (aws.lookalikes). How often, how big and with what gaps is configuration; this file
// builds the records. With aws.writes.repeat_identical false (the default) every write moves a resource to a new
// state, so the same call with the same parameters never repeats without a change in between: a policy is
// attached only while detached, a Lambda gets new code each time, a parameter gets a new version.

const inlinePolicy = "app-access"

// queue is the AWS source's planned-change queue for this run.
func queue(c *sdk.Ctx) *cadence.Queue {
	return cadence.For(c, "aws.cadence", func() *cadence.Queue {
		return cadence.NewQueue("aws", c.World.AWS.Schedule, c.World, plan)
	})
}

// plan lists the planned AWS objects.
func plan(w *sdk.World) []cadence.Spec {
	a := w.AWS
	ev := a.Events
	pickAccount := func(r *rand.Rand) string {
		if r.Float64() < a.Baseline.ProdShare {
			return w.AWSProd
		}
		return w.AWSStaging
	}
	specs := []cadence.Spec{
		{Kind: "events.deploy", Rate: ev.Deploy.Rate, Units: len(w.CIRepos), Make: func(r *rand.Rand, at float64, repo int) *cadence.Seq {
			return &cadence.Seq{Next: deploy(repo, pickAccount(r), cadence.IntIn(r, ev.Deploy.Resources), at)}
		}, InFlight: ev.Deploy.InFlightAtStart, InFlightLead: inFlightLead(ev.Deploy)},
		{Kind: "events.hand_change", Rate: ev.HandChange.Rate, Scale: float64(len(w.ActivePeople)), Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			account := pickAccount(r)
			managed := r.Float64() < ev.HandChange.TerraformManaged
			if len(handPool(w, account, managed)) == 0 {
				return nil
			}
			return &cadence.Seq{Next: handChange(account, managed)}
		}},
		{Kind: "events.scale_out", Rate: ev.ScaleOut.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			account := pickAccount(r)
			return &cadence.Seq{Next: func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) { return scaleOut(c, ts, account), 0, true }}
		}},
		{Kind: "lookalikes.service_iam_user", Rate: a.Lookalikes.ServiceIAMUser.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("service_iam_user", serviceUser(pickAccount(r)))}
		}},
		{Kind: "lookalikes.test_trail", Rate: a.Lookalikes.TestTrail.Rate, Make: func(*rand.Rand, float64, int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("test_trail", testTrail(w.AWSStaging))}
		}},
		{Kind: "lookalikes.bucket_policy_update", Rate: a.Lookalikes.BucketPolicyUpdate.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("bucket_policy_update", bucketPolicyUpdate(pickAccount(r)))}
		}},
		{Kind: "lookalikes.root_account_check", Rate: a.Lookalikes.RootCheck.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("root_account_check", rootCheck(pickAccount(r)))}
		}},
		{Kind: "lookalikes.log_delivery_acl", Rate: a.Lookalikes.LogDeliveryACL.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("log_delivery_acl", logDeliveryACL(pickAccount(r)))}
		}},
	}
	if ev.APIRun != nil {
		// The API coverage run is a background sequence: its hundreds of records never delay a routine change and
		// take only the slots the routine changes leave, outside their share (schedule.max_share). Its records
		// carry the name of the sequence in their labels (lookalike): a job that makes every call a service has,
		// the refused ones included, is what a lookalike is, benign traffic that resembles what an attack would do.
		specs = append(specs, cadence.Spec{Kind: "events.api_run", Rate: ev.APIRun.Rate, Background: true, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			// One service per run, drawn among those with a captured run: a smoke test against the account that
			// is not production, from one CI repository, in one of the company's Regions.
			services, regions := apiServices(), w.AWSRegions
			if len(services) == 0 || len(regions) == 0 {
				return nil // no captured run to replay, or no Region to run it in
			}
			repo := 0
			if n := len(w.CIRepos); n > 0 {
				repo = r.IntN(n)
			}
			service, region := services[r.IntN(len(services))], regions[r.IntN(len(regions))]
			return &cadence.Seq{Next: cadence.Lookalike("api_run", apiRun(service, repo, w.AWSStaging, region))}
		}})
	}
	if ev.APIRunOnce {
		// Every captured run once (generate --coverage-once): one background run per service, in sorted order, each
		// starting where its share of all the runs' records begins in the window, so the runs follow each other
		// at the pace the slots allow. Planned at fixed times, from a generator of its own, so it leaves the draws
		// of every object above and below unchanged.
		if sp, ok := apiRunOnceSpec(w); ok {
			specs = append(specs, sp)
		}
	}
	// The clock-based console sign-ins and service events come after the API run, so adding them left the
	// draws of every object above unchanged.
	if ev.ConsoleLogin != nil {
		// Each active person signs in to the console by the clock, one stream per person, so every person gets
		// the configured rate and the total follows headcount and the window, not -n. A person who has left by
		// the slot is replaced by whoever is at work then, as for a routine read.
		specs = append(specs, cadence.Spec{Kind: "events.console_login", Rate: ev.ConsoleLogin.Rate, Units: len(w.ActivePeople),
			Make: func(r *rand.Rand, _ float64, unit int) *cadence.Seq {
				person := w.ActivePeople[unit]
				account := pickAccount(r)
				return &cadence.Seq{Next: func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
					p := person
					if c.Lifecycle.Left(p.Handle, ts) {
						p = sdk.PersonAt(c, ts)
					}
					return plannedConsoleLogin(c, ts, p, account), 0, true
				}}
			}})
	}
	if ev.ServiceEvent != nil {
		// An EC2 service event, per account: unit 0 is prod, unit 1 staging.
		specs = append(specs, cadence.Spec{Kind: "events.service_event", Rate: ev.ServiceEvent.Rate, Units: 2,
			Make: func(_ *rand.Rand, _ float64, unit int) *cadence.Seq {
				account := w.AWSProd
				if unit == 1 {
					account = w.AWSStaging
				}
				return &cadence.Seq{Next: func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) { return ec2ServiceEvent(c, ts, account), 0, true }}
			}})
	}
	if ev.StartExecution != nil {
		// A workload starting a Step Functions execution, per account with state machines: unit 0 is prod,
		// unit 1 staging, and the machine is drawn per execution. An account without machines has no stream.
		machines := stateMachines(w)
		var accounts []string
		for _, a := range []string{w.AWSProd, w.AWSStaging} {
			if len(machines[a]) > 0 && !slices.Contains(accounts, a) {
				accounts = append(accounts, a)
			}
		}
		if len(accounts) > 0 {
			// Added after the service events, so enabling it left the draws of every object above unchanged.
			specs = append(specs, cadence.Spec{Kind: "events.start_execution", Rate: ev.StartExecution.Rate, Units: len(accounts),
				Make: func(_ *rand.Rand, _ float64, unit int) *cadence.Seq {
					account := accounts[unit]
					return &cadence.Seq{Next: func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
						return startExecution(c, ts, account, machines[account],
							func() *Actor { return executionStarter(c, ts, account) }), 0, true
					}}
				}})
		}
	}
	// Machine noise comes last among the earlier objects, so adding it left their draws unchanged.
	specs = append(specs, noisePlan(w)...)
	if ev.ReusedAccessKey != nil {
		if firstRole, secondRole, ok := reusedKeyRoles(w); ok {
			// A reused-key case per account, after machine noise, so enabling it leaves the draws of every
			// object above unchanged. unit 0 is prod, unit 1 staging; each case draws its shared key id and its
			// two people from a per-case nonce.
			specs = append(specs, cadence.Spec{Kind: "events.reused_access_key", Rate: ev.ReusedAccessKey.Rate, Units: 2,
				Make: func(r *rand.Rand, _ float64, unit int) *cadence.Seq {
					account := w.AWSProd
					if unit == 1 {
						account = w.AWSStaging
					}
					return &cadence.Seq{Next: reusedKeySeq(account, firstRole, secondRole, r.Uint64())}
				}})
		}
	}
	// The steady writes come last, so turning them off leaves the draws of every object above as they are.
	specs = append(specs, steadyPlan(w, pickAccount)...)
	// Posture writes come last, so enabling them leaves the draws of every object above unchanged.
	specs = append(specs, posturePlan(w)...)
	return specs
}

// owner is the index of the CI repository whose Terraform manages r: each managed resource belongs to one.
func owner(c *sdk.Ctx, r sdk.Resource) int {
	return int(c.Stable("tf-owner", r.Account, r.TFName) % uint64(len(c.World.CIRepos)))
}

// kindsOr is the configured kinds, or every kind a change can write when none are configured.
func kindsOr(kinds []string) []string {
	if len(kinds) == 0 {
		return cfg.AWSChangeKinds
	}
	return kinds
}

// deploy is one terraform apply by CI repository repo in account: an OIDC session, then for each changed
// resource a refresh read and the write. A deploy that began at at, before the run's window, is in flight: its
// AssumeRoleWithWebIdentity record and refresh reads lie before the window and are not written, its writes start
// at once, and it ends when its session expires (later calls would be refused, and leave no record).
func deploy(repo int, account string, n int, at float64) cadence.Next {
	var steps []func(c *sdk.Ctx, ts float64) sdk.Ev
	var actor *Actor
	var inFlight bool
	var expires float64
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		d := c.World.AWS.Events.Deploy
		if actor != nil && inFlight && ts > expires {
			// The session expired before this slot: AWS refuses the call with ExpiredToken and CloudTrail writes
			// no record of it, so the deploy ends here.
			return sdk.Ev{}, 0, true
		}
		if actor == nil {
			began := ts
			inFlight = c.End > c.Start && at < c.Start
			expires = at + d.SessionMinutes*60
			if inFlight {
				if ts > expires {
					return sdk.Ev{}, 0, true // no slot came while the session lived
				}
				began = at
			}
			rec, a := ciSession(c, began, account, ciRepo(c, repo), d.SessionMinutes*60)
			actor = a
			st := state(c)
			keep := st.live[:0]
			for _, l := range st.live {
				if l.expires > ts {
					keep = append(keep, l)
				}
			}
			keep = append(keep, liveSession{account, a, began + d.SessionMinutes*60})
			st.live = keep
			kinds := kindsOr(d.ResourceKinds)
			var mine, all []sdk.Resource
			for _, r := range c.World.Resources {
				if r.Account == account && r.Managed && slices.Contains(kinds, r.Kind) {
					all = append(all, r)
					if owner(c, r) == repo%len(c.World.CIRepos) {
						mine = append(mine, r)
					}
				}
			}
			if len(mine) == 0 {
				mine = all
			}
			c.RNG.Shuffle(len(mine), func(i, j int) { mine[i], mine[j] = mine[j], mine[i] })
			for _, r := range mine[:min(n, len(mine))] {
				if !inFlight { // a deploy in flight is mid-apply: its refresh reads ran before the window
					steps = append(steps, func(c *sdk.Ctx, ts float64) sdk.Ev { return refresh(c, ts, actor, r) })
				}
				steps = append(steps, func(c *sdk.Ctx, ts float64) sdk.Ev { return stateful(c, ts, actor, r) })
			}
			if inFlight && len(steps) == 0 {
				return sdk.Ev{}, 0, true // nothing left to write; its AssumeRoleWithWebIdentity lies before the window
			}
			if !inFlight {
				return wrapAssume(rec, a, ts, account, scn{}), cadence.Gap(c, *d.FirstCallSeconds), len(steps) == 0
			}
			a.Attribution = inFlightAttribution(a, ciRepo(c, repo))
		}
		e := steps[0](c, ts)
		steps = steps[1:]
		return e, cadence.Gap(c, d.GapSeconds), len(steps) == 0
	}
}

// refresh is Terraform reading r's current state before changing it.
func refresh(c *sdk.Ctx, ts float64, a *Actor, r sdk.Resource) sdk.Ev {
	var src, name string
	var params map[string]any
	switch r.Kind {
	case "aws_s3_bucket":
		src, name, params = "s3.amazonaws.com", "GetBucketPolicy", map[string]any{"bucketName": r.Name, "policy": ""}
	case "aws_security_group":
		src, name, params = "ec2.amazonaws.com", "DescribeSecurityGroups", map[string]any{
			"securityGroupIdSet": map[string]any{"items": []any{map[string]any{"groupId": r.Name}}}, "filterSet": emptySet()}
	case "aws_iam_role":
		src, name, params = "iam.amazonaws.com", "GetRole", map[string]any{"roleName": r.Name}
	case "aws_lambda_function":
		src, name, params = "lambda.amazonaws.com", "GetFunction20150331v2", map[string]any{"functionName": r.Name}
	case "aws_ssm_parameter":
		src, name, params = "ssm.amazonaws.com", "GetParameter", map[string]any{"name": r.Name, "withDecryption": true}
	default:
		src, name, params = "ec2.amazonaws.com", "DescribeInstances", map[string]any{
			"instancesSet": map[string]any{"items": []any{map[string]any{"instanceId": r.Name}}}, "filterSet": emptySet()}
	}
	return Event(c, ts, a, Call{Source: src, Name: name, Region: callRegion(src, r.Region), Account: r.Account, Params: params, ReadOnly: true})
}

// callRegion is the Region a call to src's API is logged in: us-east-1 for the global services (IAM, the global
// STS endpoint, S3's bucket listing, and AWS Organizations, whose one endpoint is organizations.us-east-1), else
// the Region asked for.
func callRegion(src, region string) string {
	switch src {
	case "iam.amazonaws.com", "s3.amazonaws.com", "sts.amazonaws.com", "organizations.amazonaws.com", "route53.amazonaws.com", "route53domains.amazonaws.com":
		// Route 53 hosted zones and domain registration log their requests in us-east-1.
		return "us-east-1"
	}
	return region
}

// handPool are the resources people change by hand in account: kinds from aws.events.hand_change.resource_kinds
// (IAM roles are left out by default: the only unmanaged role is the break-glass role, and any use of it is the
// break_glass_used scenario), either managed by Terraform (drift) or not.
func handPool(w *sdk.World, account string, managed bool) []sdk.Resource {
	kinds := kindsOr(w.AWS.Events.HandChange.ResourceKinds)
	var out []sdk.Resource
	for _, r := range w.Resources {
		if _, ok := resType[r.Kind]; ok && r.Account == account && r.Managed == managed && slices.Contains(kinds, r.Kind) {
			out = append(out, r)
		}
	}
	return out
}

// handChange is a person changing a resource from the CLI: a read to look, then the write.
func handChange(account string, managed bool) cadence.Next {
	var a *Actor
	var r sdk.Resource
	first := true
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		h := c.World.AWS.Events.HandChange
		if first {
			first = false
			a = baselineSSO(c, ts, sdk.PersonFor(c, ts, h.LookSeconds.Max), account, c.World.AWS.Baseline.PermissionSet.Changes, false)
			r = sdk.Pick(c, handPool(c.World, account, managed))
			return refresh(c, ts, a, r), cadence.Gap(c, *h.LookSeconds), false
		}
		return stateful(c, ts, a, r), 0, true
	}
}

// serviceUser is the lookalike of iam_privilege_escalation: a platform or security engineer creates a service
// IAM user, tags it with its owner, purpose and ticket, gives it one narrow policy and mints its key. It differs
// from the attack in the actor (an IAM Identity Center session, not a long-lived key), the policy (not
// AdministratorAccess) and the tags. Teams, permission set, policies and gaps are aws.lookalikes.service_iam_user.
func serviceUser(account string) cadence.Next {
	var a *Actor
	var user, policy string
	var p sdk.Person
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		l := c.World.AWS.Lookalikes.ServiceIAMUser
		step++
		call := func(name string, params, resp map[string]any) Call {
			return Call{Source: "iam.amazonaws.com", Name: name, Region: "us-east-1", Account: account, Params: params, Response: resp}
		}
		switch step {
		case 1:
			p = teamPerson(c, ts, 2*l.GapSeconds.Max, l.Teams...)
			a = baselineSSO(c, ts, p, account, l.PermissionSet, false)
			purpose := sdk.Pick(c, []string{"backup-export", "metrics-reader", "partner-sftp", "billing-report"})
			user, policy = "svc-"+purpose+"-"+c.Hex(4), sdk.Pick(c, l.Policies)
			tags := []any{map[string]any{"key": "owner", "value": p.Email()}, map[string]any{"key": "purpose", "value": purpose},
				map[string]any{"key": "ticket", "value": "SEC-" + strconv.Itoa(c.Range(1000, 9999))}}
			return Event(c, ts, a, call("CreateUser", map[string]any{"userName": user, "tags": tags},
				createUserResponse(c, ts, account, user, tags))), cadence.Gap(c, l.GapSeconds), false
		case 2:
			return Event(c, ts, a, call("AttachUserPolicy", map[string]any{"userName": user, "policyArn": policy}, nil)), cadence.Gap(c, l.GapSeconds), false
		}
		return Event(c, ts, a, call("CreateAccessKey", map[string]any{"userName": user}, createAccessKeyResponse(c, ts, user))), 0, true
	}
}

// createUserResponse is the responseElements of an IAM CreateUser: the User the API returns, with every field the
// IAM API reference marks required (Arn, CreateDate, Path, UserId, UserName) and the tags when the call set any.
// Baseline and planted records both build it here, so a planted CreateUser can never be thinner than a benign one.
// https://docs.aws.amazon.com/IAM/latest/APIReference/API_User.html
func createUserResponse(c *sdk.Ctx, ts float64, account, user string, tags []any) map[string]any {
	u := map[string]any{"userName": user, "path": "/", "userId": "AIDA" + "EXAMPLE" + c.B32(10),
		"arn": "arn:aws:iam::" + account + ":user/" + user, "createDate": sdk.ISO(ts, false)}
	if len(tags) > 0 {
		u["tags"] = tags
	}
	return map[string]any{"user": u}
}

// createAccessKeyResponse is the responseElements of an IAM CreateAccessKey: the AccessKey without its secret
// (CloudTrail never logs it), with the key's createDate. user is "" for a root user's own key, which names no IAM
// user. Baseline and planted records both build it here.
// https://docs.aws.amazon.com/IAM/latest/APIReference/API_AccessKey.html
func createAccessKeyResponse(c *sdk.Ctx, ts float64, user string) map[string]any {
	k := map[string]any{"status": "Active", "accessKeyId": key(c, false), "createDate": sdk.ISO(ts, false)}
	if user != "" {
		k["userName"] = user
	}
	return map[string]any{"accessKey": k}
}

// authorizeIngressResponse is the responseElements of an EC2 AuthorizeSecurityGroupIngress that adds one IPv4 rule:
// _return and the securityGroupRuleSet of the rules added (EC2 API reference, Response Elements). Baseline and
// planted records both build it here. description is "" when the rule has none.
// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html
func authorizeIngressResponse(c *sdk.Ctx, account, groupID string, port int, cidr, description string) map[string]any {
	rule := map[string]any{"groupOwnerId": account, "groupId": groupID, "securityGroupRuleId": "sgr-" + c.Hex(17),
		"isEgress": false, "ipProtocol": "tcp", "fromPort": port, "toPort": port, "cidrIpv4": cidr}
	if description != "" {
		rule["description"] = description
	}
	return map[string]any{"_return": true, "securityGroupRuleSet": map[string]any{"items": []any{rule}}}
}

// teamPerson picks an active person of one of teams, or anyone when nobody is in them.
func teamPerson(c *sdk.Ctx, ts, horizon float64, teams ...string) sdk.Person {
	pool := c.World.TeamMembers(teams)
	if len(pool) == 0 {
		pool = c.World.ActivePeople
	}
	return sdk.PickFree(c, pool, ts, horizon)
}

// ---------------------------------------------------------------- resource state

// liveSession is a deploy's CI session that is still valid: CI reads happen only inside one.
type liveSession struct {
	account string
	actor   *Actor
	expires float64
}

// resState is what the baseline knows about one resource, so a write is always a change.
type resState struct {
	versioning bool     // s3: versioning enabled
	lifecycle  int      // s3: expiration days of the lifecycle rule
	rules      []string // security group: open ingress rules, "port cidr"
	policies   []string // role: attached managed policies
	inline     string   // role: the inline policy document
	memory     int      // lambda: memory size
	timeout    int      // lambda: timeout seconds
	version    int      // lambda: published version; ssm: parameter version
	itype      string   // instance: type
}

type awsState struct {
	res  map[string]*resState
	live []liveSession
	// lifetimes is the open lifetime of each entity a write of this run created (truth.go); keyOwner the owner
	// of each access key it created.
	lifetimes map[string]string
	keyOwner  map[string]string
}

func state(c *sdk.Ctx) *awsState {
	if s, ok := c.Sessions["aws.state"].(*awsState); ok {
		return s
	}
	s := &awsState{res: map[string]*resState{}, lifetimes: map[string]string{}, keyOwner: map[string]string{}}
	c.Sessions["aws.state"] = s
	return s
}

// liveCI is a running deploy's session in account at ts, or nil.
func liveCI(c *sdk.Ctx, ts float64, account string) *Actor {
	st := state(c)
	keep := st.live[:0]
	var live []*Actor
	for _, s := range st.live {
		if s.expires > ts {
			keep = append(keep, s)
			if s.account == account {
				live = append(live, s.actor)
			}
		}
	}
	st.live = keep
	if len(live) == 0 {
		return nil
	}
	return sdk.Pick(c, live)
}

var (
	sgPorts       = []int{443, 5432, 6379, 8080, 9090}
	sgCIDRs       = []string{"10.0.0.0/8", "172.16.0.0/12"}
	rolePolicies  = []string{"arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess", "arn:aws:iam::aws:policy/AmazonSSMReadOnlyAccess", "arn:aws:iam::aws:policy/AWSXRayDaemonWriteAccess", "arn:aws:iam::aws:policy/CloudWatchLambdaInsightsExecutionRolePolicy"}
	lifecycleDays = []int{30, 60, 90, 180, 365}
	memorySizes   = []int{256, 512, 1024, 2048}
	timeouts      = []int{10, 15, 30, 60}
	instanceTypes = []string{"m7g.large", "m7g.xlarge", "c7g.large"}
)

// stateOf returns r's state, set up from the seed on first use (so it never moves the RNG).
func stateOf(c *sdk.Ctx, r sdk.Resource) *resState {
	st := state(c)
	k := r.Account + "|" + r.ARN
	s, ok := st.res[k]
	if !ok {
		h := c.Stable("res-state", k)
		s = &resState{versioning: h%3 != 0, lifecycle: lifecycleDays[h%uint64(len(lifecycleDays))],
			policies: []string{rolePolicies[0]}, memory: memorySizes[(h>>8)%uint64(len(memorySizes))],
			timeout: timeouts[(h>>16)%uint64(len(timeouts))], version: 1 + int((h>>24)%40), itype: instanceTypes[(h>>32)%uint64(len(instanceTypes))]}
		st.res[k] = s
	}
	return s
}

// other picks an element of xs different from cur.
func other[T comparable](c *sdk.Ctx, xs []T, cur T) T {
	var pool []T
	for _, x := range xs {
		if x != cur {
			pool = append(pool, x)
		}
	}
	return sdk.Pick(c, pool)
}

// commit is a short git commit id, the change a deploy ships.
func commit(c *sdk.Ctx) string { return c.Hex(7) }

// stateful is one baseline write to r by a: a real change from r's current state.
func stateful(c *sdk.Ctx, ts float64, a *Actor, r sdk.Resource) sdk.Ev {
	s := stateOf(c, r)
	o := statefulOp(c, ts, s, r)
	return Event(c, ts, a, Call{Source: o.source, Name: o.name, Region: callRegion(o.source, r.Region), Account: r.Account, Res: &r,
		Params: o.params, Response: o.response})
}

// statefulOp picks the write to r by the weights of aws.writes, among the writes that change r's current state
// (or among all of them when aws.writes.repeat_identical is true), and updates the state.
func statefulOp(c *sdk.Ctx, ts float64, s *resState, r sdk.Resource) op {
	wr := c.World.AWS.Writes
	free := wr.RepeatIdentical
	pick := func(w []float64, ok []bool) int {
		for i := range w {
			if !free && !ok[i] {
				w[i] = 0
			}
		}
		return cfg.ChooseWeighted(c.Float(), w...)
	}
	next := func(xs []int, cur int) int {
		if free {
			return sdk.Pick(c, xs)
		}
		return other(c, xs, cur)
	}
	switch r.Kind {
	case "aws_s3_bucket":
		host := r.Name + ".s3.amazonaws.com"
		w := wr.S3Bucket
		switch pick([]float64{w.Versioning, w.Lifecycle, w.Tagging}, []bool{!s.versioning, true, true}) {
		case 0:
			s.versioning = true
			return op{"s3.amazonaws.com", "PutBucketVersioning", map[string]any{"bucketName": r.Name, "Host": host, "versioning": "",
				"VersioningConfiguration": map[string]any{"Status": "Enabled", "xmlns": "http://s3.amazonaws.com/doc/2006-03-01/"}}, nil}
		case 1:
			s.lifecycle = next(lifecycleDays, s.lifecycle)
			return op{"s3.amazonaws.com", "PutBucketLifecycle", map[string]any{"bucketName": r.Name, "Host": host, "lifecycle": "",
				"LifecycleConfiguration": map[string]any{"xmlns": "http://s3.amazonaws.com/doc/2006-03-01/", "Rule": map[string]any{
					"ID": "expire-old-objects", "Status": "Enabled", "Filter": map[string]any{"Prefix": ""}, "Expiration": map[string]any{"Days": s.lifecycle}}}}, nil}
		}
		return op{"s3.amazonaws.com", "PutBucketTagging", map[string]any{"bucketName": r.Name, "Host": host,
			"Tagging": map[string]any{"TagSet": map[string]any{"Tag": []any{
				map[string]any{"Key": "managed-by", "Value": "terraform"}, map[string]any{"Key": "git-commit", "Value": commit(c)}}}}}, nil}
	case "aws_security_group":
		var all []string
		for _, p := range sgPorts {
			for _, cidr := range sgCIDRs {
				all = append(all, strconv.Itoa(p)+" "+cidr)
			}
		}
		var closed []string
		for _, x := range all {
			if free || !slices.Contains(s.rules, x) {
				closed = append(closed, x)
			}
		}
		w := wr.SecurityGroup
		name, rule := "RevokeSecurityGroupIngress", ""
		// Revoking needs an open rule even when repeats are allowed: there is nothing else to name.
		if pick([]float64{w.Authorize, w.Revoke}, []bool{len(closed) > 0, len(s.rules) > 0}) == 0 || len(s.rules) == 0 {
			name, rule = "AuthorizeSecurityGroupIngress", sdk.Pick(c, closed)
			if !slices.Contains(s.rules, rule) {
				s.rules = append(s.rules, rule)
			}
		} else {
			i := c.Intn(len(s.rules))
			rule = s.rules[i]
			s.rules = slices.Delete(s.rules, i, i+1)
		}
		ps, cidr, _ := strings.Cut(rule, " ")
		port, _ := strconv.Atoi(ps)
		perm := map[string]any{"items": []any{map[string]any{"ipProtocol": "tcp", "fromPort": port, "toPort": port,
			"ipRanges": map[string]any{"items": []any{map[string]any{"cidrIp": cidr}}}}}}
		resp := map[string]any{"_return": true}
		if name == "AuthorizeSecurityGroupIngress" {
			resp = authorizeIngressResponse(c, r.Account, r.Name, port, cidr, "")
		}
		return op{"ec2.amazonaws.com", name, map[string]any{"groupId": r.Name, "ipPermissions": perm}, resp}
	case "aws_iam_role":
		var off []string
		for _, p := range rolePolicies {
			if free || !slices.Contains(s.policies, p) {
				off = append(off, p)
			}
		}
		w := wr.IAMRole
		switch pick([]float64{w.AttachPolicy, w.DetachPolicy, w.InlinePolicy}, []bool{len(off) > 0, len(s.policies) > 1, true}) {
		case 0:
			p := sdk.Pick(c, off)
			if !slices.Contains(s.policies, p) {
				s.policies = append(s.policies, p)
			}
			return op{"iam.amazonaws.com", "AttachRolePolicy", map[string]any{"roleName": r.Name, "policyArn": p}, nil}
		case 1:
			if len(s.policies) > 0 {
				i := c.Intn(len(s.policies))
				p := s.policies[i]
				s.policies = slices.Delete(s.policies, i, i+1)
				return op{"iam.amazonaws.com", "DetachRolePolicy", map[string]any{"roleName": r.Name, "policyArn": p}, nil}
			}
		}
		doc := inlineDoc(c, r)
		for tries := 0; !free && doc == s.inline && tries < 16; tries++ {
			doc = inlineDoc(c, r)
		}
		s.inline = doc
		return op{"iam.amazonaws.com", "PutRolePolicy", map[string]any{"roleName": r.Name, "policyName": inlinePolicy, "policyDocument": doc}, nil}
	case "aws_lambda_function":
		resp := map[string]any{"functionName": r.Name, "functionArn": r.ARN}
		w := wr.Lambda
		switch pick([]float64{w.Code, w.Memory, w.Timeout}, []bool{true, true, true}) {
		case 0:
			s.version++
			sum := make([]byte, 32)
			for i := range sum {
				sum[i] = byte(c.Intn(256))
			}
			key := r.Name + "/" + commit(c) + ".zip"
			resp["codeSha256"] = base64.StdEncoding.EncodeToString(sum)
			resp["codeSize"] = c.Range(400_000, 9_000_000)
			resp["version"] = strconv.Itoa(s.version)
			resp["lastModified"] = sdk.FromEpoch(ts).Format("2006-01-02T15:04:05.000+0000")
			return op{"lambda.amazonaws.com", "UpdateFunctionCode20150331v2", map[string]any{"functionName": r.Name,
				"s3Bucket": artifactBucket(c, r.Account), "s3Key": key, "publish": true}, resp}
		case 1:
			s.memory = next(memorySizes, s.memory)
			params := map[string]any{"functionName": r.Name, "memorySize": s.memory}
			resp["memorySize"] = s.memory
			return op{"lambda.amazonaws.com", "UpdateFunctionConfiguration20150331v2", params, resp}
		}
		s.timeout = next(timeouts, s.timeout)
		params := map[string]any{"functionName": r.Name, "timeout": s.timeout}
		resp["timeout"] = s.timeout
		return op{"lambda.amazonaws.com", "UpdateFunctionConfiguration20150331v2", params, resp}
	case "aws_ssm_parameter":
		s.version++ // a new value: SecureString values are not logged, the new version is
		return op{"ssm.amazonaws.com", "PutParameter", map[string]any{"name": r.Name, "type": "SecureString", "overwrite": true},
			map[string]any{"version": s.version, "tier": "Standard"}}
	}
	// aws_instance
	w := wr.Instance
	if pick([]float64{w.Tags, w.InstanceType}, []bool{true, true}) == 0 {
		return op{"ec2.amazonaws.com", "CreateTags", map[string]any{"resourcesSet": map[string]any{"items": []any{map[string]any{"resourceId": r.Name}}},
			"tagSet": map[string]any{"items": []any{map[string]any{"key": "git-commit", "value": commit(c)}}}}, map[string]any{"_return": true}}
	}
	s.itype = nextString(c, free, instanceTypes, s.itype)
	return op{"ec2.amazonaws.com", "ModifyInstanceAttribute", map[string]any{"instanceId": r.Name,
		"instanceType": map[string]any{"value": s.itype}}, map[string]any{"_return": true}}
}

// nextString is other for strings, or any element when repeats are allowed.
func nextString(c *sdk.Ctx, free bool, xs []string, cur string) string {
	if free {
		return sdk.Pick(c, xs)
	}
	return other(c, xs, cur)
}

// artifactBucket is where CI uploads Lambda packages: the account's first Terraform-managed bucket.
func artifactBucket(c *sdk.Ctx, account string) string {
	if rs := c.World.Res("aws_s3_bucket", sdk.Query{Account: account, Managed: sdk.Managed(true)}); len(rs) > 0 {
		return rs[0].Name
	}
	return "example-artifacts"
}

// inlineDoc is an application role's inline policy: a few actions on some of the account's buckets and
// parameters. Each deploy that writes it ships a different document.
func inlineDoc(c *sdk.Ctx, r sdk.Resource) string {
	actions := []any{}
	for _, a := range []string{"s3:GetObject", "s3:PutObject", "ssm:GetParameter", "kms:Decrypt", "sqs:SendMessage"} {
		if c.Float() < 0.6 {
			actions = append(actions, a)
		}
	}
	if len(actions) == 0 {
		actions = append(actions, "s3:GetObject")
	}
	res := []any{}
	for _, b := range c.World.Res("aws_s3_bucket", sdk.Query{Account: r.Account, Managed: sdk.Managed(true)}) {
		if c.Float() < 0.5 {
			res = append(res, "arn:aws:s3:::"+b.Name+"/*")
		}
	}
	for _, p := range c.World.Res("aws_ssm_parameter", sdk.Query{Account: r.Account}) {
		if c.Float() < 0.5 {
			res = append(res, p.ARN)
		}
	}
	if len(res) == 0 {
		res = append(res, "arn:aws:s3:::"+artifactBucket(c, r.Account)+"/*")
	}
	b, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{"Effect": "Allow", "Action": actions, "Resource": res}}})
	return string(b)
}

// apiRunOnceSpec plans one API run of every service with a captured run (aws.events.api_run_once): run i, of the
// services in sorted order, starts at the point of the window where the records of the runs before it end, if
// records were spread evenly, so the last run starts early enough to end inside it. Each run is the CI job an
// api_run is, from a CI repository and in a Region drawn per run. false when there is no captured run or Region.
func apiRunOnceSpec(w *sdk.World) (cadence.Spec, bool) {
	services, regions := apiCoverageServices(), w.AWSRegions
	allSpecs := apiCoverageSpecSet()
	if len(services) == 0 || len(regions) == 0 {
		return cadence.Spec{}, false
	}
	weights := make([]float64, len(services))
	var total float64
	for i, svc := range services {
		weights[i] = float64(len(apiStepsOf(allSpecs[svc])) + 1) // its records and the CI session that opens it
		total += weights[i]
	}
	return cadence.Spec{Kind: "events.api_run_once", Background: true, MustFinish: true,
		Fixed: func(start, end float64) []float64 {
			out := make([]float64, len(services))
			var before float64
			// A run starts with its CI session and only then makes its first API call. Leave enough room for the
			// final two-record run; otherwise a small last spec can start at the window's edge and miss its write.
			span := end - start - 30
			if span < 0 {
				span = 0
			}
			for i := range services {
				out[i] = start + span*before/total
				before += weights[i]
			}
			return out
		},
		Make: func(r *rand.Rand, _ float64, i int) *cadence.Seq {
			if i < 0 || i >= len(services) {
				return nil
			}
			repo := 0
			if n := len(w.CIRepos); n > 0 {
				repo = r.IntN(n)
			}
			region := regions[r.IntN(len(regions))]
			return &cadence.Seq{Next: cadence.Lookalike("api_run", apiCoverageRun(services[i], repo, w.AWSStaging, region))}
		}}, true
}

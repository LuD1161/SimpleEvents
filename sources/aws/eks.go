package aws

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// EKS pods that call AWS through IAM roles for service accounts (aws.baseline.eks). The cluster's OIDC provider
// vouches for the pod's service account: STS exchanges the projected token for role credentials
// (AssumeRoleWithWebIdentity, userName and subjectFromWebIdentityToken system:serviceaccount:<namespace>:<name>)
// and every later call carries the access key that record issued
// (https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html). A later call names only
// the role and the session, so the opening record is the one proof of which service account made it. The record
// shape is the one the test-account capture of a web identity session shows (corpus/real_test_account_shapes.json,
// web_identity_shape), with the cluster's provider and subject.

// podWorkload is one service account of an account's cluster and the role it assumes.
type podWorkload struct{ namespace, name, role string }

func (w podWorkload) subject() string { return "system:serviceaccount:" + w.namespace + ":" + w.name }

// podKey names one pod: the account of its cluster, its service account's index and its own.
type podKey struct {
	account       string
	workload, pod int
}

// podSession is a pod's current role session.
type podSession struct {
	actor   *Actor
	expires float64
}

// eksState is what the run knows about its pods: the names (built once per account), each pod's session, the
// resources pods change and the calls waiting for the slot after their session's opening record.
type eksState struct {
	workloads map[string][]podWorkload
	writable  map[string][]sdk.Resource
	machines  map[string][]sdk.Resource
	sessions  map[podKey]podSession
	pending   []pendingCall
}

type pendingCall struct {
	session podSession
	account string
}

func eks(c *sdk.Ctx) *eksState {
	if s, ok := c.Sessions["aws.eks"].(*eksState); ok {
		return s
	}
	s := &eksState{workloads: map[string][]podWorkload{}, writable: map[string][]sdk.Resource{},
		machines: stateMachines(c.World), sessions: map[podKey]podSession{}}
	c.Sessions["aws.eks"] = s
	return s
}

// podNamespaces and podServices are the words names are built from; more of them than words get a number.
var (
	podNamespaces = []string{"payments", "orders", "catalog", "search", "identity", "billing", "shipping", "media", "analytics", "platform", "support", "risk"}
	podServices   = []string{"api", "worker", "scheduler", "exporter", "consumer", "sync", "indexer", "webhook", "gateway", "reconciler", "importer", "notifier"}
)

// numbered is words[i], and past the last word the word again with a number: api, ..., api-2.
func numbered(words []string, i int) string {
	if n := i / len(words); n > 0 {
		return words[i%len(words)] + "-" + strconv.Itoa(n+1)
	}
	return words[i%len(words)]
}

// podWorkloads are the account's service accounts, dealt over the namespaces in an order drawn from the seed, so
// the busiest ones (the first ranks) are not always the same names.
func podWorkloads(c *sdk.Ctx, account string) []podWorkload {
	st := eks(c)
	if ws, ok := st.workloads[account]; ok {
		return ws
	}
	e := c.World.AWSBaseline.EKS
	ws := make([]podWorkload, e.Workloads)
	order := make(map[string]uint64, e.Workloads)
	for i := range ws {
		ns, name := numbered(podNamespaces, i%e.Namespaces), numbered(podServices, i/e.Namespaces)
		ws[i] = podWorkload{namespace: ns, name: name, role: "eks-" + ns + "-" + name}
		order[ws[i].role] = c.Stable("eks-rank", account, ws[i].role)
	}
	sort.Slice(ws, func(i, j int) bool { return order[ws[i].role] < order[ws[j].role] })
	st.workloads[account] = ws
	return ws
}

// eksRegion is the Region of the account's cluster: the company's first.
func eksRegion(c *sdk.Ctx) string { return c.World.AWSRegions[0] }

// eksIssuer is the OIDC issuer of the account's cluster, without its scheme, as IAM names the provider.
func eksIssuer(c *sdk.Ctx, account string) string {
	return fmt.Sprintf("oidc.eks.%s.amazonaws.com/id/%016X%016X", eksRegion(c), c.Stable("eks-cluster", account), c.Stable("eks-cluster-2", account))
}

// openPodSession is a session of w that began at began: the AssumeRoleWithWebIdentity record and the actor whose
// calls carry the key it issued.
func openPodSession(c *sdk.Ctx, began float64, k podKey, w podWorkload) (map[string]any, *Actor) {
	seconds := c.World.AWSBaseline.EKS.SessionMinutes * 60
	issuerHost := eksIssuer(c, k.account)
	provider := "arn:aws:iam::" + k.account + ":oidc-provider/" + issuerHost
	rid := "AROA" + "EXAMPLE" + c.StableB32(10, "role-id", k.account, w.role)
	ak := key(c, true)
	// aws-sdk-go names a web identity session aws-go-sdk-<nanoseconds> unless AWS_ROLE_SESSION_NAME is set.
	session := "aws-go-sdk-" + strconv.FormatInt(int64(began*float64(time.Second)), 10)
	roleARN := "arn:aws:iam::" + k.account + ":role/" + w.role
	sessionARN := "arn:aws:sts::" + k.account + ":assumed-role/" + w.role + "/" + session
	ip := c.StableIPIn(c.World.Net.Servers, "eks-pod-ip", k.account, w.role, strconv.Itoa(k.pod))
	attr := sdk.Attribution{Kind: "service", Value: w.subject(), Confidence: "high"}
	assume := &Actor{Kind: "pod", IP: ip, UA: sdkUA, Attribution: attr, Identity: map[string]any{
		"type": "WebIdentityUser", "principalId": provider + ":sts.amazonaws.com:" + w.subject(), "userName": w.subject(), "identityProvider": provider}}
	rec := record(c, began, assume, &Call{Source: "sts.amazonaws.com", Name: "AssumeRoleWithWebIdentity", Region: eksRegion(c), Account: k.account,
		Params: map[string]any{"webIdentityTokenId": c.UUID(), "roleArn": roleARN, "roleSessionName": session, "durationSeconds": int(seconds)},
		Response: map[string]any{
			"credentials":                 map[string]any{"accessKeyId": ak, "expiration": sdk.ISO(began+seconds, false)},
			"subjectFromWebIdentityToken": w.subject(), "provider": provider, "audience": "sts.amazonaws.com",
			"assumedRoleUser": map[string]any{"assumedRoleId": rid + ":" + session, "arn": sessionARN}},
		Resources: []any{roleResource(k.account, roleARN)}, ReadOnly: true})
	return rec, &Actor{Kind: "pod", IP: ip, UA: sdkUA, Attribution: attr, AccessKey: ak,
		workload: issuerHost + ":" + w.subject(), session: str(rec, "eventID"),
		Identity: map[string]any{
			"type": "AssumedRole", "principalId": rid + ":" + session, "arn": sessionARN, "accountId": k.account, "accessKeyId": ak,
			"sessionContext": map[string]any{
				"sessionIssuer":       issuer("Role", rid, roleARN, k.account, w.role),
				"webIdFederationData": map[string]any{"federatedProvider": provider, "attributes": map[string]any{}},
				"attributes":          attrs(sdk.ISO(began, false), "false"),
			}}}
}

// earlierSession is the session a pod already had when the run's window opened, for the pods of
// aws.baseline.eks.started_before_window. Its opening record lies before the log, so its calls prove the role and
// not the service account: no workload to link to, and a label that names the role at medium confidence.
func earlierSession(c *sdk.Ctx, ts float64, k podKey, w podWorkload) (podSession, bool) {
	e := c.World.AWSBaseline.EKS
	pod := []string{k.account, w.role, strconv.Itoa(k.pod)}
	if c.End <= c.Start || !(unit(c, append(pod, "eks-earlier")) < e.StartedBeforeWindow) {
		return podSession{}, false
	}
	length := e.SessionMinutes * 60
	began := c.Start - unit(c, append(pod, "eks-began"))*length
	// The session began before the window by the second CloudTrail records, or its opening would be in the log.
	began = min(began, math.Floor(c.Start)-1)
	if ts >= began+length {
		return podSession{}, false
	}
	_, a := openPodSession(c, began, k, w)
	a.workload, a.session = "", ""
	a.Attribution = sdk.Attribution{Kind: "service", Value: "arn:aws:iam::" + k.account + ":role/" + w.role, Confidence: "medium"}
	return podSession{a, began + length}, true
}

// unit is a number in [0, 1) that belongs to parts: the same all run, and it takes no draw.
func unit(c *sdk.Ctx, parts []string) float64 {
	return float64(c.Stable(parts...)>>11) / float64(1<<53)
}

// podCall is one call by a pod of the account's cluster. A pod whose session expired, or that has none yet, opens
// one first: that record takes this slot and the call takes the next.
func podCall(c *sdk.Ctx, ts float64, account string) sdk.Ev {
	e, st := c.World.AWSBaseline.EKS, eks(c)
	ws := podWorkloads(c, account)
	i := skewIndex(c, len(ws))
	k := podKey{account, i, c.Intn(e.Pods)}
	s, seen := st.sessions[k]
	if !seen {
		s, _ = earlierSession(c, ts, k, ws[i])
	}
	if s.actor != nil && ts < s.expires {
		st.sessions[k] = s
		return podWork(c, ts, s.actor, account)
	}
	rec, a := openPodSession(c, ts, k, ws[i])
	s = podSession{a, ts + e.SessionMinutes*60}
	st.sessions[k] = s
	st.pending = append(st.pending, pendingCall{s, account})
	ev := wrapAssume(rec, a, ts, account, scn{})
	ev.Region = eksRegion(c)
	return ev
}

// podPending is the call a pod opened its session for, when one waits. A call whose session expired before the
// slot came (a run with very few events) is dropped: AWS would refuse it and log nothing.
func podPending(c *sdk.Ctx, ts float64) (sdk.Ev, bool) {
	st, ok := c.Sessions["aws.eks"].(*eksState)
	if !ok {
		return sdk.Ev{}, false
	}
	for len(st.pending) > 0 {
		p := st.pending[0]
		st.pending = slices.Delete(st.pending, 0, 1)
		if ts < p.session.expires {
			return podWork(c, ts, p.session.actor, p.account), true
		}
	}
	return sdk.Ev{}, false
}

// podWork is a pod's own work: a Step Functions execution it starts (aws.baseline.eks.run_share), a change to one
// of the account's resources (write_share), or a read from the read mix.
func podWork(c *sdk.Ctx, ts float64, a *Actor, account string) sdk.Ev {
	e := c.World.AWSBaseline.EKS
	switch sdk.Choose(c, e.RunShare, e.WriteShare, 1-e.RunShare-e.WriteShare) {
	case 0:
		if ms := eks(c).machines[account]; len(ms) > 0 {
			return startExecution(c, ts, account, ms, func() *Actor { return a })
		}
	case 1:
		if rs := podWritable(c, account); len(rs) > 0 {
			return stateful(c, ts, a, rs[skewIndex(c, len(rs))])
		}
	}
	r, cr, captured := pickRead(c)
	if captured {
		return capturedReadBy(c, ts, account, cr.Call, a, false)
	}
	region := eksRegion(c)
	params := r.params(c, account, region)
	return Event(c, ts, a, Call{Source: r.source, Name: r.name, Region: callRegion(r.source, region), Account: account, Params: params,
		ReadOnly: true, Err: readError(c, a, r, params, false)})
}

// podWritable are the account's resources of aws.baseline.eks.write_kinds. An IAM role outside Terraform is never
// one: the break-glass role is, and any use of it is the break_glass_used scenario.
func podWritable(c *sdk.Ctx, account string) []sdk.Resource {
	st := eks(c)
	rs, ok := st.writable[account]
	if !ok {
		for _, r := range c.World.Resources {
			if r.Kind == "aws_iam_role" && !r.Managed {
				continue
			}
			if r.Account == account && slices.Contains(c.World.AWSBaseline.EKS.WriteKinds, r.Kind) {
				rs = append(rs, r)
			}
		}
		st.writable[account] = rs
	}
	return rs
}

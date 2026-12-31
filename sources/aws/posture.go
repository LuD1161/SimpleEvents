package aws

import (
	"math/rand/v2"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/apispec"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// Posture writes (aws.events.posture_writes): routine security-posture changes a company's pipelines make, such
// as turning on a key's rotation or a bucket's encryption, replayed from the captured coverage runs so each record
// keeps the request, response and identity the capture logged. Which calls, in what shares and in which captured
// form (where) is configuration; this file only finds the captured call, names the world's resource it is about
// when the request names one this world has, and replays it in a CI job's session with its answer-key row.

// postureForm is one captured successful write a CI caller made: the spec it comes from, the call with the records
// AWS logged after it, its name (service:eventName) and its request's literals as path=value.
type postureForm struct {
	spec  *apispec.Spec
	call  apispec.Call
	name  string
	flats []string
}

// postureEligible says whether a captured call can be a posture write: a successful write the run's own CI caller
// made in its session, to the service's own API, logged as an ordinary API call.
func postureEligible(st apispec.Step) bool {
	return !st.ReadOnly && st.Error == "" && st.Message == nil && (st.Caller == "" || st.Caller == "ci") &&
		st.Service == "" && st.Api == "" && st.Identity == "" && st.Source == "" && st.Issuer == nil &&
		st.Via == "" && st.Event == "" && st.Agent == "" && st.Region == "" && st.RequestID == nil && !st.Data
}

// postureForms are every captured form of a posture write, the services in sorted order and each service's calls
// in the capture's order.
var postureForms = sync.OnceValue(func() []postureForm {
	var out []postureForm
	for _, svc := range apiServices() {
		spec := apiSpecSet()[svc]
		for _, call := range spec.Calls {
			if !postureEligible(call.Step) {
				continue
			}
			out = append(out, postureForm{spec: spec, call: call, name: hostPrefix(spec.Source) + ":" + firstNonEmpty(call.Name, call.Op),
				flats: postureFlat(call.Params, "", nil)})
		}
	}
	return out
})

// postureFlat lists the literals of a captured request as path=value, a dot between members and a list index as a
// member, maps in key order. A string with placeholders is a value of the run, not a literal: it is left out.
func postureFlat(v any, path string, out []string) []string {
	join := func(k string) string {
		if path == "" {
			return k
		}
		return path + "." + k
	}
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = postureFlat(t[k], join(k), out)
		}
	case []any:
		for i, x := range t {
			out = postureFlat(x, join(strconv.Itoa(i)), out)
		}
	case string:
		out = append(out, path+"="+t)
	case bool:
		out = append(out, path+"="+strconv.FormatBool(t))
	case int64:
		out = append(out, path+"="+strconv.FormatInt(t, 10))
	case float64:
		out = append(out, path+"="+strconv.FormatFloat(t, 'g', -1, 64))
	}
	return out
}

// PostureCalls lists the calls aws.events.posture_writes may name, sorted.
func PostureCalls() []string {
	var out []string
	for _, f := range postureForms() {
		if !slices.Contains(out, f.name) {
			out = append(out, f.name)
		}
	}
	sort.Strings(out)
	return out
}

func init() {
	cfg.RegisterCatalog("aws.events.posture_writes", PostureCalls())
	forms := make([]string, 0, len(postureForms()))
	for _, f := range postureForms() {
		forms = append(forms, strings.Join(append([]string{f.name}, f.flats...), "\x00"))
	}
	cfg.RegisterCatalog(cfg.PostureStepsCatalog, forms)
}

// postureFind is the first captured form of call whose request meets every where condition.
func postureFind(call string, where []string) (postureForm, bool) {
	for _, f := range postureForms() {
		if f.name != call {
			continue
		}
		met := true
		for _, w := range where {
			if !slices.Contains(f.flats, w) {
				met = false
				break
			}
		}
		if met {
			return f, true
		}
	}
	return postureForm{}, false
}

// postureFragment is the form as a spec of its own: the call and the records logged after it, with no pause first.
func postureFragment(f postureForm) *apispec.Spec {
	call := f.call
	call.Pause = 0
	frag := *f.spec
	frag.Before, frag.Calls = nil, []apispec.Call{call}
	return &frag
}

// postureRef is the placeholder a request member is when it holds nothing else ({r5}), or "".
func postureRef(params any, key string) apispec.Ref {
	m, _ := params.(map[string]any)
	p, _ := m[key].(apispec.Parts)
	if len(p) != 1 {
		return ""
	}
	r, _ := p[0].(apispec.Ref)
	return r
}

// postureTarget is the world resource a posture write is about, and how the replay names it: the bucket an S3
// call names, the security group an EC2 call names, the account's application KMS key a KMS call names by its id.
type postureTarget struct {
	kind string // the world resource kind, or aws_kms_key
	ref  apispec.Ref
}

// postureTargetOf is what the form's request names that the world has: kind "" when it names none or creates
// what it names, and the replay draws its names.
func postureTargetOf(f postureForm) postureTarget {
	if strings.HasPrefix(f.call.Op, "Create") {
		return postureTarget{} // a create names a new resource: the replay draws its name
	}
	switch {
	case postureRef(f.call.Params, "bucketName") != "" && f.spec.Source == s3Source:
		return postureTarget{"aws_s3_bucket", postureRef(f.call.Params, "bucketName")}
	case postureRef(f.call.Params, "groupId") != "" && f.spec.Source == "ec2.amazonaws.com":
		return postureTarget{"aws_security_group", postureRef(f.call.Params, "groupId")}
	case postureRef(f.call.Params, "keyId") != "" && f.spec.Source == "kms.amazonaws.com":
		return postureTarget{"aws_kms_key", postureRef(f.call.Params, "keyId")}
	}
	return postureTarget{}
}

// posturePlan is the planned posture writes: one stream, each slot a CI job making one write drawn by the
// configured weights, in the account baseline.prod_share draws, against one of its resources the call names (in
// that resource's Region) or, when the call names none or the account has none, in a Region of the world with
// names drawn per write. A configured call no captured form meets plans nothing (validation rejects it).
func posturePlan(w *sdk.World) []cadence.Spec {
	pw := w.AWS.Events.PostureWrites
	if pw == nil || len(w.AWSRegions) == 0 {
		return nil
	}
	var forms []postureForm
	var weights []float64
	for _, x := range pw.Calls {
		if f, ok := postureFind(x.Call, x.Where); ok && x.Weight > 0 {
			forms, weights = append(forms, f), append(weights, x.Weight)
		}
	}
	if len(forms) == 0 {
		return nil
	}
	return []cadence.Spec{{Kind: "events.posture_writes", Rate: pw.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
		f := forms[cfg.ChooseWeighted(r.Float64(), weights...)]
		account := w.AWSStaging
		if r.Float64() < w.AWS.Baseline.ProdShare {
			account = w.AWSProd
		}
		repo := 0
		if n := len(w.CIRepos); n > 0 {
			repo = r.IntN(n)
		}
		region := w.AWSRegions[r.IntN(len(w.AWSRegions))]
		nonce := r.Uint64() | 1 // never 0, which names the coverage run's own resources
		t := postureTargetOf(f)
		var res *sdk.Resource
		if t.kind != "" && t.kind != "aws_kms_key" {
			if rs := w.ResShared(t.kind, sdk.Query{Account: account}); len(rs) > 0 {
				x := rs[r.IntN(len(rs))]
				res, region = &x, x.Region
			}
		}
		bind := func(c *sdk.Ctx, names, ids map[string]string) {
			value := ""
			switch {
			case res != nil:
				value = res.Name // a bucket's name, a security group's id
			case t.kind == "aws_kms_key":
				arn := kmsKeyARN(c, account, region)
				value = arn[strings.LastIndex(arn, "/")+1:]
			}
			if value == "" {
				return
			}
			if apispec.RefKind(t.ref) == "r" {
				names[string(t.ref)] = value
			} else {
				ids[string(t.ref)] = value
			}
		}
		return &cadence.Seq{Next: apiReplay(postureFragment(f), f.spec.Service, repo, account, region,
			apiReplayOpts{ci: true, truth: true, bind: bind, nonce: nonce})}
	}}}
}

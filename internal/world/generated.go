package world

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

// genHash is a stable 64-bit value for one generated resource. The world is not seeded (see the package doc), so
// generated names, like configured ones, are the same in every run of one configuration.
func genHash(parts ...string) uint64 {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return binary.BigEndian.Uint64(h.Sum(nil))
}

// genHex is 16 hex digits derived from parts, for ids in EC2's form (sg-0..., i-0...: 17 hex digits).
func genHex(parts ...string) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], genHash(parts...))
	return hex.EncodeToString(b[:])
}

// genUnit maps a hash to [0, 1).
func genUnit(h uint64) float64 { return float64(h>>11) / (1 << 53) }

// generatedResources is aws.generate_resources expanded: names, regions and which are managed in Terraform,
// derived from the account, type and index.
func generatedResources(a *config.AWS, envIDs map[string]string) []Resource {
	var out []Resource
	for _, g := range a.GenerateResources {
		acct := envIDs[g.Account]
		for i := range g.Count {
			idx := strconv.Itoa(i)
			region := a.Regions[genHash(acct, g.Type, idx, "region")%uint64(len(a.Regions))]
			managed := genUnit(genHash(acct, g.Type, idx, "managed")) < g.ManagedShare
			var r Resource
			switch g.Type {
			case "iam_role":
				name := config.GeneratedBase(i) + "-role"
				r = Resource{Kind: "aws_iam_role", Name: name, ARN: fmt.Sprintf("arn:aws:iam::%s:role/%s", acct, name), Region: a.HomeRegion}
			case "instance":
				name := "i-0" + genHex(acct, g.Type, idx)
				r = Resource{Kind: "aws_instance", Name: name, ARN: fmt.Sprintf("arn:aws:ec2:%s:%s:instance/%s", region, acct, name), Region: region}
			case "state_machine":
				name := config.GeneratedBase(i) + "-workflow"
				r = Resource{Kind: "aws_states_state_machine", Name: name, ARN: fmt.Sprintf("arn:aws:states:%s:%s:stateMachine:%s", region, acct, name), Region: region}
			default: // security_group; validation allows no other type
				name := "sg-0" + genHex(acct, g.Type, idx)
				r = Resource{Kind: "aws_security_group", Name: name, ARN: fmt.Sprintf("arn:aws:ec2:%s:%s:security-group/%s", region, acct, name), Region: region}
			}
			r.Account = acct
			if managed {
				r.Managed, r.TFName = true, g.Type+"_gen_"+idx
			}
			out = append(out, r)
		}
	}
	return out
}

// workloadSet is aws.workload_roles expanded for one account: n Lambda functions, each with its own execution
// role named as the Lambda console names one it creates (<function>-role-<8 characters>). Both are managed in
// Terraform: workloads are deployed, not clicked together.
func workloadSet(a *config.AWS, acct string) (roles []string, res []Resource) {
	for i := range a.WorkloadRoles {
		fn := config.GeneratedBase(i) + "-handler"
		idx := strconv.Itoa(i)
		role := fn + "-role-" + genHex(acct, "workload", idx)[:8]
		region := a.Regions[genHash(acct, "workload", idx, "region")%uint64(len(a.Regions))]
		roles = append(roles, role)
		res = append(res,
			Resource{Kind: "aws_iam_role", Name: role, ARN: fmt.Sprintf("arn:aws:iam::%s:role/%s", acct, role), Region: a.HomeRegion,
				Account: acct, Managed: true, TFName: "workload_role_" + idx},
			Resource{Kind: "aws_lambda_function", Name: fn, ARN: fmt.Sprintf("arn:aws:lambda:%s:%s:function:%s", region, acct, fn), Region: region,
				Account: acct, Managed: true, TFName: "workload_fn_" + idx})
	}
	return roles, res
}

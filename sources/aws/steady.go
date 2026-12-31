package aws

import (
	"encoding/base64"
	"encoding/binary"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
)

// Steady writes (aws.events.steady_writes): small everyday writes that no planned change makes. How often each
// happens, and the account mix, are configuration; this file builds the records.
//
//   - CreateLogStream and DeleteLogStream: a workload's own log streams. The record shape is the one the captured
//     CloudWatch Logs run logs (apidata/logs.json): requestParameters logGroupName and logStreamName,
//     responseElements null, apiVersion 20140328. Lambda names a function's group /aws/lambda/<function-name> and
//     its streams YYYY/MM/DD[Function version][Execution environment GUID]
//     (https://docs.aws.amazon.com/lambda/latest/dg/monitoring-cloudwatchlogs-view.html); the awslogs driver of ECS
//     names a stream prefix-name/container-name/ecs-task-id (awslogs-stream-prefix in the ECS developer guide).
//   - SendSSHPublicKey: a person pushing a one-time key through EC2 Instance Connect. The request members are the
//     API's (instanceId, instanceOSUser, sSHPublicKey and the optional availabilityZone, as CloudTrail logs JSON
//     requests: lower-case first letter;
//     https://docs.aws.amazon.com/ec2-instance-connect/latest/APIReference/API_SendSSHPublicKey.html) and so is the
//     response (requestId and success). The captured Instance Connect run (apidata/ec2-instance-connect.json) logs
//     the public key as sent, not hidden, so the record does too: a public key is not a secret.

// steadyPlan lists the planned steady writes, each one stream whose account pickAccount draws per write.
func steadyPlan(w *sdk.World, pickAccount func(*rand.Rand) string) []cadence.Spec {
	sw := w.AWS.Events.SteadyWrites
	if sw == nil {
		return nil
	}
	var specs []cadence.Spec
	if sw.CreateLogStream != nil {
		specs = append(specs, cadence.Spec{Kind: "events.steady_writes.create_log_stream", Rate: sw.CreateLogStream.Rate,
			Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
				account := pickAccount(r)
				return &cadence.Seq{Next: func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
					return logStreamCall(c, ts, account, "CreateLogStream", 0), 0, true
				}}
			}})
	}
	if d := sw.DeleteLogStream; d != nil {
		specs = append(specs, cadence.Spec{Kind: "events.steady_writes.delete_log_stream", Rate: d.Rate,
			Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
				account := pickAccount(r)
				return &cadence.Seq{Next: func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
					age := c.Uniform(d.AgeDays.Min, d.AgeDays.Max) * 86400
					return logStreamCall(c, ts, account, "DeleteLogStream", age), 0, true
				}}
			}})
	}
	if k := sw.SSHPublicKey; k != nil {
		specs = append(specs, cadence.Spec{Kind: "events.steady_writes.ssh_public_key", Rate: k.Rate,
			Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
				account := pickAccount(r)
				if len(w.Res("aws_instance", sdk.Query{Account: account})) == 0 {
					return nil // no instance to connect to in the account
				}
				return &cadence.Seq{Next: func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
					return sshPublicKey(c, ts, account, c.Float() < k.ConsoleShare), 0, true
				}}
			}})
	}
	return specs
}

// logStreamCall is a Lambda function or an ECS task (by aws.baseline.services) creating or deleting one of its
// own log streams, as its role. A deleted stream is age seconds old: a Lambda stream's name carries its date.
func logStreamCall(c *sdk.Ctx, ts float64, account, name string, age float64) sdk.Ev {
	a := capturedWorkload(c, ts, account)
	role, session := sessionOf(a)
	var group, stream, region string
	if a.ExecEnv == "" { // a Lambda function: the session is the function's name
		group = "/aws/lambda/" + session
		stream = time.Unix(int64(ts-age), 0).UTC().Format("2006/01/02") + "/[$LATEST]" + c.Hex(32)
		region = functionRegion(c, account, session)
	} else { // an ECS task: the session is the task id; the family is the role's workload
		family := strings.TrimSuffix(role, "-role")
		if i := strings.LastIndex(role, "-role-"); i > 0 {
			family = role[:i]
		}
		group = "/ecs/" + family
		stream = "ecs/" + family + "/" + session
		region = sdk.Pick(c, c.World.AWSRegions)
	}
	return Event(c, ts, a, Call{Source: "logs.amazonaws.com", Name: name, Region: region, Account: account,
		Params: map[string]any{"logGroupName": group, "logStreamName": stream},
		Extra:  map[string]any{"apiVersion": apiVersions["logs.amazonaws.com"]}})
}

// sessionOf is the role and the session name of an assumed-role actor, from its ARN
// (arn:aws:sts::<account>:assumed-role/<role>/<session>).
func sessionOf(a *Actor) (role, session string) {
	arn, _ := a.Identity["arn"].(string)
	_, rest, _ := strings.Cut(arn, ":assumed-role/")
	role, session, _ = strings.Cut(rest, "/")
	return role, session
}

// functionRegion is the Region of the account's Lambda function name, or a Region of the company's when the world
// lists no such function (a workload of aws.workload_roles).
func functionRegion(c *sdk.Ctx, account, name string) string {
	for _, r := range c.World.Res("aws_lambda_function", sdk.Query{Account: account}) {
		if r.Name == name && r.Region != "" {
			return r.Region
		}
	}
	return sdk.Pick(c, c.World.AWSRegions)
}

// sshPublicKey is a person pushing a one-time SSH key to one of the account's instances through EC2 Instance
// Connect, from the console (a console session) or the AWS CLI, with the permission set of hand-made changes. The
// key is a fresh ed25519 key in OpenSSH form, as Instance Connect and its CLI generate one per connection; the
// Availability Zone is the instance's, stable per instance.
func sshPublicKey(c *sdk.Ctx, ts float64, account string, console bool) sdk.Ev {
	inst, _ := pickRes(c, "aws_instance", account)
	region := inst.Region
	a := baselineSSO(c, ts, sdk.PersonAt(c, ts), account, c.World.AWSBaseline.PermissionSet.Changes, console)
	id := c.UUID()
	return Event(c, ts, a, Call{Source: "ec2-instance-connect.amazonaws.com", Name: "SendSSHPublicKey", Region: region, Account: account,
		Params: map[string]any{"instanceId": inst.Name, "instanceOSUser": "ec2-user", "sSHPublicKey": ed25519Key(c),
			"availabilityZone": region + instanceAZ(c, inst)},
		Response: map[string]any{"requestId": id, "success": true}, RequestID: id})
}

// azLetters are the Availability Zone letters an instance is placed in: every Region the company uses has at least
// these three.
const azLetters = "abc"

// instanceAZ is the zone letter of an instance, stable per instance.
func instanceAZ(c *sdk.Ctx, r sdk.Resource) string {
	i := c.Stable("instance-az", r.Account, r.Name) % uint64(len(azLetters))
	return azLetters[i : i+1]
}

// ed25519Key is a fresh public key in the OpenSSH authorized_keys form: ssh-ed25519 and the base64 of the key
// type and the 32-byte key, each with its length.
func ed25519Key(c *sdk.Ctx) string {
	const typ = "ssh-ed25519"
	b := binary.BigEndian.AppendUint32(nil, uint32(len(typ)))
	b = append(b, typ...)
	b = binary.BigEndian.AppendUint32(b, 32)
	for range 4 {
		b = binary.BigEndian.AppendUint64(b, c.RNG.Uint64())
	}
	return typ + " " + base64.StdEncoding.EncodeToString(b)
}

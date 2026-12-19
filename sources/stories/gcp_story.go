package stories

import (
	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sources/aws"
	"github.com/LuD1161/SimpleEvents/sources/gcp"
)

func init() { sdk.RegisterStories(awsGCPPersistenceStory()) }

// awsGCPPersistenceStory: one person plants persistence in both clouds. Their long-lived IAM user key creates an
// AWS user with AdministratorAccess and mints its access key; minutes later the same person mints a key for a
// production GCP service account. Each half is a known attack on its own; together, one person within minutes
// in two clouds, they are one incident that a tool reading a single cloud sees only half of.
func awsGCPPersistenceStory() sdk.Scenario {
	const name = "story_aws_admin_then_gcp_sa_key"
	return sdk.Scenario{
		Name:       name,
		Source:     "aws.cloudtrail+gcp.audit",
		Summary:    "A person's long-lived IAM user key creates an admin user in AWS; minutes later the same person mints a long-lived key for a production GCP service account: persistence planted in both clouds.",
		Detections: []string{"iam_privilege_escalation", "gcp_sa_key_created"},
		Stratus:    "aws.persistence.iam-create-admin-user",
		Attack:     "T1098",
		Class:      sdk.ClassAttack,
		Anchors:    map[string][]string{"iam_privilege_escalation": {"AwsApiCall/CreateAccessKey"}},
		MaxSpan:    sdk.Span(aws.AdminEscalationSpan + storyLagMax),
		Plan:       adminPlan,
		Gen: func(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
			sp := h.(storyPlan)
			out := aws.AdminEscalationStoryHalf(c, sl, sp.key, name, sp.person.Email(), []string{"iam_privilege_escalation"})
			at := out[len(out)-1].TS + c.Uniform(60, storyLagMax)*sl.Scale
			return append(out, gcp.SAKeyStoryHalf(c, at, sp.person, name, sl.Incident, []string{"gcp_sa_key_created"})...)
		},
	}
}

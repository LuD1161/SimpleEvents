// Package stories registers the cross-source stories: incidents whose events span two sources and whose
// detection depends on correlating them. A story's events carry the story id in Label.Story and the person's
// email in Label.Person (the same address in every source), so the halves are linkable without guesswork.
package stories

import (
	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sources/aws"
	"github.com/LuD1161/SimpleEvents/sources/okta"
)

func init() {
	sdk.RegisterStories(append([]sdk.Scenario{offboardedStory(), adminEscalationStory()}, changeStories()...)...)
}

// offboardedSubjects are the possible subjects of the offboarding story: offboarded people who still own an IAM
// user. Configuration validation guarantees one exists whenever the aws and okta sources are both available.
func offboardedSubjects(w *sdk.World) []sdk.Person {
	var out []sdk.Person
	for _, p := range w.Offboarded {
		if _, ok := w.IamUserOwnedBy(p.Email()); ok {
			out = append(out, p)
		}
	}
	return out
}

// offboardedSubject is the subject of one offboarding story instance: one of offboardedSubjects not deactivated
// yet in this run while any is left (okta.NextDeactivated), and the IAM user that person owns. Both halves use it,
// so the deactivated person and the key that stays active are one person's.
func offboardedSubject(c *sdk.Ctx) (sdk.Person, sdk.IamUser) {
	p := okta.NextDeactivated(c, offboardedSubjects(c.World))
	u, _ := c.World.IamUserOwnedBy(p.Email())
	return p, u
}

// adminSubject is the subject of the Okta-admin escalation story: an active person who owns an IAM user, so the
// granted Okta privilege has a long-lived cloud credential to turn into persistence. Configuration validation
// guarantees one exists.
func adminSubject(w *sdk.World) (sdk.Person, sdk.IamUser) {
	for _, p := range w.ActivePeople {
		if u, ok := w.IamUserOwnedBy(p.Email()); ok {
			return p, u
		}
	}
	return sdk.Person{}, sdk.IamUser{}
}

// offboardedStory: Okta deactivates an offboarded person and strips the AWS app assignment, but the person's
// long-lived IAM user key keeps working and then makes a bucket public. The Okta half says who lost access; the
// AWS half is the damage. Only their correlation (one person, minutes apart) tells the whole story.
func offboardedStory() sdk.Scenario {
	const name = "story_offboarded_still_active"
	return sdk.Scenario{
		Name:       name,
		Source:     "okta.system_log+aws.cloudtrail",
		Summary:    "Okta deactivates an offboarded person and removes the AWS app assignment, but the person's long-lived IAM user key keeps reading S3 and then makes a bucket public.",
		Detections: []string{"okta_user_deactivated", "offboarded_still_active"},
		Attack:     "T1078.004",
		Class:      sdk.ClassAttack,
		Anchors:    map[string][]string{"offboarded_still_active": {"AwsApiCall/ListBuckets"}},
		Gen: func(c *sdk.Ctx, ts float64, incident string) []sdk.Ev {
			person, user := offboardedSubject(c)
			out := okta.OffboardedStoryHalf(c, ts, person, incident, name, []string{"okta_user_deactivated"})
			return append(out, aws.OffboardedKeyStoryHalf(c, out[len(out)-1].TS+c.Uniform(60, 900),
				user, incident, name, person.Email(), []string{"offboarded_still_active"})...)
		},
	}
}

// adminEscalationStory: a person is granted Super Administrator in Okta, then uses a long-lived IAM user key to
// create an admin user in AWS: the identity-provider privilege became cloud persistence.
func adminEscalationStory() sdk.Scenario {
	const name = "story_okta_admin_then_aws_admin"
	return sdk.Scenario{
		Name:       name,
		Source:     "okta.system_log+aws.cloudtrail",
		Summary:    "A person is granted Super Administrator in Okta, then uses a long-lived IAM user key to create an admin user in AWS: the identity-provider privilege became cloud persistence.",
		Detections: []string{"okta_admin_role_granted", "iam_privilege_escalation"},
		Stratus:    "aws.persistence.iam-create-admin-user",
		Attack:     "T1136.003",
		Class:      sdk.ClassAttack,
		Anchors:    map[string][]string{"iam_privilege_escalation": {"AwsApiCall/CreateAccessKey"}},
		Gen: func(c *sdk.Ctx, ts float64, incident string) []sdk.Ev {
			person, user := adminSubject(c.World)
			out := okta.AdminGrantStoryHalf(c, ts, person, incident, name, []string{"okta_admin_role_granted"})
			return append(out, aws.AdminEscalationStoryHalf(c, out[0].TS+c.Uniform(60, 900),
				user, incident, name, person.Email(), []string{"iam_privilege_escalation"})...)
		},
	}
}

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

// storyPlan is what a story's Plan secured: its person and the key the person's IAM user signs with.
type storyPlan struct {
	person sdk.Person
	key    aws.BoundKey
}

// offboardedPlan picks the subject of one offboarding story instance and makes the person's offboarding the
// incident's (okta.OwnDeactivation): one of offboardedSubjects not deactivated yet in this run while any is left,
// deactivated by the story at its start. The baseline then plans no cleanup of what the person owns, so their IAM
// user's key is still active (the missed cleanup is the story), and the Plan binds it for the whole story. Both
// halves use the pick, so the deactivated person and the key that stays active are one person's.
func offboardedPlan(p *sdk.Planner, sl sdk.Slot) (sdk.Handles, error) {
	var key aws.BoundKey
	person, err := okta.OwnDeactivation(p, offboardedSubjects(p.C.World), sl.At, func(m sdk.Person) bool {
		u, ok := p.C.World.IamUserOwnedBy(m.Email())
		if !ok {
			return false
		}
		key, ok = aws.BindUser(p, u, sl.At, sl.Until)
		return ok
	})
	if err != nil {
		return nil, err
	}
	return storyPlan{person: person, key: key}, nil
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

// adminPlan binds the admin subject's IAM user key for the whole story.
func adminPlan(p *sdk.Planner, sl sdk.Slot) (sdk.Handles, error) {
	person, u := adminSubject(p.C.World)
	if k, ok := aws.BindUser(p, u, sl.At, sl.Until); ok {
		return storyPlan{person: person, key: k}, nil
	}
	return nil, sdk.ErrNoSubject
}

// The AWS half of each story starts 60 to 900 seconds after its Okta half (our choice).
const storyLagMax = 900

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
		MaxSpan:    sdk.Span(okta.OffboardedStorySpan + storyLagMax + aws.OffboardedKeySpan),
		Plan:       offboardedPlan,
		Gen: func(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
			sp := h.(storyPlan)
			out := okta.OffboardedStoryHalf(c, sl.At, sl.Scale, sp.person, sl.Incident, name, []string{"okta_user_deactivated"})
			half := sl
			half.At = out[len(out)-1].TS + c.Uniform(60, storyLagMax)*sl.Scale
			return append(out, aws.OffboardedKeyStoryHalf(c, half, sp.key, name, sp.person.Email(), []string{"offboarded_still_active"})...)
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
		MaxSpan:    sdk.Span(storyLagMax + aws.AdminEscalationSpan),
		Plan:       adminPlan,
		Gen: func(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
			sp := h.(storyPlan)
			out := okta.AdminGrantStoryHalf(c, sl.At, sp.person, sl.Incident, name, []string{"okta_admin_role_granted"})
			half := sl
			half.At = out[0].TS + c.Uniform(60, storyLagMax)*sl.Scale
			return append(out, aws.AdminEscalationStoryHalf(c, half, sp.key, name, sp.person.Email(), []string{"iam_privilege_escalation"})...)
		},
	}
}

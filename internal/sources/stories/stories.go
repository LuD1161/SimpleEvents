// Package stories registers the cross-source stories: incidents whose events span two sources and whose
// detection depends on correlating them. A story's events carry the story id in Label.Story and the person's
// email in Label.Person (the same address in every source), so the halves are linkable without guesswork.
package stories

import (
	"fmt"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/sources/aws"
	"github.com/LuD1161/SimpleEvents/internal/sources/okta"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

func init() {
	core.Default.RegisterStories(offboardedStory(), adminEscalationStory())
}

// iamUserOf finds the IAM user an email owns, via the user's `owner` tag.
func iamUserOf(email string) (world.IamUser, bool) {
	for _, u := range world.IamUsers {
		if u.Owner == email {
			return u, true
		}
	}
	return world.IamUser{}, false
}

// offboardedSubject is the subject of the offboarding story: an offboarded person who still owns an IAM user.
// The world is fixed data, so a missing subject is a programming error and fails loud.
func offboardedSubject() (world.Person, world.IamUser) {
	for _, p := range world.People {
		if p.Offboarded {
			u, ok := iamUserOf(p.Email())
			if !ok {
				panic(fmt.Sprintf("stories: no IAM user is owned by %s for the offboarding story", p.Email()))
			}
			return p, u
		}
	}
	panic("stories: the world has no offboarded person for the offboarding story")
}

// adminSubject is the subject of the Okta-admin escalation story: an active person who owns an IAM user, so the
// granted Okta privilege has a long-lived cloud credential to turn into persistence.
func adminSubject() (world.Person, world.IamUser) {
	for _, p := range world.People {
		if !p.Offboarded {
			if u, ok := iamUserOf(p.Email()); ok {
				return p, u
			}
		}
	}
	panic("stories: no active person owns an IAM user for the Okta-admin escalation story")
}

// offboardedStory: Okta deactivates an offboarded person and strips the AWS app assignment, but the person's
// long-lived IAM user key keeps working and then makes a bucket public. The Okta half says who lost access; the
// AWS half is the damage. Only their correlation (one person, minutes apart) tells the whole story.
func offboardedStory() core.Scenario {
	const name = "story_offboarded_still_active"
	person, user := offboardedSubject()
	return core.Scenario{
		Name:       name,
		Source:     "okta.system_log+aws.cloudtrail",
		Summary:    "Okta deactivates an offboarded person and removes the AWS app assignment, but the person's long-lived IAM user key keeps reading S3 and then makes a bucket public.",
		Detections: []string{"okta_user_deactivated", "offboarded_still_active"},
		Attack:     "T1078.004",
		Gen: func(c *core.Ctx, ts float64, incident string) []core.Ev {
			out := okta.OffboardedStoryHalf(c, ts, incident, name, []string{"okta_user_deactivated"})
			return append(out, aws.OffboardedKeyStoryHalf(c, out[len(out)-1].TS+c.Uniform(60, 900),
				user, incident, name, person.Email(), []string{"offboarded_still_active"})...)
		},
	}
}

// adminEscalationStory: a person is granted Super Administrator in Okta, then uses a long-lived IAM user key to
// create an admin user in AWS: the identity-provider privilege became cloud persistence.
func adminEscalationStory() core.Scenario {
	const name = "story_okta_admin_then_aws_admin"
	person, user := adminSubject()
	return core.Scenario{
		Name:       name,
		Source:     "okta.system_log+aws.cloudtrail",
		Summary:    "A person is granted Super Administrator in Okta, then uses a long-lived IAM user key to create an admin user in AWS: the identity-provider privilege became cloud persistence.",
		Detections: []string{"okta_admin_role_granted", "iam_privilege_escalation"},
		Stratus:    "aws.persistence.iam-create-admin-user",
		Attack:     "T1136.003",
		Gen: func(c *core.Ctx, ts float64, incident string) []core.Ev {
			out := okta.AdminGrantStoryHalf(c, ts, person, incident, name, []string{"okta_admin_role_granted"})
			return append(out, aws.AdminEscalationStoryHalf(c, out[0].TS+c.Uniform(60, 900),
				user, incident, name, person.Email(), []string{"iam_privilege_escalation"})...)
		},
	}
}

package world

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// Description is the content of world.json.
type Description struct {
	Domain            string            `json:"domain"`
	GithubOrg         string            `json:"github_org"`
	OktaOrg           string            `json:"okta_org"`
	People            []PersonDesc      `json:"people"`
	AWSAccounts       map[string]string `json:"aws_accounts"`
	AWSRegions        []string          `json:"aws_regions"`
	AWSPermissionSets []string          `json:"aws_permission_sets"`
	CIRole            string            `json:"ci_role"`
	RemediationRole   string            `json:"remediation_role"`
	CIRepos           []string          `json:"ci_repos"`
	IamUsers          []IamUserDesc     `json:"iam_users"`
	GCPProjects       map[string]string `json:"gcp_projects"`
	Resources         []ResourceDesc    `json:"resources"`
}

type PersonDesc struct {
	Email      string `json:"email"`
	OktaUserID string `json:"okta_user_id"`
	Team       string `json:"team"`
	Offboarded bool   `json:"offboarded"`
	// LeftAt and DeactivatedAt are the configured times (people[].left_at and deactivated_at), absent when not
	// configured. Times drawn from the seed are in the run's timeline truth.
	LeftAt        string `json:"left_at,omitempty"`
	DeactivatedAt string `json:"deactivated_at,omitempty"`
}

type IamUserDesc struct {
	Name        string  `json:"name"`
	OwnerTag    *string `json:"owner_tag"`
	DisplayName string  `json:"display_name"`
}

type ResourceDesc struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	ID      string `json:"id"`
	Account string `json:"account"`
	Region  string `json:"region"`
	Managed bool   `json:"managed_in_terraform"`
}

// Describe returns world.json: people, accounts and resources, with the Terraform-managed flag.
func (w *World) Describe() Description {
	d := Description{Domain: w.Domain, GithubOrg: w.GithubOrg, OktaOrg: w.OktaOrg, AWSAccounts: w.AWSAccounts, AWSRegions: w.AWSRegions,
		AWSPermissionSets: w.PermissionSetNames, CIRole: w.CIRole, RemediationRole: w.RemediationRole, GCPProjects: w.GCPProjects}
	for _, p := range w.People {
		d.People = append(d.People, PersonDesc{p.Email(), p.OktaID(), p.Team, p.Offboarded, iso(p.LeftAt), iso(p.DeactivatedAt)})
	}
	for _, r := range w.CIRepos {
		d.CIRepos = append(d.CIRepos, r.Repo+"@"+r.Ref)
	}
	for _, u := range w.IamUsers {
		ud := IamUserDesc{Name: u.Name, DisplayName: u.DisplayName}
		if u.Owner != "" {
			o := u.Owner
			ud.OwnerTag = &o
		}
		d.IamUsers = append(d.IamUsers, ud)
	}
	for _, r := range w.Resources {
		d.Resources = append(d.Resources, ResourceDesc{r.Kind, r.Name, r.ARN, r.Account, r.Region, r.Managed})
	}
	return d
}

// iso is epoch seconds as RFC 3339 UTC, "" for 0.
func iso(ts float64) string {
	if ts == 0 {
		return ""
	}
	return time.UnixMicro(int64(math.Round(ts * 1e6))).UTC().Format(time.RFC3339)
}

// TFState is a Terraform state file (format v4).
type TFState struct {
	Version          int            `json:"version"`
	TerraformVersion string         `json:"terraform_version"`
	Serial           int            `json:"serial"`
	Lineage          string         `json:"lineage"`
	Outputs          map[string]any `json:"outputs"`
	Resources        []TFResource   `json:"resources"`
}

type TFResource struct {
	Mode      string       `json:"mode"`
	Type      string       `json:"type"`
	Name      string       `json:"name"`
	Provider  string       `json:"provider"`
	Instances []TFInstance `json:"instances"`
}

type TFInstance struct {
	SchemaVersion int            `json:"schema_version"`
	Attributes    map[string]any `json:"attributes"`
}

// NamedState is a state with the account or project it belongs to.
type NamedState struct {
	Key   string
	State TFState
}

// TerraformStates returns one state per AWS account and per GCP project, listing managed resources.
// The order is first appearance in Resources.
func (w *World) TerraformStates() []NamedState {
	var out []NamedState
	idx := map[string]int{}
	for _, r := range w.Resources {
		if !r.Managed {
			continue
		}
		i, ok := idx[r.Account]
		if !ok {
			acct := r.Account
			if len(acct) > 12 {
				acct = acct[:12]
			}
			out = append(out, NamedState{r.Account, TFState{Version: 4, TerraformVersion: "1.9.8", Serial: 1,
				Lineage: "00000000-0000-4000-8000-" + strings.Repeat("0", 12-len(acct)) + acct, Outputs: map[string]any{}, Resources: []TFResource{}}})
			i = len(out) - 1
			idx[r.Account] = i
		}
		isGCP := strings.HasPrefix(r.Kind, "google_")
		attrs := map[string]any{"id": r.Name}
		provider := "aws"
		if isGCP {
			attrs["self_link"], attrs["project"], provider = "https://www.googleapis.com/"+r.ARN, r.Account, "google"
		} else {
			attrs["arn"] = r.ARN
		}
		out[i].State.Resources = append(out[i].State.Resources, TFResource{"managed", r.Kind, r.TFName,
			fmt.Sprintf(`provider["registry.terraform.io/hashicorp/%s"]`, provider), []TFInstance{{0, attrs}}})
	}
	return out
}

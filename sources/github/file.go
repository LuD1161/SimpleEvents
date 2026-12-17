package github

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Scenario files rendered into audit-log entries. The file plumbing (sources/aws/file.go) binds a file's entities
// and draws its times; it hands each GitHub event here as an sdk.FileCall, in plain values, and this file renders it
// with the builders the baseline and the Go scenarios use.

func init() {
	sdk.RegisterFileRenderer(sdk.FileRenderer{Provider: "github", Kind: Kind, Renders: fileRenders, Render: FileRecord,
		Account: func(w *sdk.World) string { return w.GithubOrg },
		Unseen:  "nothing in the REST audit log; with the enterprise audit-log stream on, an organization-scoped call shows as api.request with its 403 or 404",
		Pick: func(c *sdk.Ctx, typ string) string {
			switch typ {
			case "github.repo.repository":
				if rs := repos(c.World); len(rs) > 0 {
					return sdk.Pick(c, rs)
				}
			case "github.team.team":
				return sdk.Pick(c, teams)
			case "github.protected_branch.rule":
				return "main"
			case "github.pull_request.pull_request":
				return strconv.Itoa(firstPull + c.Intn(pullSpan)) // its number, as the stream's routes draw one
			}
			return ""
		}})
}

// fileRenders reports whether FileRecord renders action: every action of the GitHub schema.
func fileRenders(action string) bool {
	if _, ok := operationType[action]; ok {
		return true
	}
	switch action {
	case "api.request", "git.clone", "git.push":
		return true
	}
	return strings.HasPrefix(action, "protected_branch.update_")
}

// fileLevels are the enforcement levels GitHub logs as integers.
var fileLevels = map[string]int{"off": 0, "non_admins": 1, "everyone": 2}

// FileRecord renders one GitHub event of a scenario file.
func FileRecord(c *sdk.Ctx, ts float64, f sdk.FileCall) (sdk.Ev, error) {
	if !fileRenders(f.Action) {
		return sdk.Ev{}, fmt.Errorf("github: no file renderer for %s", f.Action)
	}
	repo := f.Names["repo"]
	if repo != "" && !strings.Contains(repo, "/") {
		repo = c.World.GithubOrg + "/" + repo
	}
	var a actor
	switch {
	case f.Bot == "github-actions":
		a = ciActor(repo)
	case f.Bot != "":
		a = platformActor(repo)
	case f.Actor != nil:
		a = userActor(*f.Actor)
		a.ip = sdk.HomeIP(c, *f.Actor, ts)
	default:
		a = orgAdmin(c, ts)
	}
	cred := ""
	switch {
	case f.Token:
		cred = credFineGrained // the schema's token entity is a fine-grained personal access token
	case f.Values["via"] == "api" && a.kind == "user":
		cred = credClassic
	}
	who := ""
	switch {
	case f.User != nil && f.Created:
		who = f.User.Handle // an account the file created: its login is the file's name
	case f.User != nil:
		who = login(*f.User)
	}
	switch f.Action {
	case "repo.add_topic", "repo.remove_topic", "pull_request.create":
		if who == "" && a.kind == "user" {
			who = a.login // as the baseline writes them: the person acting is the entry's user
		}
	}
	v := f.Values
	o := opts{repo: repo, userLogin: who, cred: cred, scenario: f.Scenario, incident: f.Incident, detections: f.Detections}
	var e sdk.Ev
	switch act := f.Action; act {
	case "git.clone", "git.push":
		e = gitEventIn(c, ts, a, act, cred == credFineGrained, repo)
	case "api.request":
		rt := apiRoutes[0]
		if repo == "" {
			rt = apiRoutes[len(apiRoutes)-1]
		}
		if m := v["method"]; m != "" || v["status_code"] != "" {
			for _, r := range append(append([]apiRoute{}, apiRoutes...), deadRoutes...) {
				if (m == "" || r.method == m) && (v["status_code"] == "" || strconv.Itoa(r.status) == v["status_code"]) && r.repo == (repo != "") {
					rt = r
					break
				}
			}
		}
		e = apiRequestIn(c, ts, a, rt, cred == credFineGrained, repo)
	default:
		o.data = fileData(c, f, repo, who)
		if act == "workflows.completed_workflow_run" && f.Bot == "" {
			a = ciActor(repo)
		}
		e = ev(c, ts, a, act, o)
	}
	e.Label.Scenario, e.Label.Detections = f.Scenario, f.Detections
	if f.Incident != "" {
		inc := f.Incident
		e.Label.Incident = &inc
	}
	if f.Action == "team.add_member" || f.Action == "team.remove_member" {
		if f.User != nil && !f.Created {
			// a membership change updates the user (hub ADR-0002: create, update or delete); the op says which way
			op := map[string]string{"team.add_member": "add", "team.remove_member": "remove"}[f.Action]
			team := c.World.GithubOrg + "/" + f.Names["team"]
			e.Changes = []sdk.Change{{Subject: who, Entity: sdk.PersonKey(f.User.Email()), Action: "update", SourceAction: f.Action,
				Paths: []sdk.ChangePath{{Path: "teams/" + team, Known: true, Op: op}}, ActorRaw: a.login}}
			// only a person actor links to a person (hub ADR-0002, "People"); a bot or CI actor's value is a
			// repository or an app name, and a person key made from it would name no one
			if a.attr.Kind == "person" {
				e.Changes[0].ActorEntity = sdk.PersonKey(a.attr.Value)
			}
		}
	}
	return e, nil
}

// fileData is the action's own fields, in the shapes the baseline and the Go scenarios write them.
func fileData(c *sdk.Ctx, f sdk.FileCall, repo, who string) map[string]any {
	v := f.Values
	switch f.Action {
	case "repo.create":
		return map[string]any{"visibility": cmpOr(v["visibility"], "private")}
	case "repo.destroy", "repository_vulnerability_alerts.disable", "repo.change_merge_setting":
		return map[string]any{"visibility": "private"}
	case "repo.add_member":
		return map[string]any{"permission": cmpOr(v["permission"], "read"), "visibility": "private"}
	case "repo.add_topic", "repo.remove_topic":
		return map[string]any{"topic": cmpOr(v["topic"], sdk.Pick(c, topics))}
	case "pull_request.create", "pull_request.merge", "pull_request.close", "pull_request_review.submit":
		n, _ := strconv.Atoi(f.Names["pull_request"])
		d := prData(repo, n)
		if t := v["title"]; t != "" {
			d["pull_request_title"] = t
		}
		if f.Action == "pull_request_review.submit" {
			d["review_id"] = stableID("review:" + repo + "#" + strconv.Itoa(n) + c.Hex(4))
		}
		return d
	case "team.add_member", "team.remove_member":
		return map[string]any{"team": c.World.GithubOrg + "/" + f.Names["team"], "team_type": "organization"}
	case "org.invite_member":
		return map[string]any{"invitation_id": stableID("invitation:" + who)}
	case "oauth_application.create":
		return oauthApp(c, f.Names["name"])
	case "workflows.completed_workflow_run":
		return map[string]any{"workflow_id": stableID(repo + "/" + cmpOr(v["workflow"], "CI")), "name": cmpOr(v["workflow"], "CI"),
			"head_branch": cmpOr(v["head_branch"], "main"), "head_sha": c.Hex(40), "event": cmpOr(v["event"], "push"),
			"conclusion": cmpOr(v["conclusion"], "success"), "run_attempt": 1, "topic": workflowTopic}
	case "protected_branch.destroy":
		return branchRule(cmpOr(f.Names["branch"], "main"))
	case "protected_branch.dismiss_stale_reviews":
		return map[string]any{"name": cmpOr(f.Names["branch"], "main"), "dismiss_stale_reviews_on_push": v["on_push"] == "true"}
	case "required_status_check.create":
		return map[string]any{"context": cmpOr(v["context"], "CI")}
	case "personal_access_token.request_created", "personal_access_token.access_granted":
		return nil
	}
	// protected_branch.update_<setting>: the setting's new value, as GitHub types it
	setting := strings.TrimPrefix(f.Action, "protected_branch.update_")
	d := map[string]any{"name": cmpOr(f.Names["branch"], "main")}
	for _, k := range []string{"count", "enforced", "required", "strict", "level"} {
		x, ok := v[k]
		if !ok {
			continue
		}
		switch k {
		case "count":
			n, _ := strconv.Atoi(x)
			d[setting] = n
		case "level":
			d[setting] = fileLevels[x]
		default:
			d[setting] = x == "true"
		}
	}
	return d
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

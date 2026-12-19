package main

import "encoding/json"

// ResetBody is the body of POST /_test/reset (§4).
type ResetBody struct {
	Teams        []ResetTeam       `json:"teams"`
	Deployments  []ResetDeployment `json:"deployments"`
	FeedToken    string            `json:"feed_token"`
	ScannerToken string            `json:"scanner_token"`
	OpsToken     string            `json:"ops_token"`
}

type ResetTeam struct {
	ID    string `json:"team_id"`
	Token string `json:"token"`
}

type ResetDeployment struct {
	ID      string  `json:"deployment_id"`
	Team    string  `json:"team_id"`
	Crit    int64   `json:"criticality"`
	Windows []int64 `json:"windows"`
}

func parseReset(raw []byte) (body *ResetBody, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "teams", "deployments", "feed_token", "scanner_token", "ops_token")
	b := &ResetBody{}
	tokens := map[string]bool{}
	useToken := func(t string) string {
		if tokens[t] {
			failf("token repeated")
		}
		tokens[t] = true
		return t
	}
	teams := map[string]bool{}
	for _, it := range o.array("teams") {
		t := asObject(it, "team")
		t.only("team", "team_id", "token")
		team := ResetTeam{ID: t.id("team_id"), Token: useToken(t.nonEmpty("token"))}
		if teams[team.ID] {
			failf("team %q repeated", team.ID)
		}
		teams[team.ID] = true
		b.Teams = append(b.Teams, team)
	}
	deps := map[string]bool{}
	for _, it := range o.array("deployments") {
		d := asObject(it, "deployment")
		d.only("deployment", "deployment_id", "team_id", "criticality", "windows")
		dep := ResetDeployment{ID: d.id("deployment_id"), Team: d.str("team_id"),
			Crit: d.int("criticality", 1, 5), Windows: d.windows("windows")}
		if !teams[dep.Team] {
			failf("deployment %q names an unlisted team", dep.ID)
		}
		if deps[dep.ID] {
			failf("deployment %q repeated", dep.ID)
		}
		deps[dep.ID] = true
		b.Deployments = append(b.Deployments, dep)
	}
	b.FeedToken = useToken(o.nonEmpty("feed_token"))
	b.ScannerToken = useToken(o.nonEmpty("scanner_token"))
	b.OpsToken = useToken(o.nonEmpty("ops_token"))
	return b, nil
}

func (b *ResetBody) encode() json.RawMessage {
	if b.Teams == nil {
		b.Teams = []ResetTeam{}
	}
	if b.Deployments == nil {
		b.Deployments = []ResetDeployment{}
	}
	out, _ := json.Marshal(b)
	return out
}

package main

import (
	"encoding/json"
	"sort"
)

// A Command is a validated state-changing request (§12 lists them). apply checks the state
// the request needs and, when it succeeds, changes the state.
type Command interface {
	Day() int64
	apply(s *State) (int, interface{})
}

type dayOf struct{ day int64 }

func (d dayOf) Day() int64 { return d.day }

func errBody(code, msg string) interface{} {
	return map[string]interface{}{"error": map[string]string{"code": code, "message": msg}}
}

// ---- POST /tokens

type tokenCmd struct {
	dayOf
	role, team, token string
}

func parseToken(raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "role", "team_id", "token", "day")
	c := &tokenCmd{}
	if o.has("role") == o.has("team_id") {
		failf("name exactly one of role and team_id")
	}
	if o.has("role") {
		c.role = o.str("role")
		if c.role != callerFeed && c.role != callerScanner {
			failf("role must be feed or scanner")
		}
	} else {
		c.team = o.id("team_id")
	}
	c.token = o.nonEmpty("token")
	c.day = o.day()
	return c, nil
}

func (c *tokenCmd) apply(s *State) (int, interface{}) {
	caller := c.role
	if c.team != "" {
		if !s.teams[c.team] {
			return 404, errBody("not_found", "unknown team")
		}
		caller = teamCaller(c.team)
	}
	if s.everHeld[c.token] {
		return 409, errBody("token_taken", "token is or was held")
	}
	s.setToken(caller, c.token)
	out := map[string]interface{}{"day": c.day}
	if c.team != "" {
		out["team_id"] = c.team
	} else {
		out["role"] = c.role
	}
	return 200, map[string]interface{}{"token": out}
}

// ---- POST /releases

type releaseCmd struct {
	dayOf
	pkg     Pkg
	version Version
}

func parseRelease(raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "ecosystem", "package", "version", "day")
	p := o.pkgOf()
	return &releaseCmd{pkg: p, version: o.version("version", p.Eco), dayOf: dayOf{o.day()}}, nil
}

func (c *releaseCmd) apply(s *State) (int, interface{}) {
	if s.findRelease(c.pkg, c.version) >= 0 {
		return 409, errBody("already_released", "already released")
	}
	s.addRelease(c.pkg, c.version)
	return 201, map[string]interface{}{"release": s.pkgFields(c.pkg, map[string]interface{}{
		"version": c.version.Text, "day": c.day})}
}

// ---- POST /yanks (stage 2)

type yankCmd struct {
	dayOf
	pkg     Pkg
	version Version
}

func parseYank(raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "ecosystem", "package", "version", "day")
	p := o.pkgOf()
	return &yankCmd{pkg: p, version: o.version("version", p.Eco), dayOf: dayOf{o.day()}}, nil
}

func (c *yankCmd) apply(s *State) (int, interface{}) {
	i := s.findRelease(c.pkg, c.version)
	if i < 0 {
		return 409, errBody("unknown_release", "version is not released")
	}
	r := &s.releases[c.pkg][i]
	if r.Yanked {
		return 409, errBody("already_yanked", "release already yanked")
	}
	r.Yanked = true
	return 200, map[string]interface{}{"yank": s.pkgFields(c.pkg, map[string]interface{}{
		"version": r.V.Text, "day": c.day})}
}

// ---- POST /freezes (stage 2)

type freezeCmd struct {
	dayOf
	caller, dep string
	from, until int64
}

func parseFreeze(caller string, raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "deployment_id", "from", "until", "day")
	c := &freezeCmd{caller: caller, dep: o.id("deployment_id"), dayOf: dayOf{o.day()}}
	c.from = o.int("from", c.day, maxDay)
	c.until = o.int("until", c.from, maxDay)
	return c, nil
}

func (c *freezeCmd) apply(s *State) (int, interface{}) {
	d := s.deps[c.dep]
	if d == nil || (c.caller != callerOps && teamCaller(d.Team) != c.caller) {
		return 404, errBody("not_found", "unknown deployment")
	}
	d.Freezes = append(d.Freezes, Freeze{From: c.from, Until: c.until})
	return 201, map[string]interface{}{"freeze": map[string]interface{}{
		"deployment_id": c.dep, "from": c.from, "until": c.until, "day": c.day}}
}

// ---- POST /advisories

type advisoryCmd struct {
	dayOf
	adv Advisory
}

func parseAdvisory(raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "day")
	a := Advisory{ID: o.id("advisory_id"), Pkg: o.pkgOf(),
		Sev: o.int("severity", 0, 100), Lik: o.int("likelihood", 0, 1000)}
	items := o.array("ranges")
	if len(items) < 1 || len(items) > 10 {
		failf("ranges must hold 1 to 10 ranges")
	}
	for _, it := range items {
		ro := asObject(it, "range")
		ro.only("range", "introduced", "fixed")
		var r Range
		for _, bound := range []struct {
			name string
			dst  **Version
		}{{"introduced", &r.Introduced}, {"fixed", &r.Fixed}} {
			rv := ro.raw(bound.name)
			if !isNull(rv) {
				v := toVersion(rv, bound.name, a.Pkg.Eco)
				*bound.dst = &v
			}
		}
		if r.Introduced != nil && r.Fixed != nil && r.Introduced.cmp(*r.Fixed) >= 0 {
			failf("introduced must be older than fixed")
		}
		a.Ranges = append(a.Ranges, r)
	}
	a.Published = o.day()
	return &advisoryCmd{adv: a, dayOf: dayOf{a.Published}}, nil
}

func (c *advisoryCmd) apply(s *State) (int, interface{}) {
	if s.advs[c.adv.ID] != nil {
		return 409, errBody("already_exists", "advisory exists")
	}
	a := c.adv
	s.addAdvisory(&a)
	return 201, map[string]interface{}{"advisory": s.advisoryJSON(&a)}
}

// ---- POST /advisories/{id}/exploited

type exploitedCmd struct {
	dayOf
	adv string
}

func parseExploited(adv string, raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "day")
	return &exploitedCmd{adv: adv, dayOf: dayOf{o.day()}}, nil
}

func (c *exploitedCmd) apply(s *State) (int, interface{}) {
	a := s.advs[c.adv]
	if a.Exploited != nil {
		return 409, errBody("already_exploited", "advisory already flagged")
	}
	d := c.day
	a.Exploited = &d
	return 200, map[string]interface{}{"advisory": s.advisoryJSON(a)}
}

// ---- POST /deployments/{id}/scans

type scanCmd struct {
	dayOf
	dep string
	run map[Pkg]Version
}

func parseScan(dep string, raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "day", "packages")
	c := &scanCmd{dep: dep, run: map[Pkg]Version{}}
	for _, it := range o.array("packages") {
		p := asObject(it, "package entry")
		p.only("package entry", "ecosystem", "package", "version")
		key := p.pkgOf()
		if _, dup := c.run[key]; dup {
			failf("package %s %q listed twice", key.Eco, key.Name)
		}
		c.run[key] = p.version("version", key.Eco)
	}
	c.day = o.day()
	return c, nil
}

func sortedPkgs(m map[Pkg]Version) []Pkg {
	keys := make([]Pkg, 0, len(m))
	for p := range m {
		keys = append(keys, p)
	}
	sort.Slice(keys, func(i, j int) bool { return pkgLess(keys[i], keys[j]) })
	return keys
}

func (c *scanCmd) apply(s *State) (int, interface{}) {
	for _, p := range sortedPkgs(c.run) {
		if s.findRelease(p, c.run[p]) < 0 {
			return 409, errBody("unknown_release", p.Name+" "+c.run[p].Text+" is not released")
		}
	}
	d := s.deps[c.dep]
	run := make(map[Pkg]Version, len(c.run))
	for p, v := range c.run {
		run[p] = v
	}
	s.applyScan(d, run, c.day)
	return 200, map[string]interface{}{"deployment": s.deploymentJSON(d)}
}

// ---- POST /deployments/{id}/changes

type changeCmd struct {
	dayOf
	dep     string
	crit    *int64
	windows []int64
}

func parseChange(dep string, raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "day", "criticality", "windows")
	c := &changeCmd{dep: dep}
	if !o.has("criticality") && !o.has("windows") {
		failf("a change carries criticality or windows")
	}
	if o.has("criticality") {
		v := o.int("criticality", 1, 5)
		c.crit = &v
	}
	if o.has("windows") {
		c.windows = o.windows("windows")
	}
	c.day = o.day()
	return c, nil
}

func (c *changeCmd) apply(s *State) (int, interface{}) {
	d := s.deps[c.dep]
	if c.crit != nil {
		d.Crit = *c.crit
	}
	if c.windows != nil {
		d.Windows = append([]int64(nil), c.windows...)
	}
	return 200, map[string]interface{}{"deployment": s.deploymentJSON(d)}
}

// ---- POST /plans

type planCmd struct {
	dayOf
	slots int64
}

func parsePlan(raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "day", "slots")
	return &planCmd{slots: o.int("slots", 0, 1000), dayOf: dayOf{o.day()}}, nil
}

func (c *planCmd) apply(s *State) (int, interface{}) {
	if _, done := s.plans[c.day]; done {
		return 409, errBody("already_planned", "this day already has a plan")
	}
	var ups []Upgrade
	if s.legacy {
		ups = s.buildPlanStage1(c.day, int(c.slots))
	} else {
		ups = s.buildPlan(c.day, int(c.slots))
	}
	s.plans[c.day] = ups
	list := make([]interface{}, 0, len(ups))
	for _, u := range ups {
		list = append(list, s.pkgFields(u.Pkg, map[string]interface{}{
			"deployment_id": u.Dep, "version": u.Version.Text}))
	}
	return 201, map[string]interface{}{"plan": map[string]interface{}{
		"day": c.day, "slots": c.slots, "upgrades": list}}
}

// execute runs a validated command for caller under key (§12, §3): a repeat returns the
// stored response, otherwise the stale check and the command run and the outcome is stored.
// logged reports whether the state changed and the request must be journaled.
func (s *State) execute(caller, path, key string, raw []byte, cmd Command) (status int, resp []byte, logged bool) {
	canon, _ := canonical(raw)
	if st := s.idem[caller][key]; st != nil {
		if st.Path == path && st.Body == canon {
			return st.Status, st.Resp, false
		}
		out, _ := json.Marshal(errBody("idempotency_key_reuse", "key used with another request"))
		return 409, out, false
	}
	var body interface{}
	if cmd.Day() < s.highestDay {
		status, body = 409, errBody("stale_time", "day is before the highest accepted day")
	} else {
		status, body = cmd.apply(s)
		if status == 200 || status == 201 {
			s.highestDay = cmd.Day()
		}
	}
	resp, _ = json.Marshal(body)
	if s.idem[caller] == nil {
		s.idem[caller] = map[string]*Stored{}
	}
	s.idem[caller][key] = &Stored{Path: path, Body: canon, Status: status, Resp: resp}
	return status, resp, true
}

// ---- JSON views

// pkgFields adds a package and its ecosystem to a record. Records made while replaying a
// stage-1 export keep the stage-1 shape, which has no ecosystem.
func (s *State) pkgFields(p Pkg, m map[string]interface{}) map[string]interface{} {
	m["package"] = p.Name
	if !s.legacy {
		m["ecosystem"] = p.Eco
	}
	return m
}

func (s *State) advisoryJSON(a *Advisory) map[string]interface{} {
	ranges := make([]interface{}, 0, len(a.Ranges))
	for _, r := range a.Ranges {
		ranges = append(ranges, map[string]interface{}{
			"introduced": versionPtrJSON(r.Introduced), "fixed": versionPtrJSON(r.Fixed)})
	}
	var exploited interface{}
	if a.Exploited != nil {
		exploited = *a.Exploited
	}
	return s.pkgFields(a.Pkg, map[string]interface{}{"advisory_id": a.ID, "ranges": ranges,
		"severity": a.Sev, "likelihood": a.Lik, "published_day": a.Published,
		"exploited_day": exploited})
}

func (s *State) deploymentJSON(d *Deployment) map[string]interface{} {
	pkgs := make([]interface{}, 0, len(d.Run))
	for _, p := range sortedPkgs(d.Run) {
		pkgs = append(pkgs, s.pkgFields(p, map[string]interface{}{"version": d.Run[p].Text}))
	}
	var last interface{}
	if d.LastScan != nil {
		last = *d.LastScan
	}
	return map[string]interface{}{"deployment_id": d.ID, "team_id": d.Team,
		"criticality": d.Crit, "windows": d.Windows, "packages": pkgs, "last_scan_day": last}
}

// exposureView is the exposure object of §9; a struct encodes much faster than a map for
// pages of hundreds of rows.
type exposureView struct {
	Deployment string `json:"deployment_id"`
	Advisory   string `json:"advisory_id"`
	Ecosystem  string `json:"ecosystem"`
	Package    string `json:"package"`
	Version    string `json:"version"`
	OpenedDay  int64  `json:"opened_day"`
	FixBy      int64  `json:"fix_by"`
	Exploited  bool   `json:"exploited"`
	Overdue    bool   `json:"overdue"`
}

func (s *State) exposureJSON(e *Exposure) exposureView {
	a := s.advs[e.Adv]
	return exposureView{Deployment: e.Dep, Advisory: e.Adv, Ecosystem: a.Pkg.Eco,
		Package: a.Pkg.Name, Version: s.deps[e.Dep].Run[a.Pkg].Text, OpenedDay: e.Opened,
		FixBy: e.FixBy, Exploited: a.Exploited != nil, Overdue: s.highestDay > e.FixBy}
}

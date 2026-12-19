package main

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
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
	release Release
}

func parseRelease(raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "ecosystem", "package", "version", "day", "requires")
	p := o.pkgOf()
	c := &releaseCmd{pkg: p, release: Release{V: o.version("version", p.Eco)}}
	if o.has("requires") {
		items := o.array("requires")
		if len(items) > 10 {
			failf("requires holds at most 10 requirements")
		}
		named := map[string]bool{}
		for _, it := range items {
			ro := asObject(it, "requirement")
			ro.only("requirement", "package", "range")
			name := ro.pkg("package")
			if name == p.Name || named[name] {
				failf("a requirement names another package, at most once")
			}
			named[name] = true
			c.release.Requires = append(c.release.Requires,
				Requirement{Pkg: Pkg{Eco: p.Eco, Name: name}, Range: toRange(ro.raw("range"), p.Eco)})
		}
	}
	c.day = o.day()
	return c, nil
}

func (c *releaseCmd) apply(s *State) (int, interface{}) {
	if s.findRelease(c.pkg, c.release.V) >= 0 {
		return 409, errBody("already_released", "already released")
	}
	s.addRelease(c.pkg, c.release)
	out := s.pkgFields(c.pkg, map[string]interface{}{"version": c.release.V.Text, "day": c.day})
	if s.mode >= modeStage3 {
		out["requires"] = requiresJSON(c.release.Requires)
	}
	return 201, map[string]interface{}{"release": out}
}

func requiresJSON(reqs []Requirement) []interface{} {
	out := make([]interface{}, 0, len(reqs))
	for _, r := range reqs {
		out = append(out, map[string]interface{}{"package": r.Pkg.Name, "range": rangeJSON(r.Range)})
	}
	return out
}

func rangeJSON(r Range) map[string]interface{} {
	return map[string]interface{}{"introduced": versionPtrJSON(r.Introduced), "fixed": versionPtrJSON(r.Fixed)}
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
		a.Ranges = append(a.Ranges, toRange(it, a.Pkg.Eco))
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
	adv   string
	since int64 // stage 4: the day from which it has been exploited; the flag's day without one
}

func parseExploited(adv string, raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "day", "since")
	c := &exploitedCmd{adv: adv, dayOf: dayOf{o.day()}}
	c.since = c.day
	if o.has("since") {
		c.since = o.int("since", 0, c.day)
	}
	return c, nil
}

func (c *exploitedCmd) apply(s *State) (int, interface{}) {
	a := s.advs[c.adv]
	if a.Withdrawn != nil {
		return 409, errBody("withdrawn", "advisory withdrawn")
	}
	if a.Exploited != nil {
		return 409, errBody("already_exploited", "advisory already flagged")
	}
	if c.since < a.Published {
		return 409, errBody("before_publication", "since is before the advisory's publication")
	}
	since := c.since
	a.Exploited, a.exploitedSeq = &since, s.seq
	if since < s.highestDay && (s.rewrote < 0 || since < s.rewrote) {
		s.rewrote = since
	}
	return 200, map[string]interface{}{"advisory": s.advisoryJSON(a)}
}

// ---- POST /advisories/{id}/amendments and /withdrawal (stage 4)

type amendmentCmd struct {
	dayOf
	adv    string
	ranges []Range // nil when unchanged
	sev    *int64
}

func parseAmendment(a *Advisory, raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "day", "ranges", "severity")
	c := &amendmentCmd{adv: a.ID}
	if !o.has("ranges") && !o.has("severity") {
		failf("an amendment carries ranges or severity")
	}
	if o.has("ranges") {
		items := o.array("ranges")
		if len(items) < 1 || len(items) > 10 {
			failf("ranges must hold 1 to 10 ranges")
		}
		for _, it := range items {
			c.ranges = append(c.ranges, toRange(it, a.Pkg.Eco))
		}
	}
	if o.has("severity") {
		sev := o.int("severity", 0, 100)
		c.sev = &sev
	}
	c.day = o.day()
	return c, nil
}

func (c *amendmentCmd) apply(s *State) (int, interface{}) {
	a := s.advs[c.adv]
	if a.Withdrawn != nil {
		return 409, errBody("withdrawn", "advisory withdrawn")
	}
	if c.ranges != nil {
		a.Ranges = c.ranges
	}
	if c.sev != nil {
		a.Sev = *c.sev
	}
	day := c.day
	a.AmendedDay = &day
	a.versions = append(a.versions, advVersion{at: s.now(c.day), ranges: a.Ranges, sev: a.Sev})
	s.advisoryChanged(a, c.day)
	return 200, map[string]interface{}{"advisory": s.advisoryJSON(a)}
}

type withdrawalCmd struct {
	dayOf
	adv string
}

func parseWithdrawal(adv string, raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "day")
	return &withdrawalCmd{adv: adv, dayOf: dayOf{o.day()}}, nil
}

func (c *withdrawalCmd) apply(s *State) (int, interface{}) {
	a := s.advs[c.adv]
	if a.Withdrawn != nil {
		return 409, errBody("withdrawn", "advisory withdrawn")
	}
	at := s.now(c.day)
	a.Withdrawn = &at
	s.advisoryChanged(a, c.day)
	return 200, map[string]interface{}{"advisory": s.advisoryJSON(a)}
}

// ---- POST /acceptances (stage 4)

type acceptanceCmd struct {
	dayOf
	caller, dep, adv string
	until            int64
}

func parseAcceptance(caller string, raw []byte) (cmd Command, err error) {
	defer catchInvalid(&err)
	o := asObject(raw, "body")
	o.only("body", "deployment_id", "advisory_id", "until", "day")
	c := &acceptanceCmd{caller: caller, dep: o.id("deployment_id"), adv: o.id("advisory_id"), dayOf: dayOf{o.day()}}
	c.until = o.int("until", c.day, maxDay)
	return c, nil
}

func (c *acceptanceCmd) apply(s *State) (int, interface{}) {
	d := s.deps[c.dep]
	if d == nil || (c.caller != callerOps && teamCaller(d.Team) != c.caller) {
		return 404, errBody("not_found", "unknown deployment")
	}
	a := s.advs[c.adv]
	if a == nil {
		return 409, errBody("not_exposed", "the deployment has no open exposure to the advisory")
	}
	if _, open := s.exposures[d.ID].opened(a.Index); !open {
		return 409, errBody("not_exposed", "the deployment has no open exposure to the advisory")
	}
	if s.accepts[d.ID] == nil {
		s.accepts[d.ID] = map[int32][]acceptance{}
	}
	s.accepts[d.ID][a.Index] = append(s.accepts[d.ID][a.Index], acceptance{from: c.day, until: c.until})
	return 201, map[string]interface{}{"acceptance": map[string]interface{}{
		"deployment_id": c.dep, "advisory_id": c.adv, "from": c.day, "until": c.until}}
}

// ---- POST /deployments/{id}/scans

type scanCmd struct {
	dayOf
	dep   string
	run   map[Pkg]Version
	order []Pkg // the packages in package order, when known (journaled scans)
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
	run := c.run // the command's own map becomes what the deployment runs
	for p, v := range run {
		rel := s.releaseNamed(p, v.Text)
		if rel == nil {
			if v.versionKey == nil { // a journaled scan, read without parsing (decodeScan)
				v, _ = parseVersion(p.Eco, v.Text)
				run[p] = v
			}
			rel = s.release(p, v)
		}
		if rel == nil {
			return 409, s.unknownRelease(run)
		}
		// Keep the text the scan wrote but share the release's parsed key, so a quarter
		// of rescans does not hold a parsed copy of every version it reported.
		run[p] = Version{Eco: v.Eco, Text: v.Text, versionKey: rel.V.versionKey}
	}
	d := s.deps[c.dep]
	if c.day < s.highestDay {
		s.applyLateScan(d, run, c.order, c.day)
	} else {
		s.applyScan(d, run, c.order, c.day)
	}
	if s.replaying {
		return 200, nil // the answer is rendered again from the history when repeated
	}
	return 200, map[string]interface{}{"deployment": s.deploymentJSON(d)}
}

// unknownRelease names the first package, in package order, whose version is not released.
func (s *State) unknownRelease(run map[Pkg]Version) interface{} {
	for _, p := range sortedPkgs(run) {
		if s.findRelease(p, run[p]) < 0 {
			return errBody("unknown_release", p.Name+" "+run[p].Text+" is not released")
		}
	}
	return nil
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
	s.record(d, c.day, false)
	return 200, map[string]interface{}{"deployment": s.deploymentJSON(d)}
}

// ---- POST /plans

type planCmd struct {
	dayOf
	slots int64
	// recorded is the plan as first made, when replaying the journal: a stage-3 plan may
	// stop at its deadline, so it is replayed from the record rather than recomputed.
	recorded []Upgrade
	made     []Upgrade // the plan this command made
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
	switch {
	case c.recorded != nil:
		ups = c.recorded
	case s.mode == modeStage1:
		ups = s.buildPlanStage1(c.day, int(c.slots))
	case s.mode == modeStage2:
		ups = s.buildPlanStage2(c.day, int(c.slots))
	default:
		ups = s.buildPlan(c.day, int(c.slots))
	}
	c.made = ups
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
func (s *State) execute(caller, path, key string, digest [32]byte, cmd Command) (status int, resp []byte, logged bool) {
	if st := s.idem[caller][key]; st != nil {
		if st.Path == path && st.Body == digest {
			return st.Status, s.storedResponse(st), false
		}
		out, _ := json.Marshal(errBody("idempotency_key_reuse", "key used with another request"))
		return 409, out, false
	}
	var body interface{}
	s.seq++ // this request's place in the order of moments
	if cmd.Day() > s.highestDay {
		s.settle() // the highest day is about to be over
	}
	if cmd.Day() < s.earliestAllowed(cmd) {
		status, body = 409, errBody("stale_time", "day is before the highest accepted day")
	} else {
		status, body = cmd.apply(s)
		if (status == 200 || status == 201) && cmd.Day() > s.highestDay {
			s.dayStarts = append(s.dayStarts, dayStart{day: cmd.Day(), seq: s.seq})
			s.highestDay = cmd.Day()
		}
	}
	d := deploymentAnswered(s, cmd, status)
	if d == nil || !s.replaying {
		resp, _ = json.Marshal(body) // a replay needs no answer it can render again later
	}
	if s.idem[caller] == nil {
		s.idem[caller] = map[string]*Stored{}
	}
	stored := &Stored{Path: path, Body: digest, Status: status, Resp: resp}
	if d != nil {
		// Scans and changes answer with the deployment, which the history already keeps:
		// remember that instead of the bytes, and render it again for a repeat.
		at := d.now()
		stored.Resp, stored.dep, stored.at, stored.mode = nil, d, &at, s.mode
	}
	s.idem[caller][key] = stored
	return status, resp, true
}

// lateScanDays is how far before the highest accepted day a scan may be dated (stage 4).
const lateScanDays = 14

// earliestAllowed is the lowest day cmd may carry (§3, stage 4 "Late scans"): the highest
// accepted day, or for a scan up to 14 days before it, but not before an imported earlier
// service's quarter ended.
func (s *State) earliestAllowed(cmd Command) int64 {
	if _, isScan := cmd.(*scanCmd); isScan && s.mode >= modeStage4 {
		earliest := s.highestDay - lateScanDays
		if earliest < s.knownFloor {
			earliest = s.knownFloor
		}
		if earliest > s.highestDay {
			earliest = s.highestDay
		}
		return earliest
	}
	return s.highestDay
}

// deploymentAnswered is the deployment a successful scan or change answered with.
func deploymentAnswered(s *State, cmd Command, status int) *Deployment {
	if status != 200 {
		return nil
	}
	switch c := cmd.(type) {
	case *scanCmd:
		return s.deps[c.dep]
	case *changeCmd:
		return s.deps[c.dep]
	}
	return nil
}

// storedResponse is the body first sent for a stored request.
func (s *State) storedResponse(st *Stored) []byte {
	if st.at == nil {
		return st.Resp
	}
	mode := s.mode
	s.mode = st.mode // the shape of the service that answered
	out, _ := json.Marshal(map[string]interface{}{"deployment": s.deploymentAtJSON(st.dep, *st.at)})
	s.mode = mode
	return out
}

// ---- JSON views

// pkgFields adds a package and its ecosystem to a record. Records made while replaying a
// stage-1 export keep the stage-1 shape, which has no ecosystem.
func (s *State) pkgFields(p Pkg, m map[string]interface{}) map[string]interface{} {
	m["package"] = p.Name
	if s.mode != modeStage1 {
		m["ecosystem"] = p.Eco
	}
	return m
}

func (s *State) advisoryJSON(a *Advisory) map[string]interface{} {
	ranges := make([]interface{}, 0, len(a.Ranges))
	for _, r := range a.Ranges {
		ranges = append(ranges, rangeJSON(r))
	}
	var exploited interface{}
	if a.Exploited != nil {
		exploited = *a.Exploited
	}
	out := s.pkgFields(a.Pkg, map[string]interface{}{"advisory_id": a.ID, "ranges": ranges,
		"severity": a.Sev, "likelihood": a.Lik, "published_day": a.Published,
		"exploited_day": exploited})
	if s.mode >= modeStage4 {
		var amended, withdrawn interface{}
		if a.AmendedDay != nil {
			amended = *a.AmendedDay
		}
		if a.Withdrawn != nil {
			withdrawn = a.Withdrawn.day
		}
		out["amended_day"], out["withdrawn_day"] = amended, withdrawn
	}
	return out
}

// planRecord is how a made plan is kept in the journal.
type planRecord struct {
	Dep     string `json:"d"`
	Eco     string `json:"e"`
	Package string `json:"p"`
	Version string `json:"v"`
}

func encodePlan(ups []Upgrade) []planRecord {
	recs := make([]planRecord, 0, len(ups))
	for _, u := range ups {
		recs = append(recs, planRecord{u.Dep, u.Pkg.Eco, u.Pkg.Name, u.Version.Text})
	}
	return recs
}

func decodePlan(recs []planRecord) ([]Upgrade, bool) {
	ups := make([]Upgrade, 0, len(recs))
	for _, r := range recs {
		v, ok := parseVersion(r.Eco, r.Version)
		if !ok || !validEcosystem(r.Eco) {
			return nil, false
		}
		ups = append(ups, Upgrade{Dep: r.Dep, Pkg: Pkg{r.Eco, r.Package}, Version: v})
	}
	return ups, true
}

// parseJournaledScan reads a scan from the journal. It was validated when it was first
// accepted, so a typed decoding is enough; it gives the same scan as parseScan.
func parseJournaledScan(dep string, raw []byte) (Command, error) {
	var body struct {
		Day      int64 `json:"day"`
		Packages []struct {
			Ecosystem *string `json:"ecosystem"`
			Package   string  `json:"package"`
			Version   string  `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, err
	}
	c := &scanCmd{dep: dep, run: make(map[Pkg]Version, len(body.Packages)), dayOf: dayOf{body.Day}}
	for _, p := range body.Packages {
		key := Pkg{Eco: ecoPlain, Name: p.Package}
		if p.Ecosystem != nil {
			key.Eco = *p.Ecosystem
		}
		v, ok := parseVersion(key.Eco, p.Version)
		if !ok {
			return nil, invalid{"journaled scan has an invalid version"}
		}
		c.run[key] = v
	}
	return c, nil
}

// encodeScan writes a validated scan compactly for the journal: its day, then one line per
// package of ecosystem, name and version separated by tabs. Names and versions hold no
// tabs or newlines.
func encodeScan(c *scanCmd) string {
	var b strings.Builder
	b.WriteString(strconv.FormatInt(c.day, 10))
	for _, p := range sortedPkgs(c.run) {
		b.WriteString("\n" + p.Eco + "\t" + p.Name + "\t" + c.run[p].Text)
	}
	return b.String()
}

// decodeScan reads a scan written by encodeScan.
func decodeScan(dep, text string) (Command, error) {
	lines := strings.Split(text, "\n")
	day, err := strconv.ParseInt(lines[0], 10, 64)
	if err != nil {
		return nil, err
	}
	c := &scanCmd{dep: dep, run: make(map[Pkg]Version, len(lines)-1), dayOf: dayOf{day},
		order: make([]Pkg, 0, len(lines)-1)}
	for _, line := range lines[1:] {
		f := strings.Split(line, "\t")
		if len(f) != 3 || !validEcosystem(f[0]) {
			return nil, invalid{"journaled scan is unreadable"}
		}
		// Parsed only if no release is written the same way (see scanCmd.apply).
		c.run[Pkg{f[0], f[1]}] = Version{Eco: f[0], Text: f[2]}
		c.order = append(c.order, Pkg{f[0], f[1]}) // encodeScan wrote them in package order
	}
	return c, nil
}

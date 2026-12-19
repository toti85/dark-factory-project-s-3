package main

import "sort"

// Caller identities. Teams are "team:<team_id>".
const (
	callerFeed    = "feed"
	callerScanner = "scanner"
	callerOps     = "ops"
)

func teamCaller(teamID string) string { return "team:" + teamID }

type Deployment struct {
	ID       string
	Team     string
	Crit     int64
	Windows  []int64
	Run      map[string]Version // package -> version it runs (latest scan)
	LastScan *int64
}

func (d *Deployment) inWindow(day int64) bool {
	for _, w := range d.Windows {
		if day%7 == w {
			return true
		}
	}
	return false
}

type Advisory struct {
	ID        string
	Pkg       string
	Ranges    []Range
	Sev       int64
	Lik       int64
	Published int64
	Exploited *int64
}

func (a *Advisory) exploitedBy(day int64) bool { return a.Exploited != nil && *a.Exploited <= day }

// fixByDelta is the days to fix an exposure to an advisory of the given severity (§9).
func fixByDelta(sev int64) int64 {
	switch {
	case sev >= 90:
		return 7
	case sev >= 70:
		return 30
	case sev >= 40:
		return 90
	default:
		return 180
	}
}

type Exposure struct {
	Dep    string
	Adv    string
	Opened int64
	FixBy  int64
}

type Upgrade struct {
	Dep     string
	Pkg     string
	Version Version
}

// Stored is a completed response kept for an idempotency key (§12).
type Stored struct {
	Path   string
	Body   string // canonical request body
	Status int
	Resp   []byte
}

// State is the whole service state, derived from a reset base and a log of commands.
type State struct {
	teams      map[string]bool
	deps       map[string]*Deployment
	tokens     map[string]string // token -> caller
	everHeld   map[string]bool
	releases   map[string][]Version // package -> sorted ascending
	advs       map[string]*Advisory
	advsByPkg  map[string][]*Advisory
	exposures  map[string]map[string]*Exposure // deployment -> advisory -> open exposure
	plans      map[int64][]Upgrade
	depOrder   []string // deployment ids in order; deployments are fixed by the reset
	highestDay int64
	idem       map[string]map[string]*Stored // caller -> key -> response
}

func newState(base *ResetBody) *State {
	s := &State{
		teams:     map[string]bool{},
		deps:      map[string]*Deployment{},
		tokens:    map[string]string{},
		everHeld:  map[string]bool{},
		releases:  map[string][]Version{},
		advs:      map[string]*Advisory{},
		advsByPkg: map[string][]*Advisory{},
		exposures: map[string]map[string]*Exposure{},
		plans:     map[int64][]Upgrade{},
		idem:      map[string]map[string]*Stored{},
	}
	for _, t := range base.Teams {
		s.teams[t.ID] = true
		s.setToken(teamCaller(t.ID), t.Token)
	}
	for _, d := range base.Deployments {
		s.deps[d.ID] = &Deployment{ID: d.ID, Team: d.Team, Crit: d.Crit,
			Windows: append([]int64(nil), d.Windows...), Run: map[string]Version{}}
	}
	for id := range s.deps {
		s.depOrder = append(s.depOrder, id)
	}
	sort.Strings(s.depOrder)
	s.setToken(callerFeed, base.FeedToken)
	s.setToken(callerScanner, base.ScannerToken)
	s.setToken(callerOps, base.OpsToken)
	return s
}

// setToken makes token the only token of caller. The empty token (no reset yet) is no token.
func (s *State) setToken(caller, token string) {
	if token == "" {
		return
	}
	for t, c := range s.tokens {
		if c == caller {
			delete(s.tokens, t)
		}
	}
	s.tokens[token] = caller
	s.everHeld[token] = true
}

func (s *State) released(pkg string, v Version) bool {
	rs := s.releases[pkg]
	i := sort.Search(len(rs), func(i int) bool { return rs[i].cmp(v) >= 0 })
	return i < len(rs) && rs[i] == v
}

func (s *State) addRelease(pkg string, v Version) {
	rs := s.releases[pkg]
	i := sort.Search(len(rs), func(i int) bool { return rs[i].cmp(v) >= 0 })
	rs = append(rs, Version{})
	copy(rs[i+1:], rs[i:])
	rs[i] = v
	s.releases[pkg] = rs
}

func (s *State) openExposure(dep string, a *Advisory, day int64) {
	m := s.exposures[dep]
	if m == nil {
		m = map[string]*Exposure{}
		s.exposures[dep] = m
	}
	m[a.ID] = &Exposure{Dep: dep, Adv: a.ID, Opened: day, FixBy: day + fixByDelta(a.Sev)}
}

func (s *State) addAdvisory(a *Advisory) {
	s.advs[a.ID] = a
	s.advsByPkg[a.Pkg] = append(s.advsByPkg[a.Pkg], a)
	for _, d := range s.deps {
		if v, ok := d.Run[a.Pkg]; ok && rangesContain(a.Ranges, v) {
			s.openExposure(d.ID, a, a.Published)
		}
	}
}

// applyScan replaces what d runs and opens or closes its exposures (§1 rules 1 and 2).
func (s *State) applyScan(d *Deployment, run map[string]Version, day int64) {
	d.Run = run
	d.LastScan = &day
	holds := map[string]*Advisory{}
	for pkg, v := range run {
		for _, a := range s.advsByPkg[pkg] {
			if rangesContain(a.Ranges, v) {
				holds[a.ID] = a
			}
		}
	}
	for id := range s.exposures[d.ID] {
		if holds[id] == nil {
			delete(s.exposures[d.ID], id)
		}
	}
	for id, a := range holds {
		if s.exposures[d.ID][id] == nil {
			s.openExposure(d.ID, a, day)
		}
	}
}

// weight is an open exposure's weight on day (§11).
func (s *State) weight(e *Exposure, day int64) int64 {
	a := s.advs[e.Adv]
	return newWeight(s.deps[e.Dep], a, day) * overdueFactor(e, day)
}

// newWeight is the weight on day of an exposure that is not overdue.
func newWeight(d *Deployment, a *Advisory, day int64) int64 {
	w := d.Crit * a.Sev
	if a.exploitedBy(day) {
		w *= 10
	}
	return w
}

func overdueFactor(e *Exposure, day int64) int64 {
	if day > e.FixBy {
		return 5
	}
	return 1
}

// exposurePage returns up to limit open exposures in (deployment_id, advisory_id) order
// that sort after (afterDep, afterAdv) when hasAfter, among deployments keep accepts. It
// walks deployments in order and sorts only the deployments it reaches, so a page costs
// O(deployments + page) rather than a sort of every open exposure.
func (s *State) exposurePage(keep func(d *Deployment) bool, afterDep, afterAdv string, hasAfter bool, limit int) ([]*Exposure, bool) {
	page := make([]*Exposure, 0, limit)
	first := 0
	if hasAfter {
		first = sort.SearchStrings(s.depOrder, afterDep)
	}
	for _, depID := range s.depOrder[first:] {
		m := s.exposures[depID]
		if len(m) == 0 || !keep(s.deps[depID]) {
			continue
		}
		advs := make([]string, 0, len(m))
		for id := range m {
			if !hasAfter || depID > afterDep || id > afterAdv {
				advs = append(advs, id)
			}
		}
		sort.Strings(advs)
		for _, id := range advs {
			if len(page) == limit {
				return page, true
			}
			page = append(page, m[id])
		}
	}
	return page, false
}

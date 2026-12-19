package main

import "sort"

// Caller identities. Teams are "team:<team_id>".
const (
	callerFeed    = "feed"
	callerScanner = "scanner"
	callerOps     = "ops"
)

func teamCaller(teamID string) string { return "team:" + teamID }

// Pkg is a package in its ecosystem: the same name in two ecosystems is two packages.
type Pkg struct {
	Eco  string
	Name string
}

func pkgLess(a, b Pkg) bool {
	if a.Eco != b.Eco {
		return a.Eco < b.Eco
	}
	return a.Name < b.Name
}

type Freeze struct{ From, Until int64 }

type Deployment struct {
	ID       string
	Team     string
	Crit     int64
	Windows  []int64
	Run      map[Pkg]Version // what the latest scan reported, as it wrote it
	LastScan *int64
	Freezes  []Freeze
	History  []DeploymentAt // one entry per scan or change, in day order
}

// DeploymentAt is a deployment as it stood after a scan or change on Day. Run maps are
// never modified after a scan installs them, so entries share them safely.
type DeploymentAt struct {
	Day      int64
	Crit     int64
	Windows  []int64
	Run      map[Pkg]Version
	LastScan *int64
}

// record appends the deployment's current values to its history.
func (d *Deployment) record(day int64) {
	d.History = append(d.History, DeploymentAt{Day: day, Crit: d.Crit, Windows: d.Windows,
		Run: d.Run, LastScan: d.LastScan})
}

// at returns the deployment as it stood at the end of day. The first entry is the reset.
func (d *Deployment) at(day int64) DeploymentAt {
	i := sort.Search(len(d.History), func(i int) bool { return d.History[i].Day > day })
	if i == 0 {
		return d.History[0]
	}
	return d.History[i-1]
}

func (d *Deployment) inWindow(day int64) bool {
	for _, w := range d.Windows {
		if day%7 == w {
			return true
		}
	}
	return false
}

func (d *Deployment) frozen(day int64) bool {
	for _, f := range d.Freezes {
		if f.From <= day && day <= f.Until {
			return true
		}
	}
	return false
}

type Advisory struct {
	ID        string
	Pkg       Pkg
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
	Closed *int64 // the day it stopped holding; nil while open
}

// openAt reports whether the exposure was open at the end of day.
func (e *Exposure) openAt(day int64) bool {
	return e.Opened <= day && (e.Closed == nil || *e.Closed > day)
}

// Requirement is a release's requirement on another package of its ecosystem (stage 3).
type Requirement struct {
	Pkg   Pkg
	Range Range
}

// Release is a released version, kept as released.
type Release struct {
	V        Version
	Yanked   bool
	Requires []Requirement
}

type Upgrade struct {
	Dep     string
	Pkg     Pkg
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
	depOrder   []string          // deployment ids in order; deployments are fixed by the reset
	tokens     map[string]string // token -> caller
	everHeld   map[string]bool
	releases   map[Pkg][]Release // sorted ascending; no two are the same version
	advs       map[string]*Advisory
	advsByPkg  map[Pkg][]*Advisory
	exposures  map[string]map[string]*Exposure // deployment -> advisory -> open exposure
	history    map[string][]*Exposure          // deployment -> every exposure, in opening order
	plans      map[int64][]Upgrade
	highestDay int64
	idem       map[string]map[string]*Stored // caller -> key -> response
	// mode is the service whose commands are being run: modeStage1 or modeStage2 while
	// an imported export of that service replays, so its responses take that service's
	// shape and its plans that service's policy and repeat exactly as first sent.
	mode int
	// asOfFloor is the earliest day as_of may name: the past before an import of an
	// earlier service's export is not recorded.
	asOfFloor int64
}

const (
	modeStage1 = 1
	modeStage2 = 2
	modeStage3 = 3
)

func newState(base *ResetBody) *State {
	s := &State{
		teams:     map[string]bool{},
		deps:      map[string]*Deployment{},
		tokens:    map[string]string{},
		everHeld:  map[string]bool{},
		releases:  map[Pkg][]Release{},
		advs:      map[string]*Advisory{},
		advsByPkg: map[Pkg][]*Advisory{},
		exposures: map[string]map[string]*Exposure{},
		history:   map[string][]*Exposure{},
		mode:      modeStage3,
		plans:     map[int64][]Upgrade{},
		idem:      map[string]map[string]*Stored{},
	}
	for _, t := range base.Teams {
		s.teams[t.ID] = true
		s.setToken(teamCaller(t.ID), t.Token)
	}
	for _, d := range base.Deployments {
		dep := &Deployment{ID: d.ID, Team: d.Team, Crit: d.Crit,
			Windows: append([]int64(nil), d.Windows...), Run: map[Pkg]Version{}}
		dep.record(0)
		s.deps[d.ID] = dep
		s.depOrder = append(s.depOrder, d.ID)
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

// findRelease returns the index of the release that is the same version as v, or -1.
func (s *State) findRelease(p Pkg, v Version) int {
	rs := s.releases[p]
	i := sort.Search(len(rs), func(i int) bool { return rs[i].V.cmp(v) >= 0 })
	if i < len(rs) && rs[i].V.cmp(v) == 0 {
		return i
	}
	return -1
}

func (s *State) addRelease(p Pkg, r Release) {
	rs := s.releases[p]
	i := sort.Search(len(rs), func(i int) bool { return rs[i].V.cmp(r.V) >= 0 })
	rs = append(rs, Release{})
	copy(rs[i+1:], rs[i:])
	rs[i] = r
	s.releases[p] = rs
}

// release returns the release of the version v of p, or nil.
func (s *State) release(p Pkg, v Version) *Release {
	if i := s.findRelease(p, v); i >= 0 {
		return &s.releases[p][i]
	}
	return nil
}

func (s *State) openExposure(dep string, a *Advisory, day int64) {
	m := s.exposures[dep]
	if m == nil {
		m = map[string]*Exposure{}
		s.exposures[dep] = m
	}
	e := &Exposure{Dep: dep, Adv: a.ID, Opened: day, FixBy: day + fixByDelta(a.Sev)}
	m[a.ID] = e
	s.history[dep] = append(s.history[dep], e)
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
func (s *State) applyScan(d *Deployment, run map[Pkg]Version, day int64) {
	d.Run = run
	d.LastScan = &day
	d.record(day)
	holds := map[string]*Advisory{}
	for p, v := range run {
		for _, a := range s.advsByPkg[p] {
			if rangesContain(a.Ranges, v) {
				holds[a.ID] = a
			}
		}
	}
	for id, e := range s.exposures[d.ID] {
		if holds[id] == nil {
			closed := day
			e.Closed = &closed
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

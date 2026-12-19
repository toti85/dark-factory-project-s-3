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
	RunList  runList         // the same, as a list in package order
	LastScan *int64
	Freezes  []Freeze
	History  []DeploymentAt // at most one entry per day, in day order
	Scans    []scanRec      // every scan, in moment order (stage 4: scans may come late)
	// unsettled: exposures changed on the latest entry's day and its open list is not
	// yet built (see settle)
	unsettled bool
}

// DeploymentAt is a deployment as it stood after a scan, a change or an advisory's
// publication on Day, with the exposures it then had open. Run maps and Open lists are
// never modified once recorded, so entries share them safely.
type DeploymentAt struct {
	Day      int64
	Crit     int64
	Windows  []int64
	Run      runList
	LastScan *int64
	Open     []openRef // in no particular order
}

// runList is what a deployment runs, in package order: a compact form for history.
type runList []runned

type runned struct {
	Pkg Pkg
	V   Version
}

func newRunList(run map[Pkg]Version) runList {
	out := make(runList, 0, len(run))
	for _, p := range sortedPkgs(run) {
		out = append(out, runned{p, run[p]})
	}
	return out
}

// get returns the version of p in the list.
func (l runList) get(p Pkg) (Version, bool) {
	i := sort.Search(len(l), func(i int) bool { return !pkgLess(l[i].Pkg, p) })
	if i < len(l) && l[i].Pkg == p {
		return l[i].V, true
	}
	return Version{}, false
}

// openRef is an open exposure in a history entry: the advisory's index and the opening day.
type openRef struct {
	adv    int32
	opened int64
}

// record notes the deployment's current values in its history. Only the end of a day
// can be read back, so a deployment has one entry per day: a later event the same day
// overwrites it. When exposures changed, the entry's open list is built once the day is
// over (settle), from the exposures as they then stand.
func (s *State) record(d *Deployment, day int64, exposuresChanged bool) {
	at := DeploymentAt{Day: day, Crit: d.Crit, Windows: d.Windows, Run: d.RunList, LastScan: d.LastScan}
	if n := len(d.History); n > 0 && d.History[n-1].Day == day {
		at.Open = d.History[n-1].Open
		d.History[n-1] = at
	} else {
		if n > 0 {
			at.Open = d.History[n-1].Open
		}
		d.History = append(d.History, at)
	}
	if exposuresChanged && !d.unsettled {
		d.unsettled = true
		s.unsettled = append(s.unsettled, d)
	}
}

// settle builds the open lists of the entries recorded on the highest accepted day; it
// runs before a request moves past that day, when those entries become final.
func (s *State) settle() {
	if len(s.unsettled) == 0 {
		return
	}
	for _, d := range s.unsettled {
		if !d.unsettled {
			continue // rebuilt since (recompute)
		}
		m := s.exposures[d.ID]
		open := make([]openRef, 0, len(m))
		for i, opened := range m {
			open = append(open, openRef{adv: i, opened: opened})
		}
		d.History[len(d.History)-1].Open = open
		d.unsettled = false
	}
	s.unsettled = s.unsettled[:0]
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
	Ranges    []Range // the current ranges and severity
	Sev       int64
	Lik       int64
	Published int64
	Exploited *int64
	Index     int32 // position in State.advList
	mark      int   // scratch for applyScan: the scan that last found it holding
	// Stage 4: amendments and withdrawal, by moment (see timeline.go).
	versions     []advVersion // the publication, then each amendment
	AmendedDay   *int64
	Withdrawn    *moment
	exploitedSeq int64 // when the exploited flag was accepted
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

// Exposure is an open exposure. Its fix-by day depends on the advisory's severity on the
// day read (stage 4 rule 5), so it is worked out when read (fixBy).
type Exposure struct {
	Dep    string
	Adv    string
	Opened int64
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
	Body   [32]byte // sha256 of the canonical request body
	Status int
	Resp   []byte
	// A scan or change keeps, instead of Resp, the deployment it answered with as it then
	// stood and the mode of the service that answered (see storedResponse).
	dep  *Deployment
	at   *DeploymentAt
	mode int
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
	exposures  map[string]map[int32]int64   // deployment -> advisory index -> opening day of the open exposure
	advList    []*Advisory                  // advisories in publication order
	unsettled  []*Deployment                // deployments whose latest entry awaits settle
	contains   map[*versionKey]containsMemo // see containing
	pkgRev     map[Pkg]int                  // bumps when a package's advisories change
	pkgRevised map[Pkg]bool                 // a package's advisories were amended or withdrawn
	scanMark   int                          // see applyScan
	byText     map[Pkg]map[string]int       // package -> release text -> position
	plans      map[int64][]Upgrade
	// Stage 4 (timeline.go)
	seq        int64 // the moment's order of the request being run: one per journaled request
	advEvents  []advEvent
	lateScans  []lateScan // in seq order
	dayStarts  []dayStart // in day order
	accepts    map[string]map[int32][]acceptance
	rewrote    int64 // the earliest day a late scan rewrote while running a request, or -1
	highestDay int64
	idem       map[string]map[string]*Stored // caller -> key -> response
	// mode is the service whose commands are being run: modeStage1 or modeStage2 while
	// an imported export of that service replays, so its responses take that service's
	// shape and its plans that service's policy and repeat exactly as first sent.
	mode int
	// replaying is set while journaled commands are run again (restart or import)
	replaying bool
	// asOfFloor is the earliest day as_of may name: the past before an import of an
	// earlier service's export is not recorded.
	asOfFloor int64
	// knownFloor is the earliest day a late scan or known may name: before an import of an
	// earlier service's export, what was known when is not recorded.
	knownFloor int64
}

const (
	modeStage1 = 1
	modeStage2 = 2
	modeStage3 = 3
	modeStage4 = 4
)

func newState(base *ResetBody) *State {
	s := &State{
		teams:      map[string]bool{},
		deps:       map[string]*Deployment{},
		tokens:     map[string]string{},
		everHeld:   map[string]bool{},
		releases:   map[Pkg][]Release{},
		advs:       map[string]*Advisory{},
		advsByPkg:  map[Pkg][]*Advisory{},
		exposures:  map[string]map[int32]int64{},
		contains:   map[*versionKey]containsMemo{},
		pkgRev:     map[Pkg]int{},
		pkgRevised: map[Pkg]bool{},
		accepts:    map[string]map[int32][]acceptance{},
		rewrote:    -1,
		byText:     map[Pkg]map[string]int{},
		mode:       modeStage4,
		plans:      map[int64][]Upgrade{},
		idem:       map[string]map[string]*Stored{},
	}
	for _, t := range base.Teams {
		s.teams[t.ID] = true
		s.setToken(teamCaller(t.ID), t.Token)
	}
	for _, d := range base.Deployments {
		dep := &Deployment{ID: d.ID, Team: d.Team, Crit: d.Crit,
			Windows: append([]int64(nil), d.Windows...), Run: map[Pkg]Version{}}
		s.deps[d.ID] = dep
		s.record(dep, 0, true)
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

// releaseNamed returns the release of p written exactly as text, if any.
func (s *State) releaseNamed(p Pkg, text string) *Release {
	if i, ok := s.byText[p][text]; ok {
		return &s.releases[p][i]
	}
	return nil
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
	idx := make(map[string]int, len(rs))
	for j := range rs {
		idx[rs[j].V.Text] = j
	}
	s.byText[p] = idx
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
		m = map[int32]int64{}
		s.exposures[dep] = m
	}
	m[a.Index] = day
}

func (s *State) addAdvisory(a *Advisory) {
	a.Index = int32(len(s.advList))
	a.versions = []advVersion{{at: s.now(a.Published), ranges: a.Ranges, sev: a.Sev}}
	s.advList = append(s.advList, a)
	s.advs[a.ID] = a
	s.advsByPkg[a.Pkg] = append(s.advsByPkg[a.Pkg], a)
	s.pkgRev[a.Pkg]++
	s.advEvents = append(s.advEvents, advEvent{at: s.now(a.Published), adv: a})
	for _, id := range s.depOrder {
		d := s.deps[id]
		if v, ok := d.Run[a.Pkg]; ok && rangesContain(a.Ranges, v) {
			s.openExposure(d.ID, a, a.Published)
			s.record(d, a.Published, true)
		}
	}
}

// applyScan replaces what d runs and opens or closes its exposures (§1 rules 1 and 2).
func (s *State) applyScan(d *Deployment, run map[Pkg]Version, order []Pkg, day int64) {
	d.Run = run
	if order != nil && len(order) == len(run) {
		d.RunList = make(runList, len(order))
		for i, p := range order {
			d.RunList[i] = runned{p, run[p]}
		}
	} else {
		d.RunList = newRunList(run)
	}
	d.LastScan = &day
	d.Scans = append(d.Scans, scanRec{at: s.now(day), run: d.RunList})
	defer s.record(d, day, true)
	// Packages are distinct and an advisory names one package, so no advisory repeats.
	var holds []*Advisory
	for p, v := range run {
		holds = append(holds, s.containing(p, v)...)
	}
	m := s.exposures[d.ID]
	if m == nil {
		m = make(map[int32]int64, len(holds))
		s.exposures[d.ID] = m
	}
	s.scanMark++
	for _, a := range holds {
		a.mark = s.scanMark
		if _, held := m[a.Index]; !held {
			m[a.Index] = day
		} // an exposure that still holds stays the same exposure
	}
	for i := range m {
		if s.advList[i].mark != s.scanMark {
			delete(m, i)
		}
	}
}

// containing lists the advisories of p that cover v now: not withdrawn, v inside their
// current ranges. Versions a scan reports share their release's parsed key, so the answer
// is kept per key until p's advisories change.
func (s *State) containing(p Pkg, v Version) []*Advisory {
	rev := s.pkgRev[p]
	if c, ok := s.contains[v.versionKey]; ok && c.rev == rev {
		return c.advs
	}
	var out []*Advisory
	for _, a := range s.advsByPkg[p] {
		if a.Withdrawn == nil && rangesContain(a.Ranges, v) {
			out = append(out, a)
		}
	}
	s.contains[v.versionKey] = containsMemo{rev: rev, advs: out}
	return out
}

type containsMemo struct {
	rev  int // the package's advisory revision when the answer was worked out
	advs []*Advisory
}

// weight is an open exposure's weight on day (§11): 0 on a day it is accepted.
func (s *State) weight(e *Exposure, day int64) int64 {
	a := s.advs[e.Adv]
	if _, accepted := s.acceptedUntil(e.Dep, a.Index, day); accepted {
		return 0
	}
	w := newWeight(s.deps[e.Dep], a, day)
	if day > fixBy(e.Opened, a, day) {
		w *= 5
	}
	return w
}

// newWeight is the weight on day of an exposure that is neither overdue nor accepted.
func newWeight(d *Deployment, a *Advisory, day int64) int64 {
	w := d.Crit * a.sevAt(day)
	if a.exploitedBy(day) {
		w *= 10
	}
	return w
}

// fixBy is an exposure's fix-by day read on day: its opening day plus the days §9 gives
// for the advisory's severity on that day (stage 4 rule 5).
func fixBy(opened int64, a *Advisory, day int64) int64 {
	return opened + fixByDelta(a.sevAt(day))
}

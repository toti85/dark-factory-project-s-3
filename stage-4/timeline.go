package main

import (
	"math"
	"sort"
)

// Stage 4 orders requests by moment: their day, then the order the service accepted them
// (seq). Only scans may come late (up to 14 days before the highest accepted day), so a
// late scan is the only request that changes what earlier days were; it is handled by
// working its deployment's exposures out again from its day on (recompute).

// moment is a point in the order of requests.
type moment struct{ day, seq int64 }

func (m moment) before(o moment) bool {
	return m.day < o.day || (m.day == o.day && m.seq < o.seq)
}

// now is the moment of the request being run, dated day.
func (s *State) now(day int64) moment { return moment{day, s.seq} }

// scanRec is one scan of a deployment.
type scanRec struct {
	at  moment
	run runList
}

// advVersion is an advisory's ranges and severity from a moment on.
type advVersion struct {
	at     moment
	ranges []Range
	sev    int64
}

// advEvent is a publication, amendment or withdrawal: a moment at which what an advisory
// covers may change.
type advEvent struct {
	at  moment
	adv *Advisory
}

// lateScan notes a scan accepted after a request of a later day.
type lateScan struct {
	dep string
	at  moment
}

// dayStart notes the first accepted request of a day later than any before.
type dayStart struct {
	day, seq int64
}

// covering reports what the advisory covers at moment m: its ranges then, or nil when it
// is not yet published or already withdrawn.
func (a *Advisory) covering(m moment) []Range {
	if m.before(a.versions[0].at) || (a.Withdrawn != nil && !m.before(*a.Withdrawn)) {
		return nil
	}
	i := sort.Search(len(a.versions), func(i int) bool { return m.before(a.versions[i].at) })
	return a.versions[i-1].ranges
}

// sevAt is the advisory's severity on day: that of its last version dated day or before.
func (a *Advisory) sevAt(day int64) int64 {
	i := sort.Search(len(a.versions), func(i int) bool { return a.versions[i].at.day > day })
	if i == 0 {
		return a.versions[0].sev
	}
	return a.versions[i-1].sev
}

// advisoryChanged applies an amendment or withdrawal of a dated day, made now: every
// deployment running its package gains or loses its exposure to it from this moment.
func (s *State) advisoryChanged(a *Advisory, day int64) {
	s.pkgRev[a.Pkg]++
	s.pkgRevised[a.Pkg] = true
	s.advEvents = append(s.advEvents, advEvent{at: s.now(day), adv: a})
	for _, id := range s.depOrder {
		d := s.deps[id]
		_, was := s.exposures[d.ID][a.Index]
		now := holds(a, d.RunList, s.now(day))
		switch {
		case now && !was:
			s.openExposure(d.ID, a, day)
		case !now && was:
			delete(s.exposures[d.ID], a.Index)
		default:
			continue
		}
		s.record(d, day, true)
	}
}

// ---- accepted risk

type acceptance struct{ from, until int64 }

// acceptedUntil is the highest until among the acceptances of the exposure covering day.
func (s *State) acceptedUntil(dep string, adv int32, day int64) (int64, bool) {
	best, found := int64(0), false
	for _, a := range s.accepts[dep][adv] {
		if a.from <= day && day <= a.until && (!found || a.until > best) {
			best, found = a.until, true
		}
	}
	return best, found
}

// ---- working a deployment's exposures out again

// expState is what a deployment runs and its open exposures (advisory index -> opening day).
type expState struct {
	run      runList
	lastScan *int64
	open     map[int32]int64
}

// stateBefore is the deployment's state at the end of the day before f, from its history,
// and the position of the first history entry dated f or later.
func (d *Deployment) stateBefore(f int64) (expState, int) {
	i := sort.Search(len(d.History), func(i int) bool { return d.History[i].Day >= f })
	st := expState{open: map[int32]int64{}}
	if i > 0 {
		e := d.History[i-1]
		st.run, st.lastScan = e.Run, e.LastScan
		for _, o := range e.Open {
			st.open[o.adv] = o.opened
		}
	}
	return st, i
}

// holds reports whether a deployment running run is exposed to a at moment m (§1 rule 2,
// by moment).
func holds(a *Advisory, run runList, m moment) bool {
	v, runs := run.get(a.Pkg)
	if !runs {
		return false
	}
	ranges := a.covering(m)
	return ranges != nil && rangesContain(ranges, v)
}

// simulate runs d's scans (those include keeps) and the advisories' events from day f on,
// in moment order, from st, the state at the end of day f-1. It calls emit with the state
// at the end of each day in days and of each day on which a scan ran or an exposure opened
// or closed. It stops after day last.
func (s *State) simulate(d *Deployment, st expState, f, last int64, include func(scanRec) bool,
	days []int64, emit func(day int64, st expState)) {
	scans := d.Scans[sort.Search(len(d.Scans), func(i int) bool { return d.Scans[i].at.day >= f }):]
	events := s.advEvents[sort.Search(len(s.advEvents), func(i int) bool { return s.advEvents[i].at.day >= f }):]
	for len(scans) > 0 || len(events) > 0 || len(days) > 0 {
		// The next day to finish: the earliest of the next scan, event and listed day.
		day := int64(math.MaxInt64)
		if len(scans) > 0 {
			day = scans[0].at.day
		}
		if len(events) > 0 && events[0].at.day < day {
			day = events[0].at.day
		}
		if len(days) > 0 && days[0] < day {
			day = days[0]
		}
		if day > last {
			return
		}
		changed := false
		for (len(scans) > 0 && scans[0].at.day == day) || (len(events) > 0 && events[0].at.day == day) {
			if len(events) == 0 || (len(scans) > 0 && scans[0].at.before(events[0].at)) {
				sc := scans[0]
				scans = scans[1:]
				if include != nil && !include(sc) {
					continue
				}
				st.run = sc.run
				scanDay := sc.at.day
				st.lastScan = &scanDay
				next := make(map[int32]int64, len(st.open))
				for _, r := range st.run {
					s.eachCovering(r, sc.at, func(a *Advisory) {
						if opened, was := st.open[a.Index]; was {
							next[a.Index] = opened
						} else {
							next[a.Index] = day
						}
					})
				}
				st.open = next
				changed = true
				continue
			}
			ev := events[0]
			events = events[1:]
			_, was := st.open[ev.adv.Index]
			if now := holds(ev.adv, st.run, ev.at); now && !was {
				st.open = copyOpen(st.open)
				st.open[ev.adv.Index] = day
				changed = true
			} else if !now && was {
				st.open = copyOpen(st.open)
				delete(st.open, ev.adv.Index)
				changed = true
			}
		}
		for len(days) > 0 && days[0] <= day {
			days = days[1:]
			changed = true
		}
		if changed {
			emit(day, st)
		}
	}
}

// eachCovering calls f for each advisory of r's package covering r's version at moment m.
// A package whose advisories were never amended or withdrawn is answered from the
// containing cache (every advisory then has the same ranges at every moment since its
// publication).
func (s *State) eachCovering(r runned, m moment, f func(a *Advisory)) {
	if !s.pkgRevised[r.Pkg] {
		for _, a := range s.containing(r.Pkg, r.V) {
			if !m.before(a.versions[0].at) {
				f(a)
			}
		}
		return
	}
	for _, a := range s.advsByPkg[r.Pkg] {
		if ranges := a.covering(m); ranges != nil && rangesContain(ranges, r.V) {
			f(a)
		}
	}
}

func copyOpen(m map[int32]int64) map[int32]int64 {
	out := make(map[int32]int64, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

func openList(m map[int32]int64) []openRef {
	out := make([]openRef, 0, len(m))
	for adv, opened := range m {
		out = append(out, openRef{adv: adv, opened: opened})
	}
	return out
}

// recompute works d's history out again from day f on, after a late scan dated f, and
// sets what d runs and its open exposures now from the result.
func (s *State) recompute(d *Deployment, f int64) {
	st, from := d.stateBefore(f)
	old := d.History
	var days []int64
	for _, e := range old[from:] {
		days = append(days, e.Day)
	}
	var rebuilt []DeploymentAt
	final := st
	s.simulate(d, st, f, math.MaxInt64, nil, days, func(day int64, st expState) {
		was := old[0]
		if j := sort.Search(len(old), func(j int) bool { return old[j].Day > day }); j > 0 {
			was = old[j-1] // criticality and windows are never late: keep them
		}
		rebuilt = append(rebuilt, DeploymentAt{Day: day, Crit: was.Crit, Windows: was.Windows,
			Run: st.run, LastScan: st.lastScan, Open: openList(st.open)})
		final = st
	})
	d.History = append(old[:from:from], rebuilt...)
	d.RunList, d.LastScan = final.run, final.lastScan
	s.exposures[d.ID] = copyOpen(final.open)
	d.Run = make(map[Pkg]Version, len(d.RunList))
	for _, r := range d.RunList {
		d.Run[r.Pkg] = r.V
	}
	d.unsettled = false
	if s.rewrote < 0 || f < s.rewrote {
		s.rewrote = f
	}
}

// applyLateScan takes a scan dated before the highest accepted day: it joins d's scans at
// its moment, and d's history is worked out again from its day on.
func (s *State) applyLateScan(d *Deployment, run map[Pkg]Version, order []Pkg, day int64) {
	list := newRunList(run)
	if order != nil && len(order) == len(run) {
		list = make(runList, len(order))
		for i, p := range order {
			list[i] = runned{p, run[p]}
		}
	}
	at := s.now(day)
	i := sort.Search(len(d.Scans), func(i int) bool { return at.before(d.Scans[i].at) })
	d.Scans = append(d.Scans, scanRec{})
	copy(d.Scans[i+1:], d.Scans[i:])
	d.Scans[i] = scanRec{at: at, run: list}
	s.lateScans = append(s.lateScans, lateScan{dep: d.ID, at: at})
	s.recompute(d, day)
}

// knownBound is the seq of the first accepted request dated after known: requests from
// it on were not known at the end of day known.
func (s *State) knownBound(known int64) int64 {
	i := sort.Search(len(s.dayStarts), func(i int) bool { return s.dayStarts[i].day > known })
	if i == len(s.dayStarts) {
		return math.MaxInt64
	}
	return s.dayStarts[i].seq
}

// unknownScans maps each deployment with a scan dated day or before that was accepted at
// bound or later to the earliest such scan's day.
func (s *State) unknownScans(day, bound int64) map[string]int64 {
	out := map[string]int64{}
	i := sort.Search(len(s.lateScans), func(i int) bool { return s.lateScans[i].at.seq >= bound })
	for _, l := range s.lateScans[i:] {
		if l.at.day <= day {
			if f, ok := out[l.dep]; !ok || l.at.day < f {
				out[l.dep] = l.at.day
			}
		}
	}
	return out
}

// knownState is d at the end of day as known before bound: worked out again from f, the
// earliest unknown scan's day, leaving out scans accepted at bound or later.
func (s *State) knownState(d *Deployment, day, bound, f int64) expState {
	st, _ := d.stateBefore(f)
	result := st
	s.simulate(d, st, f, day, func(sc scanRec) bool { return sc.at.seq < bound }, nil,
		func(_ int64, st expState) { result = st })
	return result
}

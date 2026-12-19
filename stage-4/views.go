package main

import (
	"math"
	"sort"
)

// deploymentJSON shows a deployment as it stands now.
func (s *State) deploymentJSON(d *Deployment) map[string]interface{} {
	return s.deploymentAtJSON(d, d.now())
}

// deploymentAtJSON shows a deployment with the values it had at some point.
func (s *State) deploymentAtJSON(d *Deployment, at DeploymentAt) map[string]interface{} {
	pkgs := make([]interface{}, 0, len(at.Run))
	for _, r := range at.Run {
		pkgs = append(pkgs, s.pkgFields(r.Pkg, map[string]interface{}{"version": r.V.Text}))
	}
	var last interface{}
	if at.LastScan != nil {
		last = *at.LastScan
	}
	return map[string]interface{}{"deployment_id": d.ID, "team_id": d.Team,
		"criticality": at.Crit, "windows": at.Windows, "packages": pkgs, "last_scan_day": last}
}

// exposureView is the exposure object of §9; a struct encodes much faster than a map for
// pages of hundreds of rows.
type exposureView struct {
	Deployment string   `json:"deployment_id"`
	Advisory   string   `json:"advisory_id"`
	Ecosystem  string   `json:"ecosystem"`
	Package    string   `json:"package"`
	Version    string   `json:"version"`
	Via        []string `json:"via"`
	OpenedDay  int64    `json:"opened_day"`
	FixBy      int64    `json:"fix_by"`
	Exploited  bool     `json:"exploited"`
	Overdue    bool     `json:"overdue"`
	Accepted   *int64   `json:"accepted_until"`
}

// fleetView reads exposures as they stood at the end of day: now when day is the highest
// accepted day, otherwise from the history. Reading what was known (stage 4), requests
// accepted at bound or later are left out: only late scans among them can concern the day,
// so the deployments they scanned (unknown) are worked out again without them. It
// memoises each deployment's requirement graph for the request.
type fleetView struct {
	s       *State
	day     int64
	current bool
	bound   int64            // seq of the first request not known; MaxInt64 for all
	unknown map[string]int64 // deployment -> earliest day of a scan not known
	known   map[string]expState
	graphs  map[string]map[Pkg][]Pkg // deployment -> package -> packages that require it
}

func (s *State) viewAt(day int64) *fleetView {
	return &fleetView{s: s, day: day, current: day == s.highestDay, bound: math.MaxInt64,
		graphs: map[string]map[Pkg][]Pkg{}}
}

// viewKnown reads day as the service knew it at the end of day known.
func (s *State) viewKnown(day, known int64) *fleetView {
	v := s.viewAt(day)
	if v.bound = s.knownBound(known); v.bound != math.MaxInt64 {
		v.current = false
		v.unknown = s.unknownScans(day, v.bound)
		v.known = map[string]expState{}
	}
	return v
}

// knownState is a deployment scanned by a request not known, as it was known.
func (v *fleetView) knownState(d *Deployment) (expState, bool) {
	f, affected := v.unknown[d.ID]
	if !affected {
		return expState{}, false
	}
	st, done := v.known[d.ID]
	if !done {
		st = v.s.knownState(d, v.day, v.bound, f)
		v.known[d.ID] = st
	}
	return st, true
}

func (v *fleetView) deployment(d *Deployment) DeploymentAt {
	if v.current {
		return d.now()
	}
	at := d.at(v.day)
	if st, affected := v.knownState(d); affected {
		at.Run, at.LastScan = st.run, st.lastScan
	}
	return at
}

// eachOpen calls f for each of the deployment's exposures open at the end of the day, in
// no particular order, without allocating per exposure.
func (v *fleetView) eachOpen(depID string, f func(a *Advisory, opened int64)) {
	if v.current {
		for i, opened := range v.s.exposures[depID] {
			f(v.s.advList[i], opened)
		}
		return
	}
	d := v.s.deps[depID]
	if st, affected := v.knownState(d); affected {
		for adv, opened := range st.open {
			f(v.s.advList[adv], opened)
		}
		return
	}
	for _, o := range d.at(v.day).Open {
		f(v.s.advList[o.adv], o.opened)
	}
}

// exploited reports whether the advisory counts as exploited on the day read.
func (v *fleetView) exploited(a *Advisory) bool {
	return a.exploitedBy(v.day) && a.exploitedSeq < v.bound
}

// judge is how an exposure stands on the day read: its fix-by day, the acceptance
// covering the day (if any), and whether it is overdue.
func (v *fleetView) judge(depID string, a *Advisory, opened int64) (int64, *int64, bool) {
	fix := fixBy(opened, a, v.day)
	until, accepted := v.s.acceptedUntil(depID, a.Index, v.day)
	if accepted {
		return fix, &until, false
	}
	return fix, nil, v.day > fix
}

// requiredBy maps each package the run requires, among packages it runs, to its requirers.
func (s *State) requiredBy(run runList) map[Pkg][]Pkg {
	g := map[Pkg][]Pkg{}
	for _, x := range run {
		rel := s.release(x.Pkg, x.V)
		if rel == nil {
			continue
		}
		for _, r := range rel.Requires {
			if _, runs := run.get(r.Pkg); runs {
				g[r.Pkg] = append(g[r.Pkg], x.Pkg)
			}
		}
	}
	return g
}

// now is the deployment as it stands.
func (d *Deployment) now() DeploymentAt {
	return DeploymentAt{Crit: d.Crit, Windows: d.Windows, Run: d.RunList, LastScan: d.LastScan}
}

// via lists the top-level packages that reach x by requirements, by name, in order.
func via(run runList, requiredBy map[Pkg][]Pkg, x Pkg) []string {
	seen := map[Pkg]bool{x: true}
	queue := []Pkg{x}
	names := map[string]bool{}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		if len(requiredBy[p]) == 0 {
			names[p.Name] = true
		}
		for _, q := range requiredBy[p] {
			if !seen[q] {
				seen[q] = true
				queue = append(queue, q)
			}
		}
	}
	out := make([]string, 0, len(names))
	for n := range names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (v *fleetView) exposureJSON(e Exposure) exposureView {
	s := v.s
	a := s.advs[e.Adv]
	d := s.deps[e.Dep]
	run := v.deployment(d).Run
	g, ok := v.graphs[d.ID]
	if !ok {
		g = s.requiredBy(run)
		v.graphs[d.ID] = g
	}
	fix, accepted, overdue := v.judge(e.Dep, a, e.Opened)
	return exposureView{Deployment: e.Dep, Advisory: e.Adv, Ecosystem: a.Pkg.Eco,
		Package: a.Pkg.Name, Version: runVersion(run, a.Pkg).Text, Via: via(run, g, a.Pkg), OpenedDay: e.Opened,
		FixBy: fix, Exploited: v.exploited(a), Overdue: overdue, Accepted: accepted}
}

// page returns up to limit exposures open at the end of the day in (deployment_id,
// advisory_id) order after (afterDep, afterAdv) when hasAfter, among deployments keep
// accepts and advisories keepAdv accepts. It walks deployments in order and sorts only
// the deployments it reaches, so a page costs O(deployments + page).
func (v *fleetView) page(keep func(d *Deployment) bool, keepAdv func(a *Advisory) bool,
	afterDep, afterAdv string, hasAfter bool, limit int) ([]Exposure, bool) {
	s := v.s
	page := make([]Exposure, 0, limit)
	first := 0
	if hasAfter {
		first = sort.SearchStrings(s.depOrder, afterDep)
	}
	for _, depID := range s.depOrder[first:] {
		if !keep(s.deps[depID]) {
			continue
		}
		var exps []Exposure
		v.eachOpen(depID, func(a *Advisory, opened int64) {
			if (!hasAfter || depID > afterDep || a.ID > afterAdv) && keepAdv(a) {
				exps = append(exps, Exposure{Dep: depID, Adv: a.ID, Opened: opened})
			}
		})
		sort.Slice(exps, func(i, j int) bool { return exps[i].Adv < exps[j].Adv })
		for _, e := range exps {
			if len(page) == limit {
				return page, true
			}
			page = append(page, e)
		}
	}
	return page, false
}

// summary is GET /summary as of the end of the day (§11).
func (v *fleetView) summary() map[string]interface{} {
	s := v.s
	var open, overdue, exploited, risk int64
	for _, depID := range s.depOrder {
		d := s.deps[depID]
		crit := v.deployment(d).Crit
		v.eachOpen(depID, func(a *Advisory, opened int64) {
			open++
			w := crit * a.sevAt(v.day)
			if v.exploited(a) {
				exploited++
				w *= 10
			}
			_, accepted, late := v.judge(depID, a, opened)
			if late {
				overdue++
				w *= 5
			}
			if accepted != nil {
				w = 0
			}
			risk += w
		})
	}
	return map[string]interface{}{"day": v.day, "open_exposures": open,
		"overdue": overdue, "exploited_open": exploited, "risk": risk}
}

func runVersion(run runList, p Pkg) Version {
	v, _ := run.get(p)
	return v
}

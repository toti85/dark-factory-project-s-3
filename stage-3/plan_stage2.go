package main

import "container/heap"

// buildPlanStage2 is the stage-2 service's plan, used while replaying a stage-2 export and
// as phase A of the stage-3 planner. It chooses upgrades with slots counted as in stage 2: upgrades of one
// wren, heron or crane package to the same release share a slot; each plain upgrade takes
// its own (§1 rules 3 and 4 in slots).
//
// Phase 1 greedily takes the action with the largest positive gain while slots remain: a
// plain pair's best upgrade, or a (package, release) group that upgrades every unassigned
// pair it helps. Phase 2 then makes the plan complete for rule 4: each still-unassigned
// pair that some allowed release would close joins an already chosen group (no slot) or,
// while slots remain, takes its best closing release. So the plan ends either using every
// slot or with every closable pair upgraded.
func (s *State) buildPlanStage2(day int64, slots int) []Upgrade {
	pl := s.newPlanner(day)
	pl.phase1(slots)
	pl.phase2(slots)
	return pl.upgrades
}

type planner struct {
	s        *State
	pairs    []*pairScores
	allowed  [][]bool  // per pair, per newer release: not yanked and closes something
	pkgs     []Pkg     // package id -> package
	pkgOf    []int     // per pair: package id
	byPkg    [][]int   // package id -> its pairs, in deployment order
	assigned []bool    // per pair
	gain     [][]int64 // package id, release -> positive scores of unassigned pairs
	chosen   [][]bool  // package id, release -> the group already takes a slot
	chosenAt [][]int   // package id -> chosen releases
	used     int       // slots taken
	upgrades []Upgrade
	queue    actionHeap
}

// best returns the index of pair idx's allowed release with the highest score (oldest on a
// tie); -1 when there is none.
func (pl *planner) best(idx int) int {
	p, ok := pl.pairs[idx], pl.allowed[idx]
	best := -1
	for i := range p.score {
		if ok[i] && (best < 0 || p.score[i] > p.score[best]) {
			best = i
		}
	}
	return best
}

// bestChosen is best restricted to releases whose group is already chosen.
func (pl *planner) bestChosen(idx int) int {
	p, ok := pl.pairs[idx], pl.allowed[idx]
	best := -1
	for _, rel := range pl.chosenAt[pl.pkgOf[idx]] {
		i := rel - p.first
		if i < 0 || !ok[i] {
			continue
		}
		if best < 0 || p.score[i] > p.score[best] || (p.score[i] == p.score[best] && i < best) {
			best = i
		}
	}
	return best
}

func (s *State) newPlanner(day int64) *planner {
	pl := &planner{s: s}
	pid := map[Pkg]int{}
	intervals := map[Pkg][][][2]int{}
	for _, depID := range s.depOrder {
		d := s.deps[depID]
		if !d.inWindow(day) || d.frozen(day) {
			continue
		}
		for _, p := range sortedPkgs(d.Run) {
			ivs, done := intervals[p]
			if !done {
				ivs = s.releaseIntervals(p)
				intervals[p] = ivs
			}
			ps, ok := s.scorePair(d, p, day, ivs)
			if !ok {
				continue
			}
			rel := s.releases[p]
			allowed := make([]bool, len(ps.score))
			any := false
			for i := range allowed {
				allowed[i] = ps.closes[i] && !rel[ps.first+i].Yanked
				any = any || allowed[i]
			}
			if !any {
				continue // no allowed release closes anything
			}
			id, known := pid[p]
			if !known {
				id = len(pl.pkgs)
				pid[p] = id
				pl.pkgs = append(pl.pkgs, p)
				pl.byPkg = append(pl.byPkg, nil)
				pl.gain = append(pl.gain, make([]int64, len(rel)))
				pl.chosen = append(pl.chosen, make([]bool, len(rel)))
				pl.chosenAt = append(pl.chosenAt, nil)
			}
			pl.byPkg[id] = append(pl.byPkg[id], len(pl.pairs))
			pl.pairs = append(pl.pairs, &ps)
			pl.allowed = append(pl.allowed, allowed)
			pl.pkgOf = append(pl.pkgOf, id)
		}
	}
	pl.assigned = make([]bool, len(pl.pairs))
	for idx, p := range pl.pairs {
		id := pl.pkgOf[idx]
		if p.pkg.Eco == ecoPlain {
			if i := pl.best(idx); p.score[i] > 0 {
				pl.queue = append(pl.queue, action{gain: p.score[i], pkg: id, rel: p.first + i, pair: idx})
			}
			continue
		}
		for i, sc := range p.score {
			if sc > 0 && pl.allowed[idx][i] {
				pl.gain[id][p.first+i] += sc
			}
		}
	}
	for id, gains := range pl.gain {
		if pl.pkgs[id].Eco == ecoPlain {
			continue
		}
		for rel, g := range gains {
			if g > 0 {
				pl.queue = append(pl.queue, action{gain: g, pkg: id, rel: rel, pair: -1})
			}
		}
	}
	heap.Init(&pl.queue)
	return pl
}

// assign upgrades pair idx to release rel of its package and withdraws its contribution
// from the gains of its package's groups.
func (pl *planner) assign(idx, rel int) {
	p, id := pl.pairs[idx], pl.pkgOf[idx]
	pl.assigned[idx] = true
	pl.upgrades = append(pl.upgrades, Upgrade{Dep: p.dep.ID, Pkg: p.pkg, Version: pl.s.releases[p.pkg][rel].V})
	if p.pkg.Eco == ecoPlain {
		return
	}
	for i, sc := range p.score {
		r := p.first + i
		if sc <= 0 || !pl.allowed[idx][i] || pl.chosen[id][r] {
			continue
		}
		pl.gain[id][r] -= sc // the heap entry is refreshed lazily when it reaches the top
	}
}

func (pl *planner) choose(id, rel int) {
	pl.used++
	pl.chosen[id][rel] = true
	pl.chosenAt[id] = append(pl.chosenAt[id], rel)
}

func (pl *planner) phase1(slots int) {
	for pl.used < slots && pl.queue.Len() > 0 {
		a := heap.Pop(&pl.queue).(action)
		if a.pair >= 0 { // a plain pair; only its own action assigns it
			pl.used++
			pl.assign(a.pair, a.rel)
			continue
		}
		if pl.chosen[a.pkg][a.rel] {
			continue
		}
		// Gains only fall, so an entry's gain bounds its group's current gain. A stale
		// entry goes back with its current gain; a fresh one at the top is the maximum.
		if g := pl.gain[a.pkg][a.rel]; g != a.gain {
			if g > 0 {
				a.gain = g
				heap.Push(&pl.queue, a)
			}
			continue
		}
		pl.choose(a.pkg, a.rel)
		for _, idx := range pl.byPkg[a.pkg] {
			p := pl.pairs[idx]
			if i := a.rel - p.first; !pl.assigned[idx] && i >= 0 && pl.allowed[idx][i] && p.score[i] > 0 {
				pl.assign(idx, a.rel)
			}
		}
	}
}

func (pl *planner) phase2(slots int) {
	for idx, p := range pl.pairs { // pairs are in (deployment, ecosystem, package) order
		if pl.assigned[idx] {
			continue
		}
		if p.pkg.Eco != ecoPlain {
			if i := pl.bestChosen(idx); i >= 0 {
				pl.assign(idx, p.first+i)
				continue
			}
		}
		if pl.used >= slots {
			continue
		}
		i := pl.best(idx)
		if p.pkg.Eco == ecoPlain {
			pl.used++
		} else {
			pl.choose(pl.pkgOf[idx], p.first+i)
		}
		pl.assign(idx, p.first+i)
	}
}

// action is a candidate step: a plain pair's upgrade (pair >= 0) or a group (pair < 0).
type action struct {
	gain int64
	pkg  int // package id
	rel  int
	pair int
}

// actionHeap orders by gain, then package id (first seen in deployment order), then release
// (oldest first), then pair.
type actionHeap []action

func (h actionHeap) Len() int { return len(h) }
func (h actionHeap) Less(i, j int) bool {
	a, b := h[i], h[j]
	if a.gain != b.gain {
		return a.gain > b.gain
	}
	if a.pkg != b.pkg {
		return a.pkg < b.pkg
	}
	if a.rel != b.rel {
		return a.rel < b.rel
	}
	return a.pair < b.pair
}
func (h actionHeap) Swap(i, j int)       { h[i], h[j] = h[j], h[i] }
func (h *actionHeap) Push(x interface{}) { *h = append(*h, x.(action)) }
func (h *actionHeap) Pop() interface{} {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

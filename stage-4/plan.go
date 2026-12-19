package main

import (
	"sort"
	"time"
)

// planDeadline bounds the wall-clock time one plan may take. Within it the plan is exact
// for rule 4; dependency resolution is NP-complete, so only an adversarial instance can
// reach it, and then the plan is returned as it stands rather than miss the 1 s limit.
const planDeadline = 700 * time.Millisecond

// buildPlan is the stage-3 plan. Phase A is the stage-2 greedy restricted to upgrades that
// keep every requirement (§1 rule 3 as amended). Phase B makes the plan complete for the
// amended rule 4: while slots remain, it looks for any set of upgrades of one deployment
// that rule 3 allows together and that closes an open exposure, and adds it.
func (s *State) buildPlan(day int64, slots int) []Upgrade {
	ups, _ := s.planWithin(day, slots, planDeadline)
	return ups
}

// planWithin plans with a deadline and reports whether the deadline cut the plan short.
func (s *State) planWithin(day int64, slots int, limit time.Duration) ([]Upgrade, bool) {
	rules := newDepRules(s, time.Now().Add(limit))
	pl := s.newPlanner(day, rules)
	pl.phase1(slots)
	b := newPhaseB(s, day, slots, pl)
	b.run()
	return pl.upgrades, rules.timedOut
}

// depRules checks rule 3's requirement sentence for each deployment's upgrades taken
// together. Packages are numbered and versions are positions in their package's sorted
// releases, so a requirement is an interval of positions and a check is two comparisons.
type depRules struct {
	s        *State
	deadline time.Time
	timedOut bool
	ids      map[Pkg]int
	pkgs     []Pkg
	pos      map[*Release]int // a release's position among its package's releases
	owner    map[*Release]int // a release's package id
	rels     [][]Release      // package id -> its releases, oldest first
	compiled [][][]req        // package id, position -> requirements as position intervals
	done     [][]bool         // package id, position -> compiled is filled in
	ctx      map[string]*depCtx
}

// req is a requirement on package pkg: positions lo <= i < hi of its releases hold.
type req struct{ pkg, lo, hi int }

func (r req) holds(i int) bool { return i >= r.lo && i < r.hi }

// depCtx is one deployment: the position each package runs at, who requires each package,
// and the positions the plan (or a search) moves packages to.
type depCtx struct {
	d       *Deployment
	run     []int   // package id -> position it runs at, -1 when not run
	cur     [][]req // package id -> requirements of the release it runs
	reqBy   [][]int // package id -> packages whose current release requires it
	moved   []int   // package id -> position it is moved to, -1 when not
	changed []int   // packages with moved >= 0, in the order they were moved
}

func newDepRules(s *State, deadline time.Time) *depRules {
	r := &depRules{s: s, deadline: deadline, ids: map[Pkg]int{}, pos: map[*Release]int{},
		owner: map[*Release]int{}, ctx: map[string]*depCtx{}}
	for p, rels := range s.releases {
		id := r.id(p)
		for i := range rels {
			r.pos[&rels[i]] = i
			r.owner[&rels[i]] = id
		}
	}
	return r
}

func (r *depRules) id(p Pkg) int {
	if i, ok := r.ids[p]; ok {
		return i
	}
	r.ids[p] = len(r.pkgs)
	r.pkgs = append(r.pkgs, p)
	rels := r.s.releases[p]
	r.rels = append(r.rels, rels)
	r.compiled = append(r.compiled, make([][]req, len(rels)))
	r.done = append(r.done, make([]bool, len(rels)))
	return len(r.pkgs) - 1
}

func (r *depRules) expired() bool {
	if !r.timedOut && time.Now().After(r.deadline) {
		r.timedOut = true
	}
	return r.timedOut
}

// reqs compiles a release's requirements into position intervals.
func (r *depRules) reqs(rel *Release) []req {
	if rel == nil {
		return nil
	}
	return r.reqsAt(r.owner[rel], r.pos[rel])
}

// reqsAt is the requirements of release i of package p as position intervals.
func (r *depRules) reqsAt(p, i int) []req {
	if r.done[p][i] {
		return r.compiled[p][i]
	}
	var out []req
	for _, q := range r.rels[p][i].Requires {
		rels := r.s.releases[q.Pkg]
		lo, hi := 0, len(rels)
		if q.Range.Introduced != nil {
			lo = sort.Search(len(rels), func(i int) bool { return rels[i].V.cmp(*q.Range.Introduced) >= 0 })
		}
		if q.Range.Fixed != nil {
			hi = sort.Search(len(rels), func(i int) bool { return rels[i].V.cmp(*q.Range.Fixed) >= 0 })
		}
		out = append(out, req{pkg: r.id(q.Pkg), lo: lo, hi: hi})
	}
	r.compiled[p][i], r.done[p][i] = out, true
	return out
}

func (r *depRules) of(d *Deployment) *depCtx {
	if c := r.ctx[d.ID]; c != nil {
		c.grow(len(r.pkgs))
		return c
	}
	c := &depCtx{d: d}
	for p := range d.Run {
		r.id(p)
	}
	c.grow(len(r.pkgs))
	for p, v := range d.Run {
		c.run[r.ids[p]] = r.s.findRelease(p, v)
	}
	for p, v := range d.Run {
		id := r.ids[p]
		c.cur[id] = r.reqs(r.s.release(p, v))
		c.grow(len(r.pkgs)) // requirements may name packages met for the first time
		for _, q := range c.cur[id] {
			if c.run[q.pkg] >= 0 {
				c.reqBy[q.pkg] = append(c.reqBy[q.pkg], id)
			}
		}
	}
	r.ctx[d.ID] = c
	return c
}

// grow makes room for package ids up to n (ids are handed out as packages are met).
func (c *depCtx) grow(n int) {
	for len(c.run) < n {
		c.run = append(c.run, -1)
		c.cur = append(c.cur, nil)
		c.reqBy = append(c.reqBy, nil)
		c.moved = append(c.moved, -1)
	}
}

func (c *depCtx) final(p int) int {
	if p >= len(c.run) {
		return -1
	}
	if c.moved[p] >= 0 {
		return c.moved[p]
	}
	return c.run[p]
}

func (c *depCtx) move(p, i int) {
	c.moved[p] = i
	c.changed = append(c.changed, p)
}

// unmove undoes the latest move, which must be of p.
func (c *depCtx) unmove(p int) {
	c.moved[p] = -1
	c.changed = c.changed[:len(c.changed)-1]
}

func requirementOf(reqs []req, p int) (req, bool) {
	for _, q := range reqs {
		if q.pkg == p {
			return q, true
		}
	}
	return req{}, false
}

func (r *depRules) release(p, i int) *Release { return &r.rels[p][i] }

// agrees reports whether moving package p of d to position i agrees with every moved
// package: requirements between p's new release and moved releases hold both ways, and p's
// new release requires only packages d runs. Requirements on unchanged packages are left
// to the caller: they may force further moves.
func (r *depRules) agrees(c *depCtx, p, i int) bool {
	for _, q := range r.reqsAt(p, i) {
		if q.pkg >= len(c.run) || c.run[q.pkg] < 0 {
			return false
		}
		if c.moved[q.pkg] >= 0 && !q.holds(c.moved[q.pkg]) {
			return false
		}
	}
	for _, u := range c.changed {
		if q, ok := requirementOf(r.reqsAt(u, c.moved[u]), p); ok && !q.holds(i) {
			return false
		}
	}
	return true
}

// fits reports whether moving package p of d to position i, with d's moves so far, keeps
// rule 3 with no further move. The moves so far keep it, so only requirements touching p
// can fail: those of the new release, those of unchanged packages on p, and those of moved
// releases on p.
func (r *depRules) fits(c *depCtx, p, i int) bool {
	if c.moved[p] >= 0 || !r.agrees(c, p, i) {
		return false
	}
	for _, q := range r.reqsAt(p, i) {
		if c.moved[q.pkg] < 0 && !q.holds(c.run[q.pkg]) {
			return false
		}
	}
	for _, u := range c.reqBy[p] {
		if c.moved[u] >= 0 {
			continue
		}
		if q, ok := requirementOf(c.cur[u], p); ok && !q.holds(i) {
			return false
		}
	}
	return true
}

func (r *depRules) add(d *Deployment, p Pkg, rel *Release) {
	r.of(d).move(r.ids[p], r.pos[rel])
}

const (
	satisfied  = iota // every requirement rule 3 checks holds
	mustChange        // the named unchanged package would have to change too
	impossible        // a requirement fails that no further upgrade can mend
)

// violation finds the first requirement rule 3 checks that fails with d's moves: one of a
// moved package, or one of an unchanged package on a moved package. culprits are the moved
// packages whose releases the failing requirement involves.
func (r *depRules) violation(c *depCtx) (int, int, []int) {
	for _, u := range c.changed {
		for _, q := range r.reqsAt(u, c.moved[u]) {
			f := c.final(q.pkg)
			if f < 0 {
				return q.pkg, impossible, []int{u} // upgrades only touch packages d runs
			}
			if !q.holds(f) {
				if c.moved[q.pkg] >= 0 {
					return q.pkg, impossible, []int{u, q.pkg}
				}
				return q.pkg, mustChange, []int{u}
			}
		}
		for _, p := range c.reqBy[u] {
			if c.moved[p] >= 0 {
				continue // checked above with p's new release
			}
			if q, ok := requirementOf(c.cur[p], u); ok && !q.holds(c.moved[u]) {
				return p, mustChange, []int{u}
			}
		}
	}
	return -1, satisfied, nil
}

// phaseB completes the plan for rule 4 with exact per-deployment searches.
type phaseB struct {
	s      *State
	slots  int
	pl     *planner
	rules  *depRules
	chosen map[[2]int]bool // non-plain (package, position) groups that already take a slot
	items  []phaseItem
	queued []bool
	queue  []int
	byDep  map[string][]int // deployment -> its items
	cuts   map[int][]int    // package -> sorted positions where some range starts or ends
	class  [][]int          // package -> per position, its class (see classes)
	nclass []int            // package -> number of classes
	day    int64            // the plan's day
	pruned bool             // the current search skipped a release for lack of slots
	base   int              // len(changed) of the deployment when the current search began
}

type phaseItem struct {
	d        *Deployment
	x        int
	byBudget bool // its last search failed only because releases cost too many slots
}

func newPhaseB(s *State, day int64, slots int, pl *planner) *phaseB {
	r := pl.rules
	b := &phaseB{s: s, day: day, slots: slots, pl: pl, rules: r, chosen: map[[2]int]bool{},
		byDep: map[string][]int{}}
	for _, u := range pl.upgrades {
		if u.Pkg.Eco != ecoPlain {
			b.chosen[[2]int{r.id(u.Pkg), s.findRelease(u.Pkg, u.Version)}] = true
		}
	}
	if pl.used >= slots {
		return b
	}
	for _, depID := range s.depOrder {
		d := s.deps[depID]
		if !d.inWindow(day) || d.frozen(day) {
			continue
		}
		for _, x := range sortedPkgs(d.Run) {
			if b.hasOpenExposure(d, x) {
				b.byDep[d.ID] = append(b.byDep[d.ID], len(b.items))
				b.items = append(b.items, phaseItem{d: d, x: r.id(x)})
			}
		}
	}
	b.queued = make([]bool, len(b.items))
	for i := range b.items {
		b.push(i)
	}
	if len(b.items) > 0 {
		b.cuts = b.rangeCuts()
		b.class = make([][]int, len(r.pkgs))
		b.nclass = make([]int, len(r.pkgs))
	}
	return b
}

// rangeCuts lists, per package, the positions where a range on it starts or ends: an
// advisory's, or a requirement's of any release. Releases between two cuts lie inside
// exactly the same ranges.
func (b *phaseB) rangeCuts() map[int][]int {
	s, r := b.s, b.rules
	marks := map[int]map[int]bool{}
	mark := func(p int, lo, hi int) {
		if marks[p] == nil {
			marks[p] = map[int]bool{}
		}
		marks[p][lo] = true
		marks[p][hi] = true
	}
	for p, advs := range s.advsByPkg {
		rels := s.releases[p]
		for _, a := range advs {
			for _, rg := range a.Ranges {
				lo, hi := 0, len(rels)
				if rg.Introduced != nil {
					lo = sort.Search(len(rels), func(i int) bool { return rels[i].V.cmp(*rg.Introduced) >= 0 })
				}
				if rg.Fixed != nil {
					hi = sort.Search(len(rels), func(i int) bool { return rels[i].V.cmp(*rg.Fixed) >= 0 })
				}
				mark(r.id(p), lo, hi)
			}
		}
	}
	for _, rels := range s.releases {
		for i := range rels {
			for _, q := range r.reqs(&rels[i]) {
				mark(q.pkg, q.lo, q.hi)
			}
		}
	}
	cuts := map[int][]int{}
	for p, m := range marks {
		for i := range m {
			cuts[p] = append(cuts[p], i)
		}
		sort.Ints(cuts[p])
	}
	return cuts
}

// classes numbers p's releases so that two releases share a number exactly when they lie
// between the same two cuts and require the same; computed once per package per plan.
func (b *phaseB) classes(p int) ([]int, int) {
	if b.class[p] != nil {
		return b.class[p], b.nclass[p]
	}
	cuts := b.cuts[p]
	ids := map[string]int{}
	class := make([]int, len(b.rules.rels[p]))
	seg := 0
	for i := range class {
		for seg < len(cuts) && cuts[seg] <= i {
			seg++
		}
		reqs := b.rules.reqsAt(p, i)
		key := make([]rune, 0, 1+3*len(reqs))
		key = append(key, rune(seg))
		for _, q := range reqs {
			key = append(key, rune(q.pkg), rune(q.lo), rune(q.hi))
		}
		id, ok := ids[string(key)]
		if !ok {
			id = len(ids)
			ids[string(key)] = id
		}
		class[i] = id
	}
	b.class[p], b.nclass[p] = class, len(ids)
	return class, len(ids)
}

func (b *phaseB) push(i int) {
	if !b.queued[i] {
		b.queued[i] = true
		b.queue = append(b.queue, i)
	}
}

func (b *phaseB) hasOpenExposure(d *Deployment, x Pkg) bool {
	for _, a := range b.s.advsByPkg[x] {
		if b.counts(d, a) {
			return true
		}
	}
	return false
}

// counts reports whether d's exposure to a is open and not accepted on the plan's day:
// one rule 4 asks to close (stage 4).
func (b *phaseB) counts(d *Deployment, a *Advisory) bool {
	if _, open := b.s.exposures[d.ID].opened(a.Index); !open {
		return false
	}
	_, accepted := b.s.acceptedUntil(d.ID, a.Index, b.day)
	return !accepted
}

// cost is the slots moving package p to position i adds to the plan.
func (b *phaseB) cost(p, i int) int {
	if b.rules.pkgs[p].Eco != ecoPlain && b.chosen[[2]int{p, i}] {
		return 0
	}
	return 1
}

func (b *phaseB) run() {
	for len(b.queue) > 0 && b.pl.used < b.slots {
		if b.rules.expired() {
			return
		}
		i := b.queue[0]
		b.queue = b.queue[1:]
		b.queued[i] = false
		it := &b.items[i]
		c := b.rules.of(it.d)
		if c.moved[it.x] >= 0 {
			continue
		}
		b.pruned = false
		base := len(c.changed)
		if cost, ok := b.find(c, it.x, b.slots-b.pl.used); ok {
			b.addSet(c, c.changed[base:], cost)
			continue
		}
		it.byBudget = b.pruned
	}
}

// addSet keeps the moves a search left on d as plan upgrades and re-queues the items the
// addition can affect: d's own, whose constraints changed, and, when a group became free
// to join, the items whose last search was cut short by slot cost on deployments running it.
func (b *phaseB) addSet(c *depCtx, set []int, cost int) {
	b.pl.used += cost
	var newGroups []Pkg
	for _, p := range set {
		pkg, rel := b.rules.pkgs[p], b.rules.release(p, c.moved[p])
		if pkg.Eco != ecoPlain && !b.chosen[[2]int{p, c.moved[p]}] {
			b.chosen[[2]int{p, c.moved[p]}] = true
			newGroups = append(newGroups, pkg)
		}
		b.pl.upgrades = append(b.pl.upgrades, Upgrade{Dep: c.d.ID, Pkg: pkg, Version: rel.V})
	}
	for _, i := range b.byDep[c.d.ID] {
		b.push(i)
	}
	if len(newGroups) == 0 {
		return
	}
	for i := range b.items {
		it := &b.items[i]
		if !it.byBudget {
			continue
		}
		for _, p := range newGroups {
			if _, runs := it.d.Run[p]; runs {
				b.push(i)
				break
			}
		}
	}
}

// candidates lists one position per class of p's releases that are newer than what d runs,
// not yanked and kept by accept: cheapest first, then oldest. Releases in one class lie
// inside the same ranges, require the same and cost the same, so no requirement, advisory
// or slot count tells them apart; the oldest stands for the class.
func (b *phaseB) candidates(c *depCtx, p int, accept func(i int) bool) []int {
	rels := b.rules.rels[p]
	class, n := b.classes(p)
	seen := make([]bool, 2*n) // class, and whether the release's group is free to join
	var free, paid []int
	for i := c.run[p] + 1; i < len(rels); i++ {
		if rels[i].Yanked {
			continue
		}
		isFree := b.cost(p, i) == 0
		key := 2 * class[i]
		if isFree {
			key++
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		if !accept(i) {
			continue
		}
		if isFree {
			free = append(free, i)
		} else {
			paid = append(paid, i)
		}
	}
	return append(free, paid...)
}

// closesOpen reports whether position i of x is outside some advisory d has an open
// exposure to on x.
func (b *phaseB) closesOpen(d *Deployment, x, i int) bool {
	v := b.rules.release(x, i).V
	for _, a := range b.s.advsByPkg[b.rules.pkgs[x]] {
		if b.counts(d, a) && !rangesContain(a.Ranges, v) {
			return true
		}
	}
	return false
}

// A search assigns its moved packages levels: x is level 0 and each forced package the
// next level. A conflict is a set of levels (a bit mask) whose moves, as they stand, leave
// no way to finish the set: the search backs up straight to the latest level in it.

// level is the bit of moved package p in this search, 0 for packages moved before it.
func (b *phaseB) level(c *depCtx, p int) uint64 {
	for k := b.base; k < len(c.changed); k++ {
		if c.changed[k] == p {
			return 1 << uint(k-b.base)
		}
	}
	return 0
}

// conflicts is like agrees, but says why: the levels of moved packages whose requirements
// clash with moving p to position i, and whether it clashes at all. A requirement on a
// package d does not run clashes whatever has moved.
func (b *phaseB) conflicts(c *depCtx, p, i int) (uint64, bool) {
	r := b.rules
	var why uint64
	clash := false
	for _, q := range r.reqsAt(p, i) {
		if q.pkg >= len(c.run) || c.run[q.pkg] < 0 {
			return 0, true
		}
		if c.moved[q.pkg] >= 0 && !q.holds(c.moved[q.pkg]) {
			why |= b.level(c, q.pkg)
			clash = true
		}
	}
	for _, u := range c.changed {
		if q, ok := requirementOf(r.reqsAt(u, c.moved[u]), p); ok && !q.holds(i) {
			why |= b.level(c, u)
			clash = true
		}
	}
	return why, clash
}

// find is FIND(d, x, budget): a set of moves of d including x, which closes an open
// exposure on x and which rule 3 allows together with d's planned moves, within budget new
// slots. Every package beyond x joins only because a requirement forces it, and each
// forced package tries every class of its releases, so the search misses no set; it only
// skips choices a recorded conflict shows cannot matter. On success the moves stay on c.
func (b *phaseB) find(c *depCtx, x, budget int) (int, bool) {
	b.base = len(c.changed)
	accept := func(i int) bool { return b.closesOpen(c.d, x, i) }
	for _, i := range b.candidates(c, x, accept) {
		if _, clash := b.conflicts(c, x, i); clash {
			continue
		}
		cost := b.cost(x, i)
		if cost > budget {
			b.pruned = true
			continue
		}
		c.move(x, i)
		if total, ok, _ := b.extend(c, cost, budget); ok {
			return total, true
		}
		c.unmove(x)
		if b.rules.expired() {
			break
		}
	}
	return 0, false
}

// extend completes the search's moves into a set rule 3 allows, or returns the conflict
// that stops it.
func (b *phaseB) extend(c *depCtx, cost, budget int) (int, bool, uint64) {
	all := uint64(1)<<uint(len(c.changed)-b.base) - 1
	if b.rules.expired() {
		return 0, false, all
	}
	z, status, culprits := b.rules.violation(c)
	var why uint64
	for _, u := range culprits {
		why |= b.level(c, u)
	}
	switch status {
	case satisfied:
		return cost, true, 0
	case impossible:
		return 0, false, why
	}
	level := uint64(1) << uint(len(c.changed)-b.base)
	for _, i := range b.candidates(c, z, func(int) bool { return true }) {
		if clashWhy, clash := b.conflicts(c, z, i); clash {
			why |= clashWhy
			continue
		}
		add := b.cost(z, i)
		if cost+add > budget {
			b.pruned = true
			why |= all // what fits the budget depends on every move's cost
			continue
		}
		c.move(z, i)
		total, ok, sub := b.extend(c, cost+add, budget)
		if ok {
			return total, true, 0
		}
		c.unmove(z)
		if sub&level == 0 {
			return 0, false, sub // z's choice plays no part: back up past it
		}
		why |= sub &^ level
		if b.rules.expired() {
			return 0, false, all
		}
	}
	return 0, false, why
}

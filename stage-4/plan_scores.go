package main

import "sort"

// pairScores is what an upgrade of one deployment's package to each newer release would do
// on the plan's day.
type pairScores struct {
	dep    *Deployment
	pkg    Pkg
	first  int     // index in the package's releases of the first newer release
	score  []int64 // per newer release: weight closed minus weight newly opened
	closes []bool  // per newer release: it closes at least one open exposure
}

// releaseIntervals gives, per advisory of p (in advsByPkg order), the release-index
// intervals its ranges contain.
func (s *State) releaseIntervals(p Pkg) [][][2]int {
	rel := s.releases[p]
	out := make([][][2]int, len(s.advsByPkg[p]))
	for i, a := range s.advsByPkg[p] {
		out[i] = indexIntervals(rel, a.Ranges)
	}
	return out
}

// scorePair scores every release of p newer than what d runs with difference arrays over
// release indices: O(advisories x ranges + releases). ok is false when d has no open
// exposure on p or no newer release.
func (s *State) scorePair(d *Deployment, p Pkg, day int64, ivs [][][2]int) (pairScores, bool) {
	open := s.exposures[d.ID]
	// An exposure accepted on the plan's day is not one rule 4 asks to close (stage 4).
	counts := func(a *Advisory) bool {
		if _, isOpen := open.opened(a.Index); !isOpen {
			return false
		}
		_, accepted := s.acceptedUntil(d.ID, a.Index, day)
		return !accepted
	}
	closable := 0
	for _, a := range s.advsByPkg[p] {
		if counts(a) {
			closable++
		}
	}
	if closable == 0 {
		return pairScores{}, false
	}
	rel := s.releases[p]
	v0 := d.Run[p]
	first := sort.Search(len(rel), func(i int) bool { return rel[i].V.cmp(v0) > 0 })
	n := len(rel) - first
	if n == 0 {
		return pairScores{}, false
	}
	scoreDiff := make([]int64, n+1)
	stillDiff := make([]int, n+1) // open-exposure advisories still containing the release
	var closedAll int64
	for ai, a := range s.advsByPkg[p] {
		var w int64
		opened, isOpen := open.opened(a.Index)
		if isOpen {
			w = s.weight(&Exposure{Dep: d.ID, Adv: a.ID, Opened: opened}, day)
			closedAll += w
		} else {
			w = newWeight(d, a, day) // a new exposure is never overdue on its opening day
		}
		for _, iv := range ivs[ai] {
			lo, hi := iv[0]-first, iv[1]-first
			if hi <= 0 {
				continue
			}
			if lo < 0 {
				lo = 0
			}
			scoreDiff[lo] -= w
			scoreDiff[hi] += w
			if isOpen && counts(a) {
				stillDiff[lo]++
				stillDiff[hi]--
			}
		}
	}
	ps := pairScores{dep: d, pkg: p, first: first, score: make([]int64, n), closes: make([]bool, n)}
	var score int64
	still := 0
	for i := 0; i < n; i++ {
		score += scoreDiff[i]
		still += stillDiff[i]
		ps.score[i] = closedAll + score
		ps.closes[i] = still < closable
	}
	return ps, true
}

// indexIntervals maps ranges to disjoint half-open index intervals of the sorted releases
// they contain, merging overlaps so each advisory counts once per release.
func indexIntervals(rel []Release, ranges []Range) [][2]int {
	var ivs [][2]int
	for _, r := range ranges {
		lo, hi := 0, len(rel)
		if r.Introduced != nil {
			lo = sort.Search(len(rel), func(i int) bool { return rel[i].V.cmp(*r.Introduced) >= 0 })
		}
		if r.Fixed != nil {
			hi = sort.Search(len(rel), func(i int) bool { return rel[i].V.cmp(*r.Fixed) >= 0 })
		}
		if lo < hi {
			ivs = append(ivs, [2]int{lo, hi})
		}
	}
	sort.Slice(ivs, func(i, j int) bool { return ivs[i][0] < ivs[j][0] })
	var merged [][2]int
	for _, iv := range ivs {
		if k := len(merged) - 1; k >= 0 && iv[0] <= merged[k][1] {
			if iv[1] > merged[k][1] {
				merged[k][1] = iv[1]
			}
			continue
		}
		merged = append(merged, iv)
	}
	return merged
}

// buildPlanStage1 is the stage-1 service's plan, used only while replaying a stage-1
// export so that its plans repeat exactly: per pair the best closing release (highest
// score, then oldest), pairs ranked by score, then deployment, then package.
func (s *State) buildPlanStage1(day int64, slots int) []Upgrade {
	type candidate struct {
		up    Upgrade
		score int64
	}
	var cands []candidate
	intervals := map[Pkg][][][2]int{}
	for _, d := range s.deps {
		if !d.inWindow(day) {
			continue
		}
		for p := range d.Run {
			ivs, done := intervals[p]
			if !done {
				ivs = s.releaseIntervals(p)
				intervals[p] = ivs
			}
			ps, ok := s.scorePair(d, p, day, ivs)
			if !ok {
				continue
			}
			best := -1
			for i := range ps.score {
				if ps.closes[i] && (best < 0 || ps.score[i] > ps.score[best]) {
					best = i
				}
			}
			if best >= 0 {
				cands = append(cands, candidate{Upgrade{d.ID, p, s.releases[p][ps.first+best].V}, ps.score[best]})
			}
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if a.score != b.score {
			return a.score > b.score
		}
		if a.up.Dep != b.up.Dep {
			return a.up.Dep < b.up.Dep
		}
		return a.up.Pkg.Name < b.up.Pkg.Name
	})
	if len(cands) > slots {
		cands = cands[:slots]
	}
	ups := make([]Upgrade, 0, len(cands))
	for _, c := range cands {
		ups = append(ups, c.up)
	}
	return ups
}

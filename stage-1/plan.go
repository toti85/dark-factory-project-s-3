package main

import "sort"

// buildPlan chooses at most one upgrade per (eligible deployment, run package) pair whose
// newer releases include one that closes an open exposure (§1 rules 3 and 4, §10). For each
// pair it takes the closing version that maximises the weight closed minus the weight newly
// opened on the plan's day; pairs are ranked by that score and the first `slots` are taken.
// Since every candidate pair closes something, the plan has min(slots, candidates) upgrades.
func (s *State) buildPlan(day int64, slots int) []Upgrade {
	type candidate struct {
		up    Upgrade
		score int64
	}
	var cands []candidate
	intervals := map[string][][][2]int{} // package -> per advisory, over all its releases
	for _, d := range s.deps {
		if !d.inWindow(day) {
			continue
		}
		for pkg, v0 := range d.Run {
			ivs, done := intervals[pkg]
			if !done {
				ivs = s.advisoryIntervals(pkg)
				intervals[pkg] = ivs
			}
			if u, score, ok := s.bestUpgrade(d, pkg, v0, day, ivs); ok {
				cands = append(cands, candidate{Upgrade{d.ID, pkg, u}, score})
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
		return a.up.Pkg < b.up.Pkg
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

// advisoryIntervals gives, per advisory of pkg (in advsByPkg order), the release-index
// intervals it contains.
func (s *State) advisoryIntervals(pkg string) [][][2]int {
	out := make([][][2]int, len(s.advsByPkg[pkg]))
	for i, a := range s.advsByPkg[pkg] {
		out[i] = indexIntervals(s.releases[pkg], a.Ranges)
	}
	return out
}

// bestUpgrade scores every release of pkg newer than v0 for deployment d with difference
// arrays over release indices: O(advisories x ranges + releases) for the pair. ivs holds
// each advisory's contained release-index intervals.
func (s *State) bestUpgrade(d *Deployment, pkg string, v0 Version, day int64, ivs [][][2]int) (Version, int64, bool) {
	open := s.exposures[d.ID]
	var closable int // advisories of pkg with an open exposure on d
	for _, a := range s.advsByPkg[pkg] {
		if open[a.ID] != nil {
			closable++
		}
	}
	if closable == 0 {
		return Version{}, 0, false
	}
	rel := s.releases[pkg]
	first := sort.Search(len(rel), func(i int) bool { return rel[i].cmp(v0) > 0 })
	newer := rel[first:]
	n := len(newer)
	if n == 0 {
		return Version{}, 0, false
	}
	scoreDiff := make([]int64, n+1) // score(u) = closedAll + prefix(scoreDiff)
	stillDiff := make([]int, n+1)   // open-exposure advisories still containing u
	var closedAll int64
	for ai, a := range s.advsByPkg[pkg] {
		var w int64
		e := open[a.ID]
		if e != nil {
			w = s.weight(e, day)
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
			if e != nil {
				stillDiff[lo]++
				stillDiff[hi]--
			}
		}
	}
	best, found := -1, false
	var bestScore, score int64
	still := 0
	for i := 0; i < n; i++ {
		score += scoreDiff[i]
		still += stillDiff[i]
		if still == closable {
			continue // closes nothing
		}
		if total := closedAll + score; !found || total > bestScore {
			best, bestScore, found = i, total, true
		}
	}
	if !found {
		return Version{}, 0, false
	}
	return newer[best], bestScore, true
}

// indexIntervals maps ranges to disjoint half-open index intervals of the sorted versions
// they contain, merging overlaps so each advisory counts once per version.
func indexIntervals(vs []Version, ranges []Range) [][2]int {
	var ivs [][2]int
	for _, r := range ranges {
		lo, hi := 0, len(vs)
		if r.Introduced != nil {
			lo = sort.Search(len(vs), func(i int) bool { return vs[i].cmp(*r.Introduced) >= 0 })
		}
		if r.Fixed != nil {
			hi = sort.Search(len(vs), func(i int) bool { return vs[i].cmp(*r.Fixed) >= 0 })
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

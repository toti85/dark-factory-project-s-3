package main

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"testing"
	"time"
)

func rangeOf(t *testing.T, eco, lo, hi string) Range {
	var r Range
	if lo != "" {
		v := mustVersion(t, eco, lo)
		r.Introduced = &v
	}
	if hi != "" {
		v := mustVersion(t, eco, hi)
		r.Fixed = &v
	}
	return r
}

// The example of stage 3 "Plans".
func specExample(t *testing.T) *State {
	base := &ResetBody{Teams: []ResetTeam{{ID: "t", Token: "x"}},
		Deployments: []ResetDeployment{{ID: "d1", Team: "t", Crit: 1, Windows: []int64{0}}}}
	s := newState(base)
	libz, api, worker := Pkg{ecoPlain, "libz"}, Pkg{ecoPlain, "api"}, Pkg{ecoPlain, "worker"}
	below := func() []Requirement { return []Requirement{{libz, rangeOf(t, ecoPlain, "", "1.1.0")}} }
	s.addRelease(libz, Release{V: mustVersion(t, ecoPlain, "1.0.0")})
	s.addRelease(libz, Release{V: mustVersion(t, ecoPlain, "1.1.0")})
	s.addRelease(libz, Release{V: mustVersion(t, ecoPlain, "2.0.0")})
	s.addRelease(api, Release{V: mustVersion(t, ecoPlain, "1.0.0"), Requires: below()})
	s.addRelease(api, Release{V: mustVersion(t, ecoPlain, "2.0.0"),
		Requires: []Requirement{{libz, rangeOf(t, ecoPlain, "1.1.0", "")}}})
	s.addRelease(worker, Release{V: mustVersion(t, ecoPlain, "1.0.0"), Requires: below()})
	s.addRelease(worker, Release{V: mustVersion(t, ecoPlain, "2.0.0"),
		Requires: []Requirement{{libz, rangeOf(t, ecoPlain, "1.1.0", "2.0.0")}}})
	one := mustVersion(t, ecoPlain, "1.0.0")
	s.applyScan(s.deps["d1"], map[Pkg]Version{libz: one, api: one, worker: one}, nil, 0)
	s.addAdvisory(&Advisory{ID: "A1", Pkg: libz, Sev: 50, Ranges: []Range{rangeOf(t, ecoPlain, "", "1.1.0")}})
	return s
}

func TestSpecExample(t *testing.T) {
	s := specExample(t)
	ups := s.buildPlan(0, 3)
	got := map[string]string{}
	for _, u := range ups {
		got[u.Pkg.Name] = u.Version.Text
	}
	if len(ups) != 3 || got["libz"] != "1.1.0" || got["api"] != "2.0.0" || got["worker"] != "2.0.0" {
		t.Fatalf("three slots: %+v", ups)
	}
	if ups := specExample(t).buildPlan(0, 2); len(ups) != 0 {
		t.Fatalf("two slots: no set fits, got %+v", ups)
	}
}

// ---- brute force over small random fleets with requirements

func randomDepFleet(rng *rand.Rand) *State {
	base := &ResetBody{Teams: []ResetTeam{{ID: "t", Token: "x"}}}
	for i := 0; i < 1+rng.Intn(3); i++ {
		base.Deployments = append(base.Deployments, ResetDeployment{ID: fmt.Sprintf("d%d", i), Team: "t",
			Crit: int64(1 + rng.Intn(3)), Windows: []int64{0}})
	}
	s := newState(base)
	eco := []string{ecoPlain, ecoHeron}[rng.Intn(2)]
	var pkgs []Pkg
	for i := 0; i < 2+rng.Intn(3); i++ {
		pkgs = append(pkgs, Pkg{eco, fmt.Sprintf("p%d", i)})
	}
	ver := func(n int) Version {
		if eco == ecoHeron {
			v, _ := parseVersion(eco, fmt.Sprintf("%d.0", n))
			return v
		}
		v, _ := parseVersion(eco, fmt.Sprintf("%d.0.0", n))
		return v
	}
	for _, p := range pkgs {
		for n := 1; n <= 1+rng.Intn(3); n++ {
			r := Release{V: ver(n), Yanked: n > 1 && rng.Intn(6) == 0}
			for _, q := range pkgs {
				if q != p && rng.Intn(3) == 0 {
					lo, hi := 1+rng.Intn(3), 2+rng.Intn(3)
					rg := Range{}
					if rng.Intn(2) == 0 {
						v := ver(lo)
						rg.Introduced = &v
					}
					if hi > lo && rng.Intn(2) == 0 {
						v := ver(hi)
						rg.Fixed = &v
					}
					r.Requires = append(r.Requires, Requirement{q, rg})
				}
			}
			s.addRelease(p, r)
		}
	}
	for _, d := range s.deps {
		run := map[Pkg]Version{}
		for _, p := range pkgs {
			if rng.Intn(5) > 0 {
				run[p] = ver(1)
			}
		}
		s.applyScan(d, run, nil, 0)
	}
	for i := 0; i < 1+rng.Intn(3); i++ {
		p := pkgs[rng.Intn(len(pkgs))]
		s.addAdvisory(&Advisory{ID: fmt.Sprintf("A%d", i), Pkg: p, Sev: int64(rng.Intn(100)),
			Ranges: []Range{rangeOfV(ver(1+rng.Intn(2)), ver(2+rng.Intn(3)))}})
	}
	return s
}

func rangeOfV(lo, hi Version) Range {
	if lo.cmp(hi) >= 0 {
		return Range{Fixed: &hi}
	}
	return Range{Introduced: &lo, Fixed: &hi}
}

// ruleThreeHolds is an independent reading of rule 3's requirement sentence.
func ruleThreeHolds(s *State, d *Deployment, moves map[Pkg]Version) bool {
	final := func(p Pkg) (Version, bool) {
		if v, ok := moves[p]; ok {
			return v, true
		}
		v, ok := d.Run[p]
		return v, ok
	}
	for u, v := range moves {
		for _, req := range s.release(u, v).Requires {
			fv, ok := final(req.Pkg)
			if !ok || !req.Range.contains(fv) {
				return false
			}
		}
	}
	for p := range d.Run {
		fv, _ := final(p)
		for _, req := range s.release(p, fv).Requires {
			if mv, moved := moves[req.Pkg]; moved && !req.Range.contains(mv) {
				return false
			}
		}
	}
	return true
}

func TestDependencyPlanRulesThreeAndFour(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	trials := 3000
	if n := os.Getenv("PLAN_TRIALS"); n != "" {
		trials, _ = strconv.Atoi(n)
	}
	for trial := 0; trial < trials; trial++ {
		s := randomDepFleet(rng)
		slots := rng.Intn(5)
		ups := s.buildPlan(0, slots)
		moves := map[string]map[Pkg]Version{}
		groups := map[string]bool{}
		used := 0
		for _, u := range ups {
			d := s.deps[u.Dep]
			r := s.release(u.Pkg, u.Version)
			if r == nil || r.Yanked || u.Version.cmp(d.Run[u.Pkg]) <= 0 {
				t.Fatalf("trial %d: bad upgrade %+v", trial, u)
			}
			if moves[u.Dep] == nil {
				moves[u.Dep] = map[Pkg]Version{}
			}
			if _, dup := moves[u.Dep][u.Pkg]; dup {
				t.Fatalf("trial %d: two upgrades of %v on %s", trial, u.Pkg, u.Dep)
			}
			moves[u.Dep][u.Pkg] = u.Version
			if g := u.Pkg.Eco + u.Pkg.Name + "|" + u.Version.Text; u.Pkg.Eco == ecoPlain || !groups[g] {
				groups[g] = true
				used++
			}
		}
		if used > slots {
			t.Fatalf("trial %d: %d of %d slots", trial, used, slots)
		}
		for _, d := range s.deps {
			if !ruleThreeHolds(s, d, moves[d.ID]) {
				t.Fatalf("trial %d: rule 3 broken on %s by %v", trial, d.ID, moves[d.ID])
			}
		}
		if used == slots {
			continue
		}
		for _, d := range s.deps {
			if set := bruteSet(s, d, moves[d.ID], groups, slots-used); set != nil {
				t.Fatalf("trial %d: %d of %d slots used, plan %+v, but %s could add %v", trial, used, slots, ups, d.ID, set)
			}
		}
	}
}

// bruteSet tries every assignment of d's unplanned packages to keep-or-newer releases.
func bruteSet(s *State, d *Deployment, planned map[Pkg]Version, groups map[string]bool, budget int) map[Pkg]Version {
	var free []Pkg
	for _, p := range sortedPkgs(d.Run) {
		if _, done := planned[p]; !done {
			free = append(free, p)
		}
	}
	var found map[Pkg]Version
	var try func(i int, extra map[Pkg]Version)
	try = func(i int, extra map[Pkg]Version) {
		if found != nil {
			return
		}
		if i == len(free) {
			if len(extra) == 0 {
				return
			}
			cost, closes := 0, false
			all := map[Pkg]Version{}
			for p, v := range planned {
				all[p] = v
			}
			for p, v := range extra {
				all[p] = v
				if p.Eco == ecoPlain || !groups[p.Eco+p.Name+"|"+v.Text] {
					cost++
				}
				for _, a := range s.advsByPkg[p] {
					if _, open := s.exposures[d.ID].opened(a.Index); open && !rangesContain(a.Ranges, v) {
						closes = true
					}
				}
			}
			if closes && cost <= budget && ruleThreeHolds(s, d, all) {
				found = extra
			}
			return
		}
		p := free[i]
		try(i+1, extra)
		for _, r := range s.releases[p] {
			if r.Yanked || r.V.cmp(d.Run[p]) <= 0 {
				continue
			}
			next := map[Pkg]Version{p: r.V}
			for q, v := range extra {
				next[q] = v
			}
			try(i+1, next)
		}
	}
	try(0, map[Pkg]Version{})
	return found
}

// TestDenseRequirementsStayWithinTheLimit: every release requires ten packages at random
// windows, an adversarial density; the plan may stop at its deadline but must answer in time.
func TestDenseRequirementsStayWithinTheLimit(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	base := &ResetBody{Teams: []ResetTeam{{ID: "t", Token: "x"}}}
	for i := 0; i < 300; i++ {
		base.Deployments = append(base.Deployments, ResetDeployment{ID: fmt.Sprintf("d%03d", i), Team: "t", Crit: 3, Windows: []int64{0}})
	}
	s := newState(base)
	var pkgs []Pkg
	for i := 0; i < 30; i++ {
		pkgs = append(pkgs, Pkg{testEcos[i%4], fmt.Sprintf("p%02d", i)})
	}
	text := func(p Pkg, r int) string {
		if p.Eco == ecoHeron || p.Eco == ecoCrane {
			return fmt.Sprintf("1.%d", r)
		}
		return fmt.Sprintf("1.%d.0", r)
	}
	for _, p := range pkgs {
		for r := 0; r < 100; r++ {
			rel := Release{V: mustVersion(t, p.Eco, text(p, r))}
			for k := 0; k < 10; k++ { // 10 requirements on packages of the same ecosystem
				q := pkgs[(int(p.Name[1]-'0')*10+int(p.Name[2]-'0')+4*(k+1))%30]
				if q.Eco != p.Eco || q == p || requiresPkg(&rel, q) {
					continue
				}
				lo := rng.Intn(60)
				a, b := mustVersion(t, q.Eco, text(q, lo)), mustVersion(t, q.Eco, text(q, lo+40))
				rel.Requires = append(rel.Requires, Requirement{q, Range{Introduced: &a, Fixed: &b}})
			}
			s.addRelease(p, rel)
		}
	}
	for _, d := range s.deps {
		run := map[Pkg]Version{}
		for _, p := range pkgs {
			run[p] = s.releases[p][40+rng.Intn(20)].V
		}
		s.applyScan(d, run, nil, 0)
	}
	for i := 0; i < 600; i++ {
		p := pkgs[i%30]
		lo := rng.Intn(60)
		x, y := s.releases[p][lo].V, s.releases[p][lo+1+rng.Intn(30)].V
		s.addAdvisory(&Advisory{ID: fmt.Sprintf("A%03d", i), Pkg: p, Sev: int64(rng.Intn(101)),
			Ranges: []Range{{Introduced: &x, Fixed: &y}}})
	}
	for _, slots := range []int{1, 50, 1000} {
		start := time.Now()
		ups := s.buildPlan(0, slots)
		el := time.Since(start)
		t.Logf("slots %d: %d upgrades in %v", slots, len(ups), el)
		if el > 900*time.Millisecond {
			t.Fatalf("plan took %v", el)
		}
	}
}

func requiresPkg(rel *Release, q Pkg) bool {
	for _, r := range rel.Requires {
		if r.Pkg == q {
			return true
		}
	}
	return false
}

// TestRealisticFleetPlansCompletely builds a fleet at the full data volume shaped like the
// stage-3 quarter generator: half the packages require one to three earlier packages of
// their ecosystem, bounded below by the first release or not at all and above by the next
// release or not at all. Plans must finish well before the deadline, so rule 4 is exact.
func TestRealisticFleetPlansCompletely(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	base := &ResetBody{Teams: []ResetTeam{{ID: "t", Token: "x"}}}
	for i := 0; i < 300; i++ {
		base.Deployments = append(base.Deployments, ResetDeployment{ID: fmt.Sprintf("d%03d", i), Team: "t",
			Crit: int64(1 + rng.Intn(5)), Windows: []int64{int64(i % 7)}})
	}
	s := newState(base)
	var pkgs []Pkg
	for i := 0; i < 100; i++ {
		pkgs = append(pkgs, Pkg{testEcos[i%4], fmt.Sprintf("p%02d", i)})
	}
	text := func(p Pkg, r int) string {
		if p.Eco == ecoHeron || p.Eco == ecoCrane {
			return fmt.Sprintf("1.%d", r)
		}
		return fmt.Sprintf("1.%d.0", r)
	}
	needs := map[Pkg][]Pkg{}
	for i, p := range pkgs {
		var peers []Pkg
		for _, q := range pkgs[:i] {
			if q.Eco == p.Eco {
				peers = append(peers, q)
			}
		}
		if len(peers) > 0 && rng.Intn(2) == 0 {
			for _, k := range rng.Perm(len(peers))[:1+rng.Intn(min(3, len(peers)))] {
				needs[p] = append(needs[p], peers[k])
			}
		}
	}
	for r := 0; r < 30; r++ { // 3,000 releases, made in waves so requirements name earlier ones
		for _, p := range pkgs {
			rel := Release{V: mustVersion(t, p.Eco, text(p, r))}
			for _, q := range needs[p] {
				var rg Range
				if rng.Intn(2) == 0 {
					v := mustVersion(t, q.Eco, text(q, 0))
					rg.Introduced = &v
				}
				if rng.Intn(10) < 6 {
					v := mustVersion(t, q.Eco, text(q, r+1))
					rg.Fixed = &v
				}
				rel.Requires = append(rel.Requires, Requirement{q, rg})
			}
			s.addRelease(p, rel)
		}
	}
	for _, d := range s.deps {
		run := map[Pkg]Version{}
		at := rng.Intn(20)
		for _, k := range rng.Perm(100)[:20] {
			p := pkgs[k]
			run[p] = s.releases[p][at].V
			for _, q := range needs[p] {
				run[q] = s.releases[q][at].V
			}
			if len(run) >= 30 {
				break
			}
		}
		s.applyScan(d, run, nil, 0)
	}
	for i := 0; i < 600; i++ {
		p := pkgs[rng.Intn(100)]
		x, y := s.releases[p][rng.Intn(10)].V, s.releases[p][10+rng.Intn(15)].V
		s.addAdvisory(&Advisory{ID: fmt.Sprintf("A%03d", i), Pkg: p, Sev: int64(rng.Intn(101)),
			Ranges: []Range{{Introduced: &x, Fixed: &y}}})
	}
	for day := int64(0); day < 7; day++ {
		for _, slots := range []int{5, 100, 1000} {
			start := time.Now()
			ups, cut := s.planWithin(day, slots, planDeadline)
			el := time.Since(start)
			if cut || el > 400*time.Millisecond {
				t.Fatalf("day %d slots %d: %d upgrades in %v (deadline hit: %v)", day, slots, len(ups), el, cut)
			}
			if day == 0 {
				t.Logf("slots %d: %d upgrades in %v", slots, len(ups), el)
			}
		}
	}
}

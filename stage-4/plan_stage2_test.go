package main

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

var testEcos = []string{ecoPlain, ecoWren, ecoHeron, ecoCrane}

// randomVersion writes a random version of eco; the space is small so collisions happen.
func randomVersion(rng *rand.Rand, eco string) Version {
	a, b := rng.Intn(3), rng.Intn(6)
	var text string
	switch eco {
	case ecoWren:
		text = fmt.Sprintf("%d.%d.0", a, b)
		if rng.Intn(3) == 0 {
			text += []string{"-rc.1", "-alpha", "-1"}[rng.Intn(3)]
		}
	case ecoHeron:
		text = fmt.Sprintf("%d.%d", a, b) + []string{"", "rc1", ".post1", ".dev0"}[rng.Intn(4)]
	case ecoCrane:
		text = fmt.Sprintf("%d.%d", a, b) + []string{"", "~rc1", "-1", "+dfsg"}[rng.Intn(4)]
	default:
		text = fmt.Sprintf("%d.%d.0", a, b)
	}
	v, ok := parseVersion(eco, text)
	if !ok {
		panic(text)
	}
	return v
}

func randomFleet(rng *rand.Rand, deps, pkgs, rels, advs int) *State {
	base := &ResetBody{Teams: []ResetTeam{{ID: "t", Token: "x"}}}
	for i := 0; i < deps; i++ {
		base.Deployments = append(base.Deployments, ResetDeployment{ID: fmt.Sprintf("d%03d", i), Team: "t",
			Crit: int64(1 + rng.Intn(5)), Windows: []int64{int64(rng.Intn(7)), int64(rng.Intn(7))}})
	}
	s := newState(base)
	var all []Pkg
	for i := 0; i < pkgs; i++ {
		p := Pkg{testEcos[rng.Intn(4)], fmt.Sprintf("p%d", i%3)}
		all = append(all, p)
		for r := 0; r < rels; r++ {
			if v := randomVersion(rng, p.Eco); s.findRelease(p, v) < 0 {
				s.addRelease(p, Release{V: v})
			}
		}
		for i := range s.releases[p] {
			if rng.Intn(6) == 0 {
				s.releases[p][i].Yanked = true
			}
		}
	}
	for _, d := range s.deps {
		run := map[Pkg]Version{}
		for _, p := range all {
			if rel := s.releases[p]; len(rel) > 0 && rng.Intn(2) == 0 {
				run[p] = rel[rng.Intn(len(rel))].V
			}
		}
		s.applyScan(d, run, nil, 0)
		if rng.Intn(4) == 0 {
			f := int64(rng.Intn(14))
			d.Freezes = append(d.Freezes, Freeze{From: f, Until: f + int64(rng.Intn(4))})
		}
	}
	for i := 0; i < advs && len(all) > 0; i++ {
		p := all[rng.Intn(len(all))]
		a := &Advisory{ID: fmt.Sprintf("A%03d", i), Pkg: p, Sev: int64(rng.Intn(101))}
		for r := 0; r < 1+rng.Intn(2); r++ {
			lo, hi := randomVersion(rng, p.Eco), randomVersion(rng, p.Eco)
			if lo.cmp(hi) > 0 {
				lo, hi = hi, lo
			}
			rg := Range{}
			if rng.Intn(4) > 0 {
				rg.Introduced = &lo
			}
			if lo.cmp(hi) < 0 && rng.Intn(4) > 0 {
				rg.Fixed = &hi
			}
			a.Ranges = append(a.Ranges, rg)
		}
		s.addAdvisory(a)
	}
	return s
}

// closesFor is the brute-force reading: an allowed release of p for d that closes an open exposure.
func closesFor(s *State, d *Deployment, p Pkg, u Release) bool {
	if u.Yanked || u.V.cmp(d.Run[p]) <= 0 {
		return false
	}
	for _, a := range s.advsByPkg[p] {
		if _, open := s.exposures[d.ID].opened(a.Index); open && !rangesContain(a.Ranges, u.V) {
			return true
		}
	}
	return false
}

func TestSlotPlanRulesThreeAndFour(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	for trial := 0; trial < 500; trial++ {
		s := randomFleet(rng, 1+rng.Intn(10), 1+rng.Intn(6), rng.Intn(8), rng.Intn(10))
		day := int64(rng.Intn(14))
		slots := rng.Intn(8)
		ups := s.buildPlanStage2(day, slots)
		seen := map[string]bool{}
		groups := map[string]bool{}
		used := 0
		for _, u := range ups {
			d := s.deps[u.Dep]
			v0, runs := d.Run[u.Pkg]
			i := s.findRelease(u.Pkg, u.Version)
			if !runs || !d.inWindow(day) || d.frozen(day) || i < 0 || s.releases[u.Pkg][i].Yanked ||
				u.Version.cmp(v0) <= 0 || s.releases[u.Pkg][i].V.Text != u.Version.Text {
				t.Fatalf("trial %d: %+v breaks rule 3", trial, u)
			}
			k := u.Dep + "|" + u.Pkg.Eco + "|" + u.Pkg.Name
			if seen[k] {
				t.Fatalf("trial %d: two upgrades of %s", trial, k)
			}
			seen[k] = true
			if u.Pkg.Eco == ecoPlain {
				used++
			} else if g := u.Pkg.Eco + "|" + u.Pkg.Name + "|" + u.Version.Text; !groups[g] {
				groups[g] = true
				used++
			}
		}
		if used > slots {
			t.Fatalf("trial %d: %d slots used of %d", trial, used, slots)
		}
		if used == slots {
			continue
		}
		for _, d := range s.deps {
			if !d.inWindow(day) || d.frozen(day) {
				continue
			}
			for p := range d.Run {
				if seen[d.ID+"|"+p.Eco+"|"+p.Name] {
					continue
				}
				for _, r := range s.releases[p] {
					if closesFor(s, d, p, r) {
						t.Fatalf("trial %d: %d of %d slots used but %s %v -> %s would close", trial, used, slots, d.ID, p, r.V.Text)
					}
				}
			}
		}
	}
}

func TestPlanSharesASlot(t *testing.T) {
	base := &ResetBody{Teams: []ResetTeam{{ID: "t", Token: "x"}}}
	for _, id := range []string{"d1", "d2", "d3"} {
		base.Deployments = append(base.Deployments, ResetDeployment{ID: id, Team: "t", Crit: 1, Windows: []int64{0}})
	}
	s := newState(base)
	p := Pkg{ecoHeron, "libz"}
	for _, r := range []string{"1.0", "2.0", "2.1"} {
		s.addRelease(p, Release{V: mustVersion(t, ecoHeron, r)})
	}
	for _, d := range s.deps {
		s.applyScan(d, map[Pkg]Version{p: mustVersion(t, ecoHeron, "1.0")}, nil, 0)
	}
	fixed := mustVersion(t, ecoHeron, "2.0")
	s.addAdvisory(&Advisory{ID: "A1", Pkg: p, Sev: 50, Ranges: []Range{{Fixed: &fixed}}})
	s.releases[p][1].Yanked = true // 2.0 yanked: 2.1 is the only allowed fix
	ups := s.buildPlanStage2(0, 1)
	if len(ups) != 3 {
		t.Fatalf("one slot should upgrade all three: %+v", ups)
	}
	for _, u := range ups {
		if u.Version.Text != "2.1" {
			t.Fatalf("upgrade to %s", u.Version.Text)
		}
	}
	s.deps["d2"].Freezes = append(s.deps["d2"].Freezes, Freeze{0, 0})
	if ups := s.buildPlanStage2(0, 1); len(ups) != 2 {
		t.Fatalf("frozen d2 upgraded: %+v", ups)
	}
}

func TestSlotPlanWorstCaseFitsTimeout(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	base := &ResetBody{Teams: []ResetTeam{{ID: "t", Token: "x"}}}
	for i := 0; i < 300; i++ {
		base.Deployments = append(base.Deployments, ResetDeployment{ID: fmt.Sprintf("d%03d", i), Team: "t", Crit: 3, Windows: []int64{0}})
	}
	s := newState(base)
	var pkgs []Pkg
	for i := 0; i < 30; i++ {
		p := Pkg{testEcos[i%4], fmt.Sprintf("p%d", i)}
		pkgs = append(pkgs, p)
		for r := 0; r < 100; r++ {
			var text string
			switch p.Eco {
			case ecoHeron, ecoCrane:
				text = fmt.Sprintf("1.%d", r)
			default:
				text = fmt.Sprintf("1.%d.0", r)
			}
			s.addRelease(p, Release{V: mustVersion(t, p.Eco, text)})
		}
	}
	for _, d := range s.deps {
		run := map[Pkg]Version{}
		for _, p := range pkgs {
			run[p] = s.releases[p][rng.Intn(50)].V
		}
		s.applyScan(d, run, nil, 0)
	}
	for i := 0; i < 600; i++ {
		p := pkgs[i%30]
		a := &Advisory{ID: fmt.Sprintf("A%03d", i), Pkg: p, Sev: int64(rng.Intn(101))}
		for r := 0; r < 10; r++ {
			lo := rng.Intn(100)
			hi := lo + 1 + rng.Intn(20)
			if hi > 99 {
				hi = 99
			}
			if lo >= hi {
				continue
			}
			x, y := s.releases[p][lo].V, s.releases[p][hi].V
			a.Ranges = append(a.Ranges, Range{Introduced: &x, Fixed: &y})
		}
		if len(a.Ranges) > 0 {
			s.addAdvisory(a)
		}
	}
	for _, slots := range []int{1, 50, 1000} {
		start := time.Now()
		ups := s.buildPlanStage2(0, slots)
		el := time.Since(start)
		t.Logf("slots %d: %d upgrades in %v", slots, len(ups), el)
		if el > 400*time.Millisecond {
			t.Fatalf("worst-case plan took %v", el)
		}
	}
}

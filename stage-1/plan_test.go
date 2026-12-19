package main

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// randomState builds a fleet with random releases, advisories and scans.
func randomState(rng *rand.Rand, deps, pkgs, relsPerPkg, advs int) *State {
	base := &ResetBody{Teams: []ResetTeam{{ID: "t", Token: "x"}}, FeedToken: "f", ScannerToken: "s", OpsToken: "o"}
	for i := 0; i < deps; i++ {
		base.Deployments = append(base.Deployments, ResetDeployment{ID: fmt.Sprintf("d%03d", i), Team: "t",
			Crit: int64(1 + rng.Intn(5)), Windows: []int64{int64(rng.Intn(7)), int64(rng.Intn(7))}})
	}
	s := newState(base)
	ver := func() Version { return Version{int64(rng.Intn(3)), int64(rng.Intn(10)), int64(rng.Intn(10))} }
	for p := 0; p < pkgs; p++ {
		name := fmt.Sprintf("p%d", p)
		for i := 0; i < relsPerPkg; i++ {
			if v := ver(); !s.released(name, v) {
				s.addRelease(name, v)
			}
		}
	}
	for _, d := range s.deps {
		run := map[string]Version{}
		for p := 0; p < pkgs; p++ {
			name := fmt.Sprintf("p%d", p)
			if rel := s.releases[name]; len(rel) > 0 && rng.Intn(2) == 0 {
				run[name] = rel[rng.Intn(len(rel))]
			}
		}
		s.applyScan(d, run, 0)
	}
	for i := 0; i < advs; i++ {
		a := &Advisory{ID: fmt.Sprintf("A%03d", i), Pkg: fmt.Sprintf("p%d", rng.Intn(pkgs)),
			Sev: int64(rng.Intn(101)), Published: int64(rng.Intn(5))}
		for r := 0; r < 1+rng.Intn(3); r++ {
			lo, hi := ver(), ver()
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
		if rng.Intn(3) == 0 {
			x := int64(2)
			a.Exploited = &x
		}
		s.addAdvisory(a)
	}
	return s
}

// closesSomething is the brute-force reading of §10: some open exposure's advisory does not
// contain u.
func closesSomething(s *State, d *Deployment, pkg string, u Version) bool {
	for _, a := range s.advsByPkg[pkg] {
		if s.exposures[d.ID][a.ID] != nil && !rangesContain(a.Ranges, u) {
			return true
		}
	}
	return false
}

func TestPlanRulesThreeAndFour(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for trial := 0; trial < 300; trial++ {
		s := randomState(rng, 1+rng.Intn(12), 1+rng.Intn(4), rng.Intn(8), rng.Intn(10))
		day := int64(rng.Intn(200))
		slots := rng.Intn(15)
		// K: pairs where some allowed upgrade closes an open exposure.
		k := 0
		for _, d := range s.deps {
			if !d.inWindow(day) {
				continue
			}
			for pkg, v0 := range d.Run {
				for _, u := range s.releases[pkg] {
					if u.cmp(v0) > 0 && closesSomething(s, d, pkg, u) {
						k++
						break
					}
				}
			}
		}
		ups := s.buildPlan(day, slots)
		want := k
		if slots < want {
			want = slots
		}
		if len(ups) != want {
			t.Fatalf("trial %d: %d upgrades, want min(%d,%d)", trial, len(ups), slots, k)
		}
		seen := map[string]bool{}
		for _, u := range ups {
			d := s.deps[u.Dep]
			v0, runs := d.Run[u.Pkg]
			if !d.inWindow(day) || !runs || u.Version.cmp(v0) <= 0 || !s.released(u.Pkg, u.Version) {
				t.Fatalf("trial %d: upgrade %+v breaks rule 3", trial, u)
			}
			if !closesSomething(s, d, u.Pkg, u.Version) {
				t.Fatalf("trial %d: upgrade %+v closes nothing", trial, u)
			}
			if seen[u.Dep+"/"+u.Pkg] {
				t.Fatalf("trial %d: two upgrades for %s/%s", trial, u.Dep, u.Pkg)
			}
			seen[u.Dep+"/"+u.Pkg] = true
		}
	}
}

func TestPlanPrefersVersionClosingMore(t *testing.T) {
	v := func(s string) Version { x, _ := parseVersion(s); return x }
	ptr := func(s string) *Version { x := v(s); return &x }
	base := &ResetBody{Teams: []ResetTeam{{ID: "t", Token: "x"}},
		Deployments: []ResetDeployment{{ID: "d1", Team: "t", Crit: 1, Windows: []int64{0}}}}
	s := newState(base)
	for _, r := range []string{"1.0.0", "1.1.0", "1.2.0"} {
		s.addRelease("libz", v(r))
	}
	s.applyScan(s.deps["d1"], map[string]Version{"libz": v("1.0.0")}, 0)
	s.addAdvisory(&Advisory{ID: "A1", Pkg: "libz", Sev: 50, Ranges: []Range{{Fixed: ptr("1.1.0")}}})
	s.addAdvisory(&Advisory{ID: "A2", Pkg: "libz", Sev: 60, Ranges: []Range{{Fixed: ptr("1.2.0")}}})
	ups := s.buildPlan(0, 1)
	if len(ups) != 1 || ups[0].Version != v("1.2.0") {
		t.Fatalf("want upgrade to 1.2.0 closing both, got %+v", ups)
	}
}

func TestPlanWorstCaseFitsTimeout(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	base := &ResetBody{Teams: []ResetTeam{{ID: "t", Token: "x"}}}
	for i := 0; i < 300; i++ {
		base.Deployments = append(base.Deployments, ResetDeployment{ID: fmt.Sprintf("d%03d", i), Team: "t", Crit: 3, Windows: []int64{0}})
	}
	s := newState(base)
	// 30 packages with 100 releases each = 3,000 releases; 600 advisories of 10 ranges each.
	for p := 0; p < 30; p++ {
		for r := 0; r < 100; r++ {
			s.addRelease(fmt.Sprintf("p%d", p), Version{1, int64(r), 0})
		}
	}
	for _, d := range s.deps {
		run := map[string]Version{}
		for p := 0; p < 30; p++ {
			run[fmt.Sprintf("p%d", p)] = Version{1, int64(rng.Intn(50)), 0}
		}
		s.applyScan(d, run, 0)
	}
	for i := 0; i < 600; i++ {
		a := &Advisory{ID: fmt.Sprintf("A%03d", i), Pkg: fmt.Sprintf("p%d", i%30), Sev: int64(rng.Intn(101))}
		for r := 0; r < 10; r++ {
			lo := Version{1, int64(rng.Intn(100)), 0}
			hi := Version{1, lo[1] + 1 + int64(rng.Intn(20)), 0}
			a.Ranges = append(a.Ranges, Range{Introduced: &lo, Fixed: &hi})
		}
		s.addAdvisory(a)
	}
	start := time.Now()
	ups := s.buildPlan(0, 1000)
	el := time.Since(start)
	t.Logf("worst-case plan: %v", el)
	if el > 300*time.Millisecond {
		t.Fatalf("worst-case plan took %v", el)
	}
	if len(ups) == 0 {
		t.Fatal("expected upgrades")
	}
}

package main

import (
	"strings"
	"testing"
)

func mustVersion(t *testing.T, eco, s string) Version {
	t.Helper()
	v, ok := parseVersion(eco, s)
	if !ok {
		t.Fatalf("%s %q rejected", eco, s)
	}
	return v
}

func TestVersionSyntax(t *testing.T) {
	good := map[string][]string{
		ecoPlain: {"0.0.0", "1.10.0", "999999999.0.1"},
		ecoWren:  {"1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "1.0.0-0", "1.0.0-x-y.0a", "1.0.0--"},
		ecoHeron: {"2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1.2.3.4.5", "7", "1.0a0", "1.0b2"},
		ecoCrane: {"1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "0", "1.000000001", "1a", "1~"},
	}
	bad := map[string][]string{
		ecoPlain: {"", "1", "1.2", "01.2.3", "1.2.3-rc1", "1000000000.0.0"},
		ecoWren:  {"1.4", "1.4.0-", "1.4.0-rc..1", "1.4.0-01", "1.4.0+", "1.4.0+a+b", "1.4.0-rc_1", "01.4.0"},
		ecoHeron: {"", "2.", "1.2.3.4.5.6", "2.0rc", "2.0.rc1", "2.0-post1", "01.0", "a1", "1!", "1.0post1", "2.0rc1.post1", "x!1.0"},
		ecoCrane: {"", "a1", "1-", "1-2-3", "1:", "01:1.0", "1.0_1", "1.0000000001", "1:2:3"},
	}
	for eco, list := range good {
		for _, s := range list {
			if _, ok := parseVersion(eco, s); !ok {
				t.Errorf("%s %q rejected", eco, s)
			}
		}
	}
	for eco, list := range bad {
		for _, s := range list {
			if _, ok := parseVersion(eco, s); ok {
				t.Errorf("%s %q accepted", eco, s)
			}
		}
	}
	if _, ok := parseVersion(ecoCrane, "1."+strings.Repeat("a", 63)); ok {
		t.Error("a version over 64 characters was accepted")
	}
}

// ascending lists versions oldest first; equal groups are written in one string with "=".
func checkOrder(t *testing.T, eco string, ascending []string) {
	t.Helper()
	var groups [][]Version
	for _, g := range ascending {
		var vs []Version
		for _, s := range strings.Split(g, "=") {
			vs = append(vs, mustVersion(t, eco, s))
		}
		groups = append(groups, vs)
	}
	for i, gi := range groups {
		for j, gj := range groups {
			for _, a := range gi {
				for _, b := range gj {
					want := cmpInt(int64(i), int64(j))
					if got := a.cmp(b); got != want {
						t.Errorf("%s cmp(%q, %q) = %d, want %d", eco, a.Text, b.Text, got, want)
					}
				}
			}
		}
	}
}

func TestPlainOrder(t *testing.T) {
	checkOrder(t, ecoPlain, []string{"0.0.0", "1.9.0", "1.10.0", "2.0.0"})
}

func TestWrenOrder(t *testing.T) {
	// Unlike some conventions, a numeric identifier is newer than an alphanumeric one here.
	checkOrder(t, ecoWren, []string{"1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-beta",
		"1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0=1.0.0+build.1=1.0.0+x", "1.0.1-A",
		"1.0.1-a", "1.0.1-0", "1.0.1"})
}

func TestHeronOrder(t *testing.T) {
	checkOrder(t, ecoHeron, []string{"1.0.dev0", "1.0a1", "1.0a2", "1.0b1", "1.0rc1", "1=1.0=1.0.0.0",
		"1.0.post1", "1.0.post10", "1.0.1", "1.10", "1!0.1"})
}

func TestCraneOrder(t *testing.T) {
	checkOrder(t, ecoCrane, []string{"1.0~rc1", "1.0", "1.0a", "1.0.1", "1.0+dfsg", "1.0+dfsg-1=1.0+dfsg-01",
		"1.2=1.02=1.2-0", "1.2-1~a", "1.2-1", "1.10", "1:0.1"})
}

func TestCraneTildeBeforeEnd(t *testing.T) {
	checkOrder(t, ecoCrane, []string{"1~~", "1~~a", "1~", "1", "1a"})
}

func TestRangeContains(t *testing.T) {
	lo := mustVersion(t, ecoHeron, "1.0")
	hi := mustVersion(t, ecoHeron, "1.2")
	r := Range{Introduced: &lo, Fixed: &hi}
	for s, want := range map[string]bool{"0.9": false, "1.0.0": true, "1.2rc1": true, "1.2": false, "1.2.0": false} {
		if r.contains(mustVersion(t, ecoHeron, s)) != want {
			t.Errorf("%s inside [1.0,1.2) = %v", s, !want)
		}
	}
}

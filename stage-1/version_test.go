package main

import "testing"

func TestParseVersion(t *testing.T) {
	good := map[string]Version{"0.0.0": {0, 0, 0}, "1.10.0": {1, 10, 0}, "999999999.0.1": {999999999, 0, 1}}
	for s, want := range good {
		if v, ok := parseVersion(s); !ok || v != want {
			t.Errorf("parseVersion(%q) = %v, %v", s, v, ok)
		}
	}
	for _, s := range []string{"", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.-3", "1.2.3 ",
		"+1.2.3", "1.2.a", "1000000000.0.0", "1..3", "v1.2.3"} {
		if _, ok := parseVersion(s); ok {
			t.Errorf("parseVersion(%q) accepted", s)
		}
	}
}

func TestVersionOrder(t *testing.T) {
	a, _ := parseVersion("1.10.0")
	b, _ := parseVersion("1.9.0")
	if a.cmp(b) != 1 || b.cmp(a) != -1 || a.cmp(a) != 0 {
		t.Fatal("1.10.0 must be newer than 1.9.0")
	}
}

func TestRangeContains(t *testing.T) {
	lo, _ := parseVersion("1.0.0")
	hi, _ := parseVersion("1.2.0")
	r := Range{Introduced: &lo, Fixed: &hi}
	for s, want := range map[string]bool{"0.9.9": false, "1.0.0": true, "1.1.9": true, "1.2.0": false} {
		v, _ := parseVersion(s)
		if r.contains(v) != want {
			t.Errorf("%s inside [1.0.0,1.2.0) = %v", s, !want)
		}
	}
	if !(Range{}).contains(lo) {
		t.Error("an unbounded range holds every version")
	}
}

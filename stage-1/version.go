package main

import (
	"strconv"
	"strings"
)

// Version is MAJOR.MINOR.PATCH (§3). Each component has at most 9 digits.
type Version [3]int64

func parseVersion(s string) (Version, bool) {
	var v Version
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return v, false
	}
	for i, p := range parts {
		if len(p) == 0 || len(p) > 9 {
			return v, false
		}
		if len(p) > 1 && p[0] == '0' {
			return v, false
		}
		for _, c := range []byte(p) {
			if c < '0' || c > '9' {
				return v, false
			}
		}
		n, err := strconv.ParseInt(p, 10, 64)
		if err != nil {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

func (v Version) String() string {
	return strconv.FormatInt(v[0], 10) + "." + strconv.FormatInt(v[1], 10) + "." + strconv.FormatInt(v[2], 10)
}

// cmp returns -1, 0 or 1 as v is older than, equal to or newer than w.
func (v Version) cmp(w Version) int {
	for i := 0; i < 3; i++ {
		if v[i] < w[i] {
			return -1
		}
		if v[i] > w[i] {
			return 1
		}
	}
	return 0
}

// Range is an advisory range; a nil bound is unbounded.
type Range struct {
	Introduced *Version
	Fixed      *Version
}

func (r Range) contains(v Version) bool {
	if r.Introduced != nil && v.cmp(*r.Introduced) < 0 {
		return false
	}
	if r.Fixed != nil && v.cmp(*r.Fixed) >= 0 {
		return false
	}
	return true
}

func rangesContain(rs []Range, v Version) bool {
	for _, r := range rs {
		if r.contains(v) {
			return true
		}
	}
	return false
}

func versionPtrJSON(v *Version) interface{} {
	if v == nil {
		return nil
	}
	return v.String()
}

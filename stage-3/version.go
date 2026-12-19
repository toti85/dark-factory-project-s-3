package main

import (
	"strconv"
	"strings"
)

// Ecosystems (stage 2). Every package belongs to one; versions are written and ordered per
// ecosystem.
const (
	ecoPlain = "plain"
	ecoWren  = "wren"
	ecoHeron = "heron"
	ecoCrane = "crane"
)

var ecosystems = []string{ecoCrane, ecoHeron, ecoPlain, ecoWren}

func validEcosystem(e string) bool {
	for _, x := range ecosystems {
		if x == e {
			return true
		}
	}
	return false
}

const maxVersionLen = 64

// Version is a parsed version of one ecosystem. Text is the version as it was written; two
// versions are the same version when cmp is 0, whatever their text.
type Version struct {
	Eco  string
	Text string
	*versionKey
}

// versionKey is the parsed form a version orders by; versions share it by pointer so
// they stay cheap to copy.
type versionKey struct {
	core    [3]int64   // plain and wren
	pre     []wrenPart // wren pre-release; nil when absent
	epoch   int64      // heron and crane
	release [5]int64   // heron, padded with zeros
	suffix  int        // heron suffix rank
	sufNum  int64      // heron suffix number
	up, rev []craneRun // crane upstream and revision, split into runs
}

// craneRun is a run of non-digits followed by a run of digits (either may be empty).
type craneRun struct {
	text string
	num  int64
}

func craneRuns(s string) []craneRun {
	var runs []craneRun
	for s != "" {
		nd := nonDigitRun(s)
		s = s[len(nd):]
		dg := digitRun(s)
		s = s[len(dg):]
		runs = append(runs, craneRun{nd, runValue(dg)})
	}
	return runs
}

type wrenPart struct {
	numeric bool
	n       int64
	s       string
}

func (v Version) String() string { return v.Text }

// parseVersion parses text as a version of eco.
func parseVersion(eco, text string) (Version, bool) {
	v := Version{Eco: eco, Text: text, versionKey: &versionKey{}}
	if len(text) == 0 || len(text) > maxVersionLen {
		return v, false
	}
	var ok bool
	switch eco {
	case ecoPlain:
		v.core, ok = parseCore(text)
	case ecoWren:
		ok = parseWren(v.versionKey, text)
	case ecoHeron:
		ok = parseHeron(v.versionKey, text)
	case ecoCrane:
		ok = parseCrane(v.versionKey, text)
	}
	return v, ok
}

// parseNumber reads a number: decimal, at most 9 digits, no leading zero.
func parseNumber(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 9 || (len(s) > 1 && s[0] == '0') || !allDigits(s) {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func parseCore(s string) ([3]int64, bool) {
	var c [3]int64
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return c, false
	}
	for i, p := range parts {
		n, ok := parseNumber(p)
		if !ok {
			return c, false
		}
		c[i] = n
	}
	return c, true
}

// wrenIdentifiers splits dot-separated identifiers of [0-9A-Za-z-]+.
func wrenIdentifiers(s string) ([]string, bool) {
	ids := strings.Split(s, ".")
	for _, id := range ids {
		if id == "" {
			return nil, false
		}
		for i := 0; i < len(id); i++ {
			if !isAlnum(id[i]) && id[i] != '-' {
				return nil, false
			}
		}
	}
	return ids, true
}

func parseWren(v *versionKey, s string) bool {
	if i := strings.IndexByte(s, '+'); i >= 0 {
		if _, ok := wrenIdentifiers(s[i+1:]); !ok {
			return false
		}
		s = s[:i]
	}
	if i := strings.IndexByte(s, '-'); i >= 0 {
		ids, ok := wrenIdentifiers(s[i+1:])
		if !ok {
			return false
		}
		v.pre = make([]wrenPart, 0, len(ids))
		for _, id := range ids {
			if allDigits(id) {
				n, ok := parseNumber(id)
				if !ok {
					return false
				}
				v.pre = append(v.pre, wrenPart{numeric: true, n: n})
			} else {
				v.pre = append(v.pre, wrenPart{s: id})
			}
		}
		s = s[:i]
	}
	var ok bool
	v.core, ok = parseCore(s)
	return ok
}

// Heron suffix ranks: .dev < a < b < rc < none < .post.
const (
	heronDev = iota
	heronA
	heronB
	heronRC
	heronNone
	heronPost
)

func parseHeron(v *versionKey, s string) bool {
	if i := strings.IndexByte(s, '!'); i >= 0 {
		e, ok := parseNumber(s[:i])
		if !ok {
			return false
		}
		v.epoch, s = e, s[i+1:]
	}
	// Release: numbers separated by dots, ending where a suffix starts.
	n := 0
	for {
		j := 0
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		num, ok := parseNumber(s[:j])
		if !ok || n == 5 {
			return false
		}
		v.release[n] = num
		n++
		s = s[j:]
		if len(s) >= 2 && s[0] == '.' && s[1] >= '0' && s[1] <= '9' {
			s = s[1:]
			continue
		}
		break
	}
	v.suffix = heronNone
	if s == "" {
		return true
	}
	for _, sf := range []struct {
		prefix string
		rank   int
	}{{".post", heronPost}, {".dev", heronDev}, {"rc", heronRC}, {"a", heronA}, {"b", heronB}} {
		if strings.HasPrefix(s, sf.prefix) {
			num, ok := parseNumber(s[len(sf.prefix):])
			v.suffix, v.sufNum = sf.rank, num
			return ok
		}
	}
	return false
}

func craneChars(s string) bool {
	if s == "" {
		return false
	}
	run := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			run++
			if run > 9 {
				return false
			}
			continue
		}
		run = 0
		if !isAlnum(c) && c != '.' && c != '+' && c != '~' {
			return false
		}
	}
	return true
}

func parseCrane(v *versionKey, s string) bool {
	if i := strings.IndexByte(s, ':'); i >= 0 {
		e, ok := parseNumber(s[:i])
		if !ok {
			return false
		}
		v.epoch, s = e, s[i+1:]
	}
	up, rev := s, "0"
	if i := strings.IndexByte(s, '-'); i >= 0 {
		up, rev = s[:i], s[i+1:]
	}
	if !craneChars(up) || !craneChars(rev) || up[0] < '0' || up[0] > '9' {
		return false
	}
	v.up, v.rev = craneRuns(up), craneRuns(rev)
	return true
}

// cmp returns -1, 0 or 1 as v is older than, the same as, or newer than w (same ecosystem).
func (v Version) cmp(w Version) int {
	return v.versionKey.cmp(w.Eco, w.versionKey)
}

func (v *versionKey) cmp(eco string, w *versionKey) int {
	switch eco {
	case ecoWren:
		if c := cmpCore(v.core, w.core); c != 0 {
			return c
		}
		return cmpWrenPre(v.pre, w.pre)
	case ecoHeron:
		if c := cmpInt(v.epoch, w.epoch); c != 0 {
			return c
		}
		for i := 0; i < 5; i++ {
			if c := cmpInt(v.release[i], w.release[i]); c != 0 {
				return c
			}
		}
		if c := cmpInt(int64(v.suffix), int64(w.suffix)); c != 0 {
			return c
		}
		return cmpInt(v.sufNum, w.sufNum)
	case ecoCrane:
		if c := cmpInt(v.epoch, w.epoch); c != 0 {
			return c
		}
		if c := cmpCranePart(v.up, w.up); c != 0 {
			return c
		}
		return cmpCranePart(v.rev, w.rev)
	default:
		return cmpCore(v.core, w.core)
	}
}

func cmpInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func cmpCore(a, b [3]int64) int {
	for i := 0; i < 3; i++ {
		if c := cmpInt(a[i], b[i]); c != 0 {
			return c
		}
	}
	return 0
}

func cmpWrenPre(a, b []wrenPart) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	}
	for i := 0; i < len(a) && i < len(b); i++ {
		x, y := a[i], b[i]
		switch {
		case x.numeric && y.numeric:
			if c := cmpInt(x.n, y.n); c != 0 {
				return c
			}
		case x.numeric:
			return 1
		case y.numeric:
			return -1
		default:
			if c := strings.Compare(x.s, y.s); c != 0 {
				return c
			}
		}
	}
	return cmpInt(int64(len(a)), int64(len(b)))
}

// craneWeight orders a non-digit character: ~ < end of run < letters < . < +.
func craneWeight(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	switch c := s[i]; c {
	case '~':
		return -1
	case '.':
		return 256
	case '+':
		return 257
	default:
		return int(c)
	}
}

// cmpCranePart compares two parts run by run; a part that has ended reads as empty runs.
func cmpCranePart(a, b []craneRun) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y craneRun
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		for j := 0; j < len(x.text) || j < len(y.text); j++ {
			if c := cmpInt(int64(craneWeight(x.text, j)), int64(craneWeight(y.text, j))); c != 0 {
				return c
			}
		}
		if c := cmpInt(x.num, y.num); c != 0 {
			return c
		}
	}
	return 0
}

func nonDigitRun(s string) string {
	i := 0
	for i < len(s) && (s[i] < '0' || s[i] > '9') {
		i++
	}
	return s[:i]
}

func digitRun(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

func runValue(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64) // empty run is 0; runs have at most 9 digits
	return n
}

// Range is an advisory range; a nil bound is unbounded.
type Range struct {
	Introduced *Version
	Fixed      *Version
}

func (r *Range) contains(v Version) bool {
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
	return v.Text
}

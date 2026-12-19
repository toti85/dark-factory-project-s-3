package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
)

// Strict JSON object reading: unknown fields, missing fields and wrong types are all
// validation failures (§4).

var (
	idPattern      = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	packagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	intPattern     = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
)

const maxDay = math.MaxInt64 / 2

type invalid struct{ msg string }

func (e invalid) Error() string { return e.msg }

func failf(format string, args ...interface{}) { panic(invalid{fmt.Sprintf(format, args...)}) }

// catchInvalid converts a validation panic raised while reading into an error.
func catchInvalid(err *error) {
	if r := recover(); r != nil {
		if inv, ok := r.(invalid); ok {
			*err = inv
			return
		}
		panic(r)
	}
}

type object map[string]json.RawMessage

func asObject(raw json.RawMessage, what string) object {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		failf("%s must be an object", what)
	}
	var o object
	if err := json.Unmarshal(trimmed, &o); err != nil {
		failf("%s is not valid JSON", what)
	}
	return o
}

func (o object) only(what string, names ...string) {
	allowed := map[string]bool{}
	for _, n := range names {
		allowed[n] = true
	}
	for k := range o {
		if !allowed[k] {
			failf("%s has unknown field %q", what, k)
		}
	}
}

func (o object) has(name string) bool {
	_, ok := o[name]
	return ok
}

func (o object) raw(name string) json.RawMessage {
	r, ok := o[name]
	if !ok {
		failf("missing field %q", name)
	}
	return r
}

func isNull(r json.RawMessage) bool { return string(bytes.TrimSpace(r)) == "null" }

func toInt(r json.RawMessage, name string, lo, hi int64) int64 {
	s := string(bytes.TrimSpace(r))
	if !intPattern.MatchString(s) {
		failf("%q must be an integer", name)
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < lo || n > hi {
		failf("%q is out of range", name)
	}
	return n
}

func (o object) int(name string, lo, hi int64) int64 { return toInt(o.raw(name), name, lo, hi) }

func (o object) day() int64 { return o.int("day", 0, maxDay) }

func toString(r json.RawMessage, name string) string {
	t := bytes.TrimSpace(r)
	if len(t) == 0 || t[0] != '"' {
		failf("%q must be a string", name)
	}
	var s string
	if err := json.Unmarshal(t, &s); err != nil {
		failf("%q must be a string", name)
	}
	return s
}

func (o object) str(name string) string { return toString(o.raw(name), name) }

func (o object) nonEmpty(name string) string {
	s := o.str(name)
	if s == "" {
		failf("%q must not be empty", name)
	}
	return s
}

func (o object) id(name string) string {
	s := o.str(name)
	if !idPattern.MatchString(s) {
		failf("%q is not a valid id", name)
	}
	return s
}

func (o object) pkg(name string) string {
	s := o.str(name)
	if !packagePattern.MatchString(s) {
		failf("%q is not a valid package name", name)
	}
	return s
}

func (o object) version(name, eco string) Version {
	return toVersion(o.raw(name), name, eco)
}

func toVersion(r json.RawMessage, name, eco string) Version {
	v, ok := parseVersion(eco, toString(r, name))
	if !ok {
		failf("%q is not a valid %s version", name, eco)
	}
	return v
}

// toRange reads a range object of §3 whose bounds are versions of eco.
func toRange(raw json.RawMessage, eco string) Range {
	ro := asObject(raw, "range")
	ro.only("range", "introduced", "fixed")
	var r Range
	for _, bound := range []struct {
		name string
		dst  **Version
	}{{"introduced", &r.Introduced}, {"fixed", &r.Fixed}} {
		rv := ro.raw(bound.name)
		if !isNull(rv) {
			v := toVersion(rv, bound.name, eco)
			*bound.dst = &v
		}
	}
	if r.Introduced != nil && r.Fixed != nil && r.Introduced.cmp(*r.Fixed) >= 0 {
		failf("introduced must be older than fixed")
	}
	return r
}

// ecosystem reads the optional "ecosystem" field; a package without one is in plain.
func (o object) ecosystem() string {
	if !o.has("ecosystem") {
		return ecoPlain
	}
	e := o.str("ecosystem")
	if !validEcosystem(e) {
		failf("unknown ecosystem %q", e)
	}
	return e
}

// pkgOf reads an optional ecosystem and a package name.
func (o object) pkgOf() Pkg {
	return Pkg{Eco: o.ecosystem(), Name: o.pkg("package")}
}

func (o object) array(name string) []json.RawMessage {
	t := bytes.TrimSpace(o.raw(name))
	if len(t) == 0 || t[0] != '[' {
		failf("%q must be a list", name)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(t, &items); err != nil {
		failf("%q must be a list", name)
	}
	return items
}

// windows reads a non-empty list of distinct integers 0..6.
func (o object) windows(name string) []int64 {
	items := o.array(name)
	if len(items) == 0 {
		failf("%q must not be empty", name)
	}
	seen := map[int64]bool{}
	out := make([]int64, 0, len(items))
	for _, it := range items {
		w := toInt(it, name, 0, 6)
		if seen[w] {
			failf("%q repeats %d", name, w)
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// canonical re-encodes JSON with sorted keys so equal documents compare equal.
func canonical(raw []byte) (string, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return "", false
	}
	if dec.More() {
		return "", false
	}
	out, err := json.Marshal(v)
	if err != nil {
		return "", false
	}
	return string(out), true
}

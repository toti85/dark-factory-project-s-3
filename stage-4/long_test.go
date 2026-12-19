package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// TestLongQuarter plays a full-volume 180-day quarter in which every deployment rescans all
// of its 30 packages every day, and reports memory and timings. It is slow, so it runs only
// with LONG=1.
func TestLongQuarter(t *testing.T) {
	if os.Getenv("LONG") == "" {
		t.Skip("set LONG=1")
	}
	h := start(t, t.TempDir())
	teams, deps := "", ""
	for i := 0; i < 20; i++ {
		teams += fmt.Sprintf(`%s{"team_id":"t%02d","token":"team-%d"}`, comma(i), i, i)
	}
	for i := 0; i < 300; i++ {
		deps += fmt.Sprintf(`%s{"deployment_id":"d%03d","team_id":"t%02d","criticality":%d,"windows":[%d,%d]}`,
			comma(i), i, i%20, 1+i%5, i%7, (i+3)%7)
	}
	h.want(204)(h.do("POST", "/_test/reset", "", "", `{"teams":[`+teams+`],"deployments":[`+deps+`],"feed_token":"f","scanner_token":"s","ops_token":"o"}`))
	ecos := []string{"plain", "wren", "heron", "crane"}
	ver := func(e string, i int) string {
		switch e {
		case "heron":
			return fmt.Sprintf("1.%d", i)
		case "crane":
			return fmt.Sprintf("1:1.%d-1", i)
		}
		return fmt.Sprintf("1.%d.0", i)
	}
	for p := 0; p < 100; p++ {
		e := ecos[p%4]
		for v := 0; v < 30; v++ {
			req := ""
			if p%2 == 0 {
				for k := 1; k <= 10; k++ {
					req += fmt.Sprintf(`%s{"package":"pkg-%03d","range":{"introduced":%q,"fixed":null}}`, comma(k-1), (p+4*k)%100, ver(e, v/2))
				}
			}
			h.want(201)(h.post("f", "/releases", fmt.Sprintf(`{"ecosystem":%q,"package":"pkg-%03d","version":%q,"day":0,"requires":[%s]}`, e, p, ver(e, v), req)))
		}
	}
	for a := 0; a < 600; a++ {
		p, k := a%100, a/100
		e := ecos[p%4]
		h.want(201)(h.post("f", "/advisories", fmt.Sprintf(`{"advisory_id":"A%04d","ecosystem":%q,"package":"pkg-%03d","ranges":[{"introduced":null,"fixed":%q},{"introduced":%q,"fixed":%q}],"severity":%d,"likelihood":1,"day":1}`,
			a, e, p, ver(e, 5+4*k), ver(e, 26), ver(e, 28), (a*37)%101)))
	}
	scan := func(i, day int) string {
		body := fmt.Sprintf(`{"day":%d,"packages":[`, day)
		for j := 0; j < 30; j++ {
			p := (i + j*3 + day) % 100
			body += fmt.Sprintf(`%s{"ecosystem":%q,"package":"pkg-%03d","version":%q}`, comma(j), ecos[p%4], p, ver(ecos[p%4], (i+j+day)%6))
		}
		return body + "]}"
	}
	var worstScan, worstPlan time.Duration
	start := time.Now()
	last := 180
	if n, err := strconv.Atoi(os.Getenv("LONG_DAYS")); err == nil {
		last = n
	}
	var worstLate, worstKnown time.Duration
	for day := 2; day <= last; day++ {
		for i := 0; i < 300; i++ {
			st := time.Now()
			h.want(200)(h.post("s", fmt.Sprintf("/deployments/d%03d/scans", i), scan(i, day)))
			if el := time.Since(st); el > worstScan {
				worstScan = el
			}
			if day > 15 && (i*7+day)%12 == 0 { // about 8% of scans also report an earlier day late
				st := time.Now()
				h.want(200)(h.post("s", fmt.Sprintf("/deployments/d%03d/scans", i), scan(i+1, day-1-(i+day)%14)))
				if el := time.Since(st); el > worstLate {
					worstLate = el
				}
			}
		}
		st := time.Now()
		h.want(201)(h.post("o", "/plans", fmt.Sprintf(`{"day":%d,"slots":50}`, day)))
		if el := time.Since(st); el > worstPlan {
			worstPlan = el
		}
		if day > 10 && day%7 == 3 {
			st := time.Now()
			h.want(200)(h.do("GET", fmt.Sprintf("/summary?as_of=%d&known=%d", day-9, day-4), "o", "", ""))
			h.want(200)(h.do("GET", fmt.Sprintf("/exposures?as_of=%d&known=%d&limit=500", day-9, day-4), "o", "", ""))
			if el := time.Since(st); el > worstKnown {
				worstKnown = el
			}
		}
	}
	t.Logf("fill %v, worst scan %v, worst late scan %v, worst plan %v, worst known reads %v",
		time.Since(start), worstScan, worstLate, worstPlan, worstKnown)
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("heap in use after fill: %d MiB", ms.HeapInuse>>20)
	if f, err := os.Create("/tmp/heap.out"); err == nil {
		writeHeap(f)
		f.Close()
	}
	st := time.Now()
	code, doc := h.raw("GET", "/_test/export", "", "", "")
	t.Logf("export %d: %d MB in %v", code, len(doc)>>20, time.Since(st))
	doc = reserialise(t, doc) // as a client that parses the export and sends it back would
	st = time.Now()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	stopProfile := profileCPU("/tmp/import.cpu")
	code, body := h.raw("POST", "/_test/import", "", "", doc)
	stopProfile()
	runtime.ReadMemStats(&ms)
	t.Logf("import allocated %d MiB in %d collections", (ms.TotalAlloc-before.TotalAlloc)>>20, ms.NumGC-before.NumGC)
	t.Logf("import %d in %v %s", code, time.Since(st), body)
	runtime.GC()
	runtime.ReadMemStats(&ms)
	t.Logf("heap in use after import: %d MiB", ms.HeapInuse>>20)
	st = time.Now()
	h2 := h.restart()
	t.Logf("restart in %v", time.Since(st))
	st = time.Now()
	h2.want(200)(h2.do("GET", fmt.Sprintf("/summary?as_of=%d", last/2), "o", "", ""))
	t.Logf("summary as_of %d in %v", last/2, time.Since(st))
}

func comma(i int) string {
	if i == 0 {
		return ""
	}
	return ","
}

package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"sort"
	"testing"
)

// fleet4 is the small fleet with libz 1.0.0 to 1.3.0 released and A1 covering below 1.2.0.
func fleet4(t *testing.T) *harness {
	h := newFleet(t)
	for _, v := range []string{"1.0.0", "1.1.0", "1.2.0", "1.3.0"} {
		h.want(201)(h.post("tok-feed", "/releases", fmt.Sprintf(`{"package":"libz","version":%q,"day":0}`, v)))
	}
	h.want(201)(h.post("tok-feed", "/advisories", `{"advisory_id":"A1","package":"libz",
	  "ranges":[{"introduced":null,"fixed":"1.2.0"}],"severity":75,"likelihood":1,"day":0}`))
	return h
}

func scanBody(day int, version string) string {
	return fmt.Sprintf(`{"day":%d,"packages":[{"package":"libz","version":%q}]}`, day, version)
}

func firstExposure(t *testing.T, h *harness, query string) map[string]interface{} {
	t.Helper()
	list := h.want(200)(h.do("GET", "/exposures"+query, "tok-ops", "", ""))["exposures"].([]interface{})
	if len(list) == 0 {
		return nil
	}
	return list[0].(map[string]interface{})
}

func TestAmendmentsAndWithdrawals(t *testing.T) {
	h := fleet4(t)
	h.want(200)(h.post("tok-scan", "/deployments/d1/scans", scanBody(1, "1.2.0")))
	if firstExposure(t, h, "") != nil {
		t.Fatal("1.2.0 is outside A1")
	}
	// The amendment covers 1.2.0 from day 3: the exposure opens on day 3.
	out := h.want(200)(h.post("tok-feed", "/advisories/A1/amendments", `{"day":3,"ranges":[{"introduced":null,"fixed":"1.3.0"}],"severity":95}`))
	adv := out["advisory"].(map[string]interface{})
	if adv["amended_day"].(float64) != 3 || adv["severity"].(float64) != 95 || adv["withdrawn_day"] != nil {
		t.Fatalf("amended advisory %v", adv)
	}
	e := firstExposure(t, h, "")
	if e["opened_day"].(float64) != 3 || e["fix_by"].(float64) != 10 {
		t.Fatalf("exposure after amendment %v", e)
	}
	// fix_by follows the severity on the day read: 75 before the amendment.
	h.want(200)(h.post("tok-scan", "/deployments/d2/scans", scanBody(3, "1.0.0")))
	for _, x := range h.want(200)(h.do("GET", "/exposures?as_of=2", "tok-ops", "", ""))["exposures"].([]interface{}) {
		t.Fatalf("nothing was open on day 2: %v", x)
	}
	for _, b := range []string{`{"day":4}`, `{"day":4,"severity":101}`, `{"day":4,"ranges":[]}`, `{"day":4,"severity":5,"x":1}`} {
		if code, _ := h.post("tok-feed", "/advisories/A1/amendments", b); code != 422 {
			t.Errorf("amendment %s accepted", b)
		}
	}
	out = h.want(200)(h.post("tok-feed", "/advisories/A1/withdrawal", `{"day":5}`))
	if out["advisory"].(map[string]interface{})["withdrawn_day"].(float64) != 5 {
		t.Fatalf("withdrawn %v", out)
	}
	if firstExposure(t, h, "") != nil {
		t.Fatal("a withdrawn advisory exposes nothing")
	}
	if e := firstExposure(t, h, "?as_of=4"); e == nil || e["fix_by"].(float64) != 10 {
		t.Fatalf("day 4 kept its exposure: %v", e)
	}
	for _, p := range []string{"/advisories/A1/amendments", "/advisories/A1/withdrawal", "/advisories/A1/exploited"} {
		body := `{"day":6}`
		if p == "/advisories/A1/amendments" {
			body = `{"day":6,"severity":10}`
		}
		if code, out := h.post("tok-feed", p, body); code != 409 || errCode(out) != "withdrawn" {
			t.Errorf("%s on a withdrawn advisory: %d %v", p, code, out)
		}
	}
}

func TestExploitedSince(t *testing.T) {
	h := fleet4(t)
	h.want(201)(h.post("tok-feed", "/advisories", `{"advisory_id":"A2","package":"libz","ranges":[{"introduced":null,"fixed":null}],"severity":50,"likelihood":1,"day":5}`))
	h.want(200)(h.post("tok-scan", "/deployments/d1/scans", scanBody(6, "1.0.0")))
	if code, out := h.post("tok-feed", "/advisories/A2/exploited", `{"day":9,"since":4}`); code != 409 || errCode(out) != "before_publication" {
		t.Fatalf("since before publication: %d %v", code, out)
	}
	for _, b := range []string{`{"day":9,"since":10}`, `{"day":9,"since":-1}`, `{"day":9,"since":"7"}`} {
		if code, _ := h.post("tok-feed", "/advisories/A2/exploited", b); code != 422 {
			t.Errorf("%s accepted", b)
		}
	}
	h.want(200)(h.post("tok-ops", "/deployments/d2/changes", `{"day":8,"criticality":2}`))
	h.want(200)(h.do("GET", "/summary?as_of=7", "tok-ops", "", "")) // memoised before the flag
	out := h.want(200)(h.post("tok-feed", "/advisories/A2/exploited", `{"day":9,"since":7}`))
	if out["advisory"].(map[string]interface{})["exploited_day"].(float64) != 7 {
		t.Fatalf("exploited_day %v", out)
	}
	if s := h.want(200)(h.do("GET", "/summary?as_of=7", "tok-ops", "", "")); s["exploited_open"].(float64) != 1 {
		t.Fatalf("day 7 is exploited now: %v", s)
	}
	if s := h.want(200)(h.do("GET", "/summary?as_of=7&known=8", "tok-ops", "", "")); s["exploited_open"].(float64) != 0 {
		t.Fatalf("on day 8 the flag was not known: %v", s)
	}
}

func TestLateScans(t *testing.T) {
	h := fleet4(t)
	h.want(200)(h.post("tok-scan", "/deployments/d1/scans", scanBody(2, "1.2.0")))
	h.want(200)(h.post("tok-scan", "/deployments/d1/scans", scanBody(20, "1.2.0")))
	// A late scan says d1 ran 1.0.0 from day 10 to day 20.
	out := h.want(200)(h.post("tok-scan", "/deployments/d1/scans", scanBody(10, "1.0.0")))
	d := out["deployment"].(map[string]interface{})
	if d["last_scan_day"].(float64) != 20 || d["packages"].([]interface{})[0].(map[string]interface{})["version"] != "1.2.0" {
		t.Fatalf("a late scan changes what runs only until the later scan: %v", d)
	}
	if firstExposure(t, h, "") != nil {
		t.Fatal("nothing open now")
	}
	e := firstExposure(t, h, "?as_of=15")
	if e == nil || e["opened_day"].(float64) != 10 || e["version"] != "1.0.0" {
		t.Fatalf("day 15 as known now: %v", e)
	}
	if firstExposure(t, h, "?as_of=15&known=19") != nil {
		t.Fatal("at the end of day 19 the late scan was not known")
	}
	if firstExposure(t, h, "?as_of=15&known=20") == nil {
		t.Fatal("the late scan was accepted on day 20: known then")
	}
	if d := h.want(200)(h.do("GET", "/deployments/d1?as_of=12", "tok-ops", "", ""))["deployment"].(map[string]interface{}); d["last_scan_day"].(float64) != 10 {
		t.Fatalf("deployment on day 12: %v", d)
	}
	if code, out := h.post("tok-scan", "/deployments/d1/scans", scanBody(5, "1.0.0")); code != 409 || errCode(out) != "stale_time" {
		t.Fatalf("15 days late: %d %v", code, out)
	}
	h.want(200)(h.post("tok-scan", "/deployments/d1/scans", scanBody(6, "1.1.0")))
	for _, q := range []string{"/summary?known=20", "/summary?as_of=10&known=9", "/summary?as_of=10&known=21", "/exposures?as_of=10&known=x"} {
		if code, _ := h.do("GET", q, "tok-ops", "", ""); code != 422 {
			t.Errorf("%s: %d", q, code)
		}
	}
}

func TestAcceptances(t *testing.T) {
	h := fleet4(t)
	h.want(200)(h.post("tok-scan", "/deployments/d1/scans", scanBody(0, "1.0.0")))
	if code, out := h.post("tok-t2", "/acceptances", `{"deployment_id":"d1","advisory_id":"A1","until":40,"day":31}`); code != 404 || errCode(out) != "not_found" {
		t.Fatalf("other team's deployment: %d %v", code, out)
	}
	if code, out := h.post("tok-t1", "/acceptances", `{"deployment_id":"d1","advisory_id":"A9","until":40,"day":31}`); code != 409 || errCode(out) != "not_exposed" {
		t.Fatalf("unknown advisory: %d %v", code, out)
	}
	if code, _ := h.post("tok-t1", "/acceptances", `{"deployment_id":"d1","advisory_id":"A1","until":30,"day":31}`); code != 422 {
		t.Fatal("until before day accepted")
	}
	out := h.want(201)(h.post("tok-t1", "/acceptances", `{"deployment_id":"d1","advisory_id":"A1","until":40,"day":31}`))
	if a := out["acceptance"].(map[string]interface{}); a["from"].(float64) != 31 || a["until"].(float64) != 40 {
		t.Fatalf("acceptance %v", out)
	}
	e := firstExposure(t, h, "")
	if e["overdue"] != false || e["accepted_until"].(float64) != 40 {
		t.Fatalf("accepted exposure %v", e)
	}
	if s := h.want(200)(h.do("GET", "/summary", "tok-ops", "", "")); s["risk"].(float64) != 0 || s["overdue"].(float64) != 0 {
		t.Fatalf("an accepted exposure weighs nothing: %v", s)
	}
	h.want(200)(h.post("tok-ops", "/deployments/d1/changes", `{"day":41,"criticality":3}`))
	if e := firstExposure(t, h, ""); e["overdue"] != true || e["accepted_until"] != nil {
		t.Fatalf("after the acceptance: %v", e)
	}
	if e := firstExposure(t, h, "?as_of=35"); e["accepted_until"].(float64) != 40 {
		t.Fatalf("on day 35: %v", e)
	}
	// Rule 4 does not count an accepted exposure: a plan on a day it is accepted is empty.
	h.want(201)(h.post("tok-t1", "/acceptances", `{"deployment_id":"d1","advisory_id":"A1","until":50,"day":42}`))
	if out := h.want(201)(h.post("tok-ops", "/plans", `{"day":42,"slots":5}`)); len(out["plan"].(map[string]interface{})["upgrades"].([]interface{})) != 0 {
		t.Fatalf("plan for an accepted exposure: %v", out)
	}
}

// ---- oracles over random quarters with late scans, amendments and withdrawals

type quarterOp struct {
	path, token, body string
}

func randomQuarter(rng *rand.Rand) []quarterOp {
	var ops []quarterOp
	key := func(i int) string { return fmt.Sprintf("1.%d.0", i) }
	for i := 0; i < 6; i++ {
		ops = append(ops, quarterOp{"/releases", "tok-feed", fmt.Sprintf(`{"package":"libz","version":%q,"day":0}`, key(i))})
	}
	advs := 0
	for day := 0; day <= 40; day++ {
		for n := rng.Intn(4); n > 0; n-- {
			switch r := rng.Intn(10); {
			case r < 5:
				dep := []string{"d1", "d2"}[rng.Intn(2)]
				d := day
				if day > 0 && rng.Intn(3) == 0 {
					d = day - rng.Intn(16) // sometimes too late: a 409
					if d < 0 {
						d = 0
					}
				}
				ops = append(ops, quarterOp{"/deployments/" + dep + "/scans", "tok-scan", scanBody(d, key(rng.Intn(6)))})
			case r < 7 || advs == 0:
				lo, hi := rng.Intn(5), 1+rng.Intn(5)
				if lo >= hi {
					lo = 0
				}
				ops = append(ops, quarterOp{"/advisories", "tok-feed", fmt.Sprintf(`{"advisory_id":"A%d","package":"libz","ranges":[{"introduced":%q,"fixed":%q}],"severity":%d,"likelihood":1,"day":%d}`,
					advs, key(lo), key(hi), rng.Intn(101), day)})
				advs++
			case r < 9:
				lo, hi := rng.Intn(5), 1+rng.Intn(5)
				if lo >= hi {
					lo = 0
				}
				ops = append(ops, quarterOp{fmt.Sprintf("/advisories/A%d/amendments", rng.Intn(advs)), "tok-feed",
					fmt.Sprintf(`{"day":%d,"ranges":[{"introduced":%q,"fixed":%q}],"severity":%d}`, day, key(lo), key(hi), rng.Intn(101))})
			default:
				ops = append(ops, quarterOp{fmt.Sprintf("/advisories/A%d/withdrawal", rng.Intn(advs)), "tok-feed", fmt.Sprintf(`{"day":%d}`, day)})
			}
		}
	}
	return ops
}

// historyOf is a deployment's state at the end of each day and its open exposures now,
// in comparable form.
func historyOf(s *State, d *Deployment, highest int64) string {
	type entry struct {
		Day      int64
		Run      string
		LastScan interface{}
		Open     [][2]int64
	}
	var out []entry
	for day := int64(0); day <= highest; day++ {
		e := d.at(day)
		e.Day = day
		var run string
		for _, r := range e.Run {
			run += r.Pkg.Name + "@" + r.V.Text + " "
		}
		var last interface{}
		if e.LastScan != nil {
			last = *e.LastScan
		}
		var open [][2]int64
		for _, o := range e.Open {
			open = append(open, [2]int64{int64(o.adv), o.opened})
		}
		sort.Slice(open, func(i, j int) bool { return open[i][0] < open[j][0] })
		out = append(out, entry{e.Day, run, last, open})
	}
	var now [][2]int64
	for adv, opened := range s.exposures[d.ID] {
		now = append(now, [2]int64{int64(adv), opened})
	}
	sort.Slice(now, func(i, j int) bool { return now[i][0] < now[j][0] })
	b, _ := json.Marshal(struct {
		H []entry
		N [][2]int64
	}{out, now})
	return string(b)
}

func playQuarter(t *testing.T, ops []quarterOp) *harness {
	h := newFleet(t)
	for _, op := range ops {
		h.post(op.token, op.path, op.body)
	}
	h.srv.state.settle()
	return h
}

func TestRecomputeAgreesWithIncremental(t *testing.T) {
	rng := rand.New(rand.NewSource(4))
	for trial := 0; trial < 150; trial++ {
		h := playQuarter(t, randomQuarter(rng))
		s := h.srv.state
		for _, id := range s.depOrder {
			d := s.deps[id]
			before := historyOf(s, d, s.highestDay)
			s.recompute(d, 0)
			if after := historyOf(s, d, s.highestDay); after != before {
				t.Fatalf("trial %d %s:\nincremental %s\nrecomputed  %s", trial, id, before, after)
			}
		}
	}
}

// TestKnownMatchesTruncatedReplay: reading day D as known at the end of day K must equal
// reading it from a service that received only the requests accepted before the first
// request dated after K.
func TestKnownMatchesTruncatedReplay(t *testing.T) {
	rng := rand.New(rand.NewSource(8))
	for trial := 0; trial < 25; trial++ {
		ops := randomQuarter(rng)
		h := playQuarter(t, ops)
		s := h.srv.state
		for k := 0; k <= int(s.highestDay); k += 1 + rng.Intn(5) {
			bound := s.knownBound(int64(k))
			var prefix []quarterOp
			seen := int64(0)
			for _, op := range ops {
				// ops are posted in order; each logged one takes the next seq (all are logged:
				// fresh keys, valid bodies or state refusals)
				seen++
				if seen >= bound {
					break
				}
				prefix = append(prefix, op)
			}
			truncated := playQuarter(t, prefix)
			for d := 0; d <= k && int64(d) <= truncated.srv.state.highestDay; d += 1 + rng.Intn(4) {
				q := fmt.Sprintf("?as_of=%d&known=%d", d, k)
				if int64(k) == s.highestDay {
					q = fmt.Sprintf("?as_of=%d", d)
				}
				got := h.want(200)(h.do("GET", "/exposures"+q+"&limit=500", "tok-ops", "", ""))
				want := truncated.want(200)(truncated.do("GET", fmt.Sprintf("/exposures?as_of=%d&limit=500", d), "tok-ops", "", ""))
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("trial %d as_of %d known %d:\n got %v\nwant %v", trial, d, k, got, want)
				}
				gs := h.want(200)(h.do("GET", "/summary"+q, "tok-ops", "", ""))
				ws := truncated.want(200)(truncated.do("GET", fmt.Sprintf("/summary?as_of=%d", d), "tok-ops", "", ""))
				if !reflect.DeepEqual(gs, ws) {
					t.Fatalf("trial %d summary as_of %d known %d:\n got %v\nwant %v", trial, d, k, gs, ws)
				}
			}
		}
	}
}

// testdata/stage3-export.json was exported by the stage-3 service (e3b52ca) after the
// requests repeated below.
func TestImportStage3Export(t *testing.T) {
	doc, err := os.ReadFile("testdata/stage3-export.json")
	if err != nil {
		t.Fatal(err)
	}
	h := start(t, t.TempDir())
	if code, body := h.raw("POST", "/_test/import", "", "", reserialise(t, string(doc))); code != 204 {
		t.Fatalf("import: %d %s", code, body)
	}
	repeats := []struct{ path, token, key, body, want string }{
		{"/advisories", "tok-feed", "a1", `{"advisory_id":"A1","ecosystem":"wren","package":"libz","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":75,"likelihood":100,"day":0}`,
			`{"advisory":{"advisory_id":"A1","ecosystem":"wren","exploited_day":null,"likelihood":100,"package":"libz","published_day":0,"ranges":[{"fixed":"2.0.0","introduced":null}],"severity":75}}`},
		{"/advisories/A1/exploited", "tok-feed", "e1", `{"day":3}`,
			`{"advisory":{"advisory_id":"A1","ecosystem":"wren","exploited_day":3,"likelihood":100,"package":"libz","published_day":0,"ranges":[{"fixed":"2.0.0","introduced":null}],"severity":75}}`},
		{"/plans", "tok-ops", "p3", `{"day":3,"slots":2}`, `{"plan":{"day":3,"slots":2,"upgrades":[]}}`},
		{"/releases", "tok-feed", "st", `{"ecosystem":"wren","package":"libz","version":"3.0.0","day":1}`,
			`{"error":{"code":"stale_time","message":"day is before the highest accepted day"}}`},
		{"/deployments/d2/scans", "tok-scan", "s3", `{"day":5,"packages":[{"ecosystem":"wren","package":"libz","version":"2.0.0"}]}`,
			`{"deployment":{"criticality":2,"deployment_id":"d2","last_scan_day":5,"packages":[{"ecosystem":"wren","package":"libz","version":"2.0.0"}],"team_id":"t2","windows":[0]}}`},
	}
	for _, r := range repeats {
		if code, got := h.raw("POST", r.path, r.token, r.key, r.body); got != r.want {
			t.Errorf("%s repeat: %d\n got %s\nwant %s", r.path, code, got, r.want)
		}
	}
	// What was known when was not recorded before the import: no late scan or known earlier.
	if code, out := h.post("tok-scan", "/deployments/d1/scans", `{"day":4,"packages":[]}`); code != 409 || errCode(out) != "stale_time" {
		t.Fatalf("scan dated before the document's end: %d %v", code, out)
	}
	if code, _ := h.do("GET", "/summary?as_of=3&known=4", "tok-ops", "", ""); code != 422 {
		t.Fatal("known before the document's end accepted")
	}
	h.want(200)(h.do("GET", "/summary?as_of=3&known=5", "tok-ops", "", ""))
	if e := firstExposure(t, h, "?as_of=2"); e == nil || e["opened_day"].(float64) != 1 {
		t.Fatalf("the stage-3 past stays readable: %v", e)
	}
	// The quarter continues in stage 4.
	h.want(200)(h.post("tok-feed", "/advisories/A1/amendments", `{"day":6,"severity":95}`))
	h.want(200)(h.post("tok-scan", "/deployments/d1/scans", `{"day":5,"packages":[]}`))
	_, exported := h.raw("GET", "/_test/export", "", "", "")
	other := start(t, t.TempDir())
	if code, _ := other.raw("POST", "/_test/import", "", "", exported); code != 204 {
		t.Fatal("stage-4 export of an imported stage-3 quarter does not import")
	}
	if code, got := other.raw("POST", "/plans", "tok-ops", "p3", `{"day":3,"slots":2}`); code != 201 || got != repeats[2].want {
		t.Fatalf("stage-3 plan response lost on re-import: %s", got)
	}
}

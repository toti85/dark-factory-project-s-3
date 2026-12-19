package main

import (
	"bytes"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
)

func (h *harness) raw(method, path, token, key, body string) (int, string) {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// testdata/stage2-export.json was exported by the stage-2 service after the requests below.
func TestImportStage2Export(t *testing.T) {
	doc, err := os.ReadFile("testdata/stage2-export.json")
	if err != nil {
		t.Fatal(err)
	}
	h := start(t, t.TempDir())
	if code, body := h.raw("POST", "/_test/import", "", "", string(doc)); code != 204 {
		t.Fatalf("import: %d %s", code, body)
	}
	repeats := []struct{ path, token, key, body, want string }{
		{"/releases", "tok-feed", "r1", `{"ecosystem":"heron","package":"libz","version":"1.0","day":0}`,
			`{"release":{"day":0,"ecosystem":"heron","package":"libz","version":"1.0"}}`},
		{"/yanks", "tok-feed", "y1", `{"ecosystem":"heron","package":"libz","version":"2","day":0}`,
			`{"yank":{"day":0,"ecosystem":"heron","package":"libz","version":"2.0"}}`},
		{"/freezes", "tok-t2", "f1", `{"deployment_id":"d2","from":0,"until":0,"day":0}`,
			`{"freeze":{"day":0,"deployment_id":"d2","from":0,"until":0}}`},
		{"/plans", "tok-ops", "p0", `{"day":0,"slots":3}`,
			`{"plan":{"day":0,"slots":3,"upgrades":[{"deployment_id":"d1","ecosystem":"heron","package":"libz","version":"2.1"}]}}`},
		{"/releases", "tok-feed", "st2", `{"package":"libq","version":"1.2.0","day":3}`,
			`{"error":{"code":"stale_time","message":"day is before the highest accepted day"}}`},
	}
	for _, r := range repeats {
		if code, got := h.raw("POST", r.path, r.token, r.key, r.body); got != r.want {
			t.Errorf("%s repeat: %d\n got %s\nwant %s", r.path, code, got, r.want)
		}
	}
	// The past before the import is not recorded: as_of starts at the document's highest day.
	if code, _ := h.raw("GET", "/summary?as_of=3", "tok-ops", "", ""); code != 422 {
		t.Fatal("as_of before the imported highest day accepted")
	}
	h.want(200)(h.do("GET", "/summary?as_of=4", "tok-ops", "", ""))
	// The quarter continues: a stage-3 release shows requires.
	out := h.want(201)(h.post("tok-feed", "/releases", `{"ecosystem":"heron","package":"app","version":"1.0","day":5,
	  "requires":[{"package":"libz","range":{"introduced":"1.0","fixed":null}}]}`))
	if reqs := out["release"].(map[string]interface{})["requires"].([]interface{}); len(reqs) != 1 {
		t.Fatalf("requires %v", out)
	}
	_, exported := h.raw("GET", "/_test/export", "", "", "")
	other := start(t, t.TempDir())
	if code, _ := other.raw("POST", "/_test/import", "", "", exported); code != 204 {
		t.Fatal("stage-3 export of an imported quarter does not import")
	}
	if code, got := other.raw("POST", "/plans", "tok-ops", "p0", `{"day":0,"slots":3}`); code != 201 || got != repeats[3].want {
		t.Fatalf("stage-2 plan response lost on re-import: %s", got)
	}
}

func TestReleaseRequiresValidation(t *testing.T) {
	h := newFleet(t)
	out := h.want(201)(h.post("tok-feed", "/releases", `{"package":"libz","version":"1.0.0","day":0}`))
	if reqs, ok := out["release"].(map[string]interface{})["requires"].([]interface{}); !ok || len(reqs) != 0 {
		t.Fatalf("a release without requires shows []: %v", out)
	}
	for _, b := range []string{
		`{"package":"app","version":"1.0.0","day":0,"requires":[{"package":"app","range":{"introduced":null,"fixed":null}}]}`,
		`{"package":"app","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":null,"fixed":null}},{"package":"libz","range":{"introduced":null,"fixed":null}}]}`,
		`{"package":"app","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"1.0","fixed":null}}]}`,
		`{"package":"app","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"2.0.0","fixed":"1.0.0"}}]}`,
		`{"package":"app","version":"1.0.0","day":0,"requires":[{"package":"libz"}]}`,
		`{"package":"app","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":null,"fixed":null},"x":1}]}`,
		`{"package":"app","version":"1.0.0","day":0,"requires":{}}`,
	} {
		if code, _ := h.post("tok-feed", "/releases", b); code != 422 {
			t.Errorf("accepted %s", b)
		}
	}
	var many []string
	for i := 0; i < 11; i++ {
		many = append(many, fmt.Sprintf(`{"package":"p%d","range":{"introduced":null,"fixed":null}}`, i))
	}
	body := `{"package":"app","version":"1.0.0","day":0,"requires":[` + joinComma(many) + `]}`
	if code, _ := h.post("tok-feed", "/releases", body); code != 422 {
		t.Error("11 requirements accepted")
	}
}

func joinComma(xs []string) string {
	out := ""
	for i, x := range xs {
		if i > 0 {
			out += ","
		}
		out += x
	}
	return out
}

func TestVia(t *testing.T) {
	h := newFleet(t)
	rel := func(pkg, ver, requires string) {
		h.want(201)(h.post("tok-feed", "/releases", fmt.Sprintf(`{"ecosystem":"wren","package":%q,"version":%q,"day":0,"requires":[%s]}`, pkg, ver, requires)))
	}
	any := `{"introduced":null,"fixed":null}`
	rel("libz", "1.0.0", "")
	rel("core", "1.0.0", `{"package":"libz","range":`+any+`}`)
	rel("api", "1.0.0", `{"package":"core","range":`+any+`}`)
	rel("worker", "1.0.0", `{"package":"libz","range":`+any+`},{"package":"ghost","range":`+any+`}`)
	rel("cli", "1.0.0", "")
	h.want(201)(h.post("tok-feed", "/advisories", `{"advisory_id":"A1","ecosystem":"wren","package":"libz","ranges":[{"introduced":null,"fixed":null}],"severity":50,"likelihood":1,"day":0}`))
	h.want(201)(h.post("tok-feed", "/advisories", `{"advisory_id":"A2","ecosystem":"wren","package":"cli","ranges":[{"introduced":null,"fixed":null}],"severity":50,"likelihood":1,"day":0}`))
	scan := `{"day":0,"packages":[`
	for i, p := range []string{"libz", "core", "api", "worker", "cli"} {
		if i > 0 {
			scan += ","
		}
		scan += fmt.Sprintf(`{"ecosystem":"wren","package":%q,"version":"1.0.0"}`, p)
	}
	h.want(200)(h.post("tok-scan", "/deployments/d1/scans", scan+"]}"))
	list := exposures(h, "tok-ops")
	want := map[string]string{"A1": "[api worker]", "A2": "[cli]"}
	for _, x := range list {
		e := x.(map[string]interface{})
		if got := fmt.Sprint(e["via"]); got != want[e["advisory_id"].(string)] {
			t.Errorf("%s via %s, want %s", e["advisory_id"], got, want[e["advisory_id"].(string)])
		}
	}
}

func TestAsOf(t *testing.T) {
	h := newFleet(t)
	h.libz() // day 0: d1 runs libz 1.0.0, exposed to A1
	h.want(200)(h.post("tok-ops", "/deployments/d1/changes", `{"day":2,"criticality":5}`))
	h.want(200)(h.post("tok-scan", "/deployments/d1/scans", `{"day":3,"packages":[{"package":"libz","version":"1.2.0"}]}`))
	h.want(200)(h.post("tok-scan", "/deployments/d1/scans", `{"day":5,"packages":[{"package":"libz","version":"1.0.0"}]}`))
	h.want(200)(h.post("tok-feed", "/advisories/A1/exploited", `{"day":6}`))

	get := func(path string) map[string]interface{} { return h.want(200)(h.do("GET", path, "tok-ops", "", "")) }
	if s := get("/summary?as_of=1"); s["risk"].(float64) != 3*75 || s["day"].(float64) != 1 {
		t.Fatalf("day 1 summary %v", s)
	}
	if s := get("/summary?as_of=2"); s["risk"].(float64) != 5*75 {
		t.Fatalf("day 2 summary %v", s)
	}
	if s := get("/summary?as_of=4"); s["open_exposures"].(float64) != 0 {
		t.Fatalf("day 4 summary %v", s)
	}
	e := get("/exposures?as_of=5")["exposures"].([]interface{})[0].(map[string]interface{})
	if e["opened_day"].(float64) != 5 || e["exploited"] != false {
		t.Fatalf("day 5 exposure %v", e)
	}
	e = get("/exposures?as_of=6")["exposures"].([]interface{})[0].(map[string]interface{})
	if e["exploited"] != true {
		t.Fatalf("day 6 exposure %v", e)
	}
	if e := get("/exposures?as_of=0")["exposures"].([]interface{})[0].(map[string]interface{}); e["opened_day"].(float64) != 0 || e["fix_by"].(float64) != 30 {
		t.Fatalf("day 0 exposure %v", e)
	}
	d := get("/deployments/d1?as_of=2")["deployment"].(map[string]interface{})
	if d["criticality"].(float64) != 5 || d["last_scan_day"].(float64) != 0 {
		t.Fatalf("day 2 deployment %v", d)
	}
	d = get("/deployments/d1?as_of=3")["deployment"].(map[string]interface{})
	if d["packages"].([]interface{})[0].(map[string]interface{})["version"] != "1.2.0" {
		t.Fatalf("day 3 deployment %v", d)
	}
	if d := get("/deployments/d2?as_of=0")["deployment"].(map[string]interface{}); d["last_scan_day"] != nil {
		t.Fatalf("unscanned deployment %v", d)
	}
	for _, q := range []string{"/summary?as_of=7", "/summary?as_of=-1", "/summary?as_of=x", "/exposures?as_of=1.0",
		"/deployments/d1?as_of=", "/exposures?limit=0&as_of=x"} {
		if code, _ := h.do("GET", q, "tok-ops", "", ""); code != 422 {
			t.Errorf("%s: %d", q, code)
		}
	}
	// as_of survives a restart and an export/import round trip.
	h2 := h.restart()
	if s := h2.want(200)(h2.do("GET", "/summary?as_of=2", "tok-ops", "", "")); s["risk"].(float64) != 5*75 {
		t.Fatalf("history lost on restart: %v", s)
	}
}

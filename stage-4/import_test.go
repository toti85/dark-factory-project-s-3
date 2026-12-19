package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"testing"
)

// testdata/stage1-export.json was exported by the stage-1 service after the requests
// replayed below; the expected bodies are the ones it sent.
func TestImportStage1Export(t *testing.T) {
	doc, err := os.ReadFile("testdata/stage1-export.json")
	if err != nil {
		t.Fatal(err)
	}
	h := start(t, t.TempDir())
	if code, out := h.do("POST", "/_test/import", "", "", string(doc)); code != 204 {
		t.Fatalf("import: %d %v", code, out)
	}
	repeats := []struct{ path, token, key, body, want string }{
		{"/releases", "feed-2", "r1", `{"package":"libz","version":"1.0.0","day":0}`,
			`{"release":{"day":0,"package":"libz","version":"1.0.0"}}`},
		{"/advisories", "feed-2", "a1", `{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":75,"likelihood":100,"day":0}`,
			`{"advisory":{"advisory_id":"A1","exploited_day":null,"likelihood":100,"package":"libz","published_day":0,"ranges":[{"fixed":"1.2.0","introduced":"1.0.0"}],"severity":75}}`},
		{"/deployments/d1/scans", "tok-scan", "s1", `{"day":0,"packages":[{"package":"libz","version":"1.0.0"}]}`,
			`{"deployment":{"criticality":3,"deployment_id":"d1","last_scan_day":0,"packages":[{"package":"libz","version":"1.0.0"}],"team_id":"t1","windows":[0,3]}}`},
		{"/plans", "tok-ops", "p0", `{"day":0,"slots":5}`,
			`{"plan":{"day":0,"slots":5,"upgrades":[{"deployment_id":"d1","package":"libz","version":"1.2.0"},{"deployment_id":"d2","package":"libz","version":"1.2.0"}]}}`},
		{"/advisories/A1/exploited", "feed-2", "e1", `{"day":2}`,
			`{"advisory":{"advisory_id":"A1","exploited_day":2,"likelihood":100,"package":"libz","published_day":0,"ranges":[{"fixed":"1.2.0","introduced":"1.0.0"}],"severity":75}}`},
	}
	for _, r := range repeats {
		req := httptest.NewRequest("POST", r.path, bytes.NewBufferString(r.body))
		req.Header.Set("Authorization", "Bearer "+r.token)
		req.Header.Set("Idempotency-Key", r.key)
		rec := httptest.NewRecorder()
		h.srv.ServeHTTP(rec, req)
		if got := rec.Body.String(); got != r.want {
			t.Errorf("%s repeat:\n got %s\nwant %s", r.path, got, r.want)
		}
	}
	if code, _ := h.do("GET", "/exposures", "tok-feed", "", ""); code != 401 {
		t.Fatal("the replaced feed token came back")
	}
	if code, out := h.post("tok-scan", "/deployments/d1/scans", `{"day":1,"packages":[]}`); code != 409 || errCode(out) != "stale_time" {
		t.Fatalf("highest day not carried over: %d %v", code, out)
	}
	list := exposures(h, "tok-ops")
	if len(list) != 2 || list[0].(map[string]interface{})["ecosystem"] != "plain" || list[0].(map[string]interface{})["exploited"] != true {
		t.Fatalf("exposures after import %v", list)
	}
	// The quarter continues in stage 2, and a stage-2 export of it imports again.
	h.want(201)(h.post("feed-2", "/releases", `{"ecosystem":"wren","package":"libz","version":"1.0.0-rc.1","day":3}`))
	req := httptest.NewRequest("GET", "/_test/export", nil)
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	other := start(t, t.TempDir())
	if code, _ := other.do("POST", "/_test/import", "", "", rec.Body.String()); code != 204 {
		t.Fatal("stage-2 export of an imported quarter does not import")
	}
	if code, _ := other.do("POST", "/plans", "tok-ops", "p0", `{"day":0,"slots":5}`); code != 201 {
		t.Fatal("stage-1 plan response lost on re-import")
	}
	if len(exposures(other.restart(), "tok-ops")) != 2 {
		t.Fatal("re-imported state not durable")
	}
}

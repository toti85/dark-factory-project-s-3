package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

const fleetBody = `{"teams":[{"team_id":"t1","token":"tok-t1"},{"team_id":"t2","token":"tok-t2"}],
 "deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3]},
                {"deployment_id":"d2","team_id":"t2","criticality":2,"windows":[1]}],
 "feed_token":"tok-feed","scanner_token":"tok-scan","ops_token":"tok-ops"}`

type harness struct {
	t   *testing.T
	dir string
	srv *Server
	key int
}

func start(t *testing.T, dir string) *harness {
	t.Helper()
	store, doc, journal, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newServer(store, doc, journal)
	if err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, dir: dir, srv: srv}
}

func newFleet(t *testing.T) *harness {
	h := start(t, t.TempDir())
	if code, _ := h.do("POST", "/_test/reset", "", "", fleetBody); code != 204 {
		t.Fatalf("reset: %d", code)
	}
	return h
}

// restart simulates a process kill: the old server is abandoned without shutdown.
func (h *harness) restart() *harness {
	h.srv.store.journal.Close()
	return start(h.t, h.dir)
}

func (h *harness) do(method, path, token, key, body string) (int, map[string]interface{}) {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	raw, _ := io.ReadAll(rec.Body)
	var out map[string]interface{}
	json.Unmarshal(raw, &out)
	return rec.Code, out
}

func (h *harness) post(token, path, body string) (int, map[string]interface{}) {
	h.key++
	return h.do("POST", path, token, "k"+strconv.Itoa(h.key), body)
}

// want checks a response's status and returns its body.
func (h *harness) want(status int) func(int, map[string]interface{}) map[string]interface{} {
	return func(code int, out map[string]interface{}) map[string]interface{} {
		h.t.Helper()
		if code != status {
			h.t.Fatalf("status %d, want %d: %v", code, status, out)
		}
		return out
	}
}

func errCode(out map[string]interface{}) string {
	e, _ := out["error"].(map[string]interface{})
	s, _ := e["code"].(string)
	return s
}

func (h *harness) libz() {
	h.want(201)(h.post("tok-feed", "/releases", `{"package":"libz","version":"1.0.0","day":0}`))
	h.want(201)(h.post("tok-feed", "/releases", `{"package":"libz","version":"1.2.0","day":0}`))
	h.want(201)(h.post("tok-feed", "/advisories", `{"advisory_id":"A1","package":"libz",
	  "ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":75,"likelihood":100,"day":0}`))
	h.want(200)(h.post("tok-scan", "/deployments/d1/scans",
		`{"day":0,"packages":[{"package":"libz","version":"1.0.0"}]}`))
}

func exposures(h *harness, token string) []interface{} {
	out := h.want(200)(h.do("GET", "/exposures", token, "", ""))
	return out["exposures"].([]interface{})
}

func TestScanOpensAndClosesExposure(t *testing.T) {
	h := newFleet(t)
	h.libz()
	list := exposures(h, "tok-ops")
	if len(list) != 1 {
		t.Fatalf("want one exposure, got %v", list)
	}
	e := list[0].(map[string]interface{})
	if e["fix_by"].(float64) != 30 || e["version"] != "1.0.0" || e["opened_day"].(float64) != 0 {
		t.Fatalf("exposure %v", e)
	}
	if len(exposures(h, "tok-t2")) != 0 {
		t.Fatal("team t2 must not see t1's exposure")
	}
	h.want(200)(h.post("tok-scan", "/deployments/d1/scans",
		`{"day":1,"packages":[{"package":"libz","version":"1.2.0"}]}`))
	if len(exposures(h, "tok-ops")) != 0 {
		t.Fatal("upgrade scan must close the exposure")
	}
}

func TestAdvisoryPublicationOpensExposure(t *testing.T) {
	h := newFleet(t)
	h.want(201)(h.post("tok-feed", "/releases", `{"package":"libq","version":"2.0.0","day":0}`))
	h.want(200)(h.post("tok-scan", "/deployments/d2/scans",
		`{"day":1,"packages":[{"package":"libq","version":"2.0.0"}]}`))
	h.want(201)(h.post("tok-feed", "/advisories", `{"advisory_id":"A2","package":"libq",
	  "ranges":[{"introduced":null,"fixed":null}],"severity":95,"likelihood":1,"day":4}`))
	e := exposures(h, "tok-ops")[0].(map[string]interface{})
	if e["opened_day"].(float64) != 4 || e["fix_by"].(float64) != 11 {
		t.Fatalf("exposure %v", e)
	}
}

func TestSummaryRisk(t *testing.T) {
	h := newFleet(t)
	h.libz()
	out := h.want(200)(h.do("GET", "/summary", "tok-ops", "", ""))
	if out["risk"].(float64) != 225 {
		t.Fatalf("risk %v", out)
	}
	h.want(200)(h.post("tok-feed", "/advisories/A1/exploited", `{"day":31}`))
	out = h.want(200)(h.do("GET", "/summary", "tok-ops", "", ""))
	if out["risk"].(float64) != 3*75*10*5 || out["overdue"].(float64) != 1 || out["exploited_open"].(float64) != 1 {
		t.Fatalf("summary %v", out)
	}
}

func TestCheckOrder(t *testing.T) {
	h := newFleet(t)
	cases := []struct {
		token, path, key, body string
		code                   int
		errc                   string
	}{
		{"", "/releases", "a", `{}`, 401, "unauthenticated"},
		{"tok-t1", "/releases", "a", `{}`, 403, "forbidden"},
		{"tok-feed", "/advisories/NOPE/exploited", "a", `{}`, 404, "not_found"},
		{"tok-feed", "/releases", "a", `{"package":"libz","version":"1.0","day":0}`, 422, "validation_failed"},
		{"tok-feed", "/releases", "a", `{"package":"libz","version":"1.0.0","day":0,"x":1}`, 422, "validation_failed"},
		{"tok-feed", "/releases", "", `{"package":"libz","version":"1.0.0","day":0}`, 422, "validation_failed"},
		{"tok-scan", "/deployments/d9/scans", "a", `nonsense`, 404, "not_found"},
	}
	for _, c := range cases {
		code, out := h.do("POST", c.path, c.token, c.key, c.body)
		if code != c.code || errCode(out) != c.errc {
			t.Errorf("%s %s: %d %v, want %d %s", c.token, c.path, code, out, c.code, c.errc)
		}
	}
	if code, _ := h.do("GET", "/deployments/d2", "tok-t1", "", ""); code != 404 {
		t.Errorf("other team's deployment: %d", code)
	}
	if code, _ := h.do("GET", "/advisories/A1", "tok-t1", "", ""); code != 403 {
		t.Errorf("team reading advisory: %d", code)
	}
}

func TestStaleAndIdempotency(t *testing.T) {
	h := newFleet(t)
	body := `{"package":"libz","version":"1.0.0","day":5}`
	h.want(201)(h.do("POST", "/releases", "tok-feed", "r1", body))
	h.want(201)(h.do("POST", "/releases", "tok-feed", "r1", body)) // repeat replays
	if code, out := h.do("POST", "/releases", "tok-feed", "r1", `{"package":"libz","version":"1.0.1","day":5}`); code != 409 || errCode(out) != "idempotency_key_reuse" {
		t.Fatalf("reuse: %d %v", code, out)
	}
	stale := `{"package":"libz","version":"1.0.2","day":4}`
	if code, out := h.do("POST", "/releases", "tok-feed", "r2", stale); code != 409 || errCode(out) != "stale_time" {
		t.Fatalf("stale: %d %v", code, out)
	}
	// A refusal is replayed as well, and the repeat is found before the stale check.
	if code, out := h.do("POST", "/releases", "tok-feed", "r2", stale); code != 409 || errCode(out) != "stale_time" {
		t.Fatalf("stale replay: %d %v", code, out)
	}
	// Keys belong to the caller, not the token.
	h.want(200)(h.post("tok-ops", "/tokens", `{"role":"feed","token":"feed-2","day":5}`))
	if code, _ := h.do("POST", "/releases", "tok-feed", "r1", body); code != 401 {
		t.Fatalf("old token still works: %d", code)
	}
	h.want(201)(h.do("POST", "/releases", "feed-2", "r1", body))
	if code, out := h.post("tok-ops", "/tokens", `{"team_id":"t1","token":"tok-feed","day":5}`); code != 409 || errCode(out) != "token_taken" {
		t.Fatalf("held token: %d %v", code, out)
	}
	if code, _ := h.post("tok-ops", "/tokens", `{"role":"feed","team_id":"t1","token":"x","day":5}`); code != 422 {
		t.Fatalf("role and team_id: %d", code)
	}
}

func TestStateSurvivesKill(t *testing.T) {
	h := newFleet(t)
	h.libz()
	h.want(200)(h.post("tok-ops", "/tokens", `{"team_id":"t1","token":"t1-new","day":2}`))
	h.want(201)(h.do("POST", "/plans", "tok-ops", "p1", `{"day":3,"slots":1}`))
	h2 := h.restart()
	if len(exposures(h2, "t1-new")) != 1 {
		t.Fatal("exposure lost across restart")
	}
	if code, _ := h2.do("GET", "/exposures", "tok-t1", "", ""); code != 401 {
		t.Fatal("replaced token came back")
	}
	if code, out := h2.do("POST", "/releases", "tok-feed", "x", `{"package":"libz","version":"9.0.0","day":2}`); code != 409 || errCode(out) != "stale_time" {
		t.Fatalf("highest day lost: %d %v", code, out)
	}
	if code, _ := h2.do("POST", "/plans", "tok-ops", "p1", `{"day":3,"slots":1}`); code != 201 {
		t.Fatal("stored plan response lost")
	}
}

func TestTornJournalTailIsDropped(t *testing.T) {
	h := newFleet(t)
	h.libz()
	h.srv.store.journal.Write([]byte(`{"c":"feed","p":"/releases","k":"zz","b":{"pack`))
	h2 := h.restart()
	if len(exposures(h2, "tok-ops")) != 1 {
		t.Fatal("state lost")
	}
}

func TestExportImport(t *testing.T) {
	h := newFleet(t)
	h.libz()
	code, _ := h.do("GET", "/_test/export", "", "", "")
	if code != 200 {
		t.Fatal("export")
	}
	req := httptest.NewRequest("GET", "/_test/export", nil)
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	doc := rec.Body.String()

	other := start(t, t.TempDir())
	if code, _ := other.do("POST", "/_test/import", "", "", doc); code != 204 {
		t.Fatalf("import: %d", code)
	}
	if len(exposures(other, "tok-ops")) != 1 {
		t.Fatal("import lost exposure")
	}
	if code, _ := other.do("POST", "/_test/import", "", "", `{"format":"exposure-export-v1","base":{},"log":[],"checksum":"0"}`); code != 422 {
		t.Fatal("foreign document accepted")
	}
	tampered := bytes.Replace([]byte(doc), []byte(`"1.0.0"`), []byte(`"1.0.1"`), 1)
	if code, _ := other.do("POST", "/_test/import", "", "", string(tampered)); code != 422 {
		t.Fatal("tampered document accepted")
	}
	if len(exposures(other.restart(), "tok-ops")) != 1 {
		t.Fatal("import not durable")
	}
	// A client that parses the export and writes it again, indented and with keys in
	// another order, sends the same document.
	again := start(t, t.TempDir())
	if code, out := again.do("POST", "/_test/import", "", "", reserialise(t, doc)); code != 204 {
		t.Fatalf("re-serialised export: %d %v", code, out)
	}
	if code, _ := again.do("POST", "/releases", "tok-feed", "k1", `{"package":"libz","day":0,"version":"1.0.0"}`); code != 201 {
		t.Fatalf("stored response lost after a re-serialised import: %d", code)
	}
	if code, _ := again.do("POST", "/_test/import", "", "", reserialise(t, string(tampered))); code != 422 {
		t.Fatal("tampered, re-serialised document accepted")
	}
}

func TestResetValidation(t *testing.T) {
	h := newFleet(t)
	for _, b := range []string{
		`{"teams":[],"deployments":[],"feed_token":"a","scanner_token":"a","ops_token":"c"}`,
		`{"teams":[{"team_id":"t","token":"x"}],"deployments":[{"deployment_id":"d","team_id":"u","criticality":1,"windows":[0]}],"feed_token":"a","scanner_token":"b","ops_token":"c"}`,
		`{"teams":[],"deployments":[],"feed_token":"a","scanner_token":"b"}`,
	} {
		if code, _ := h.do("POST", "/_test/reset", "", "", b); code != 422 {
			t.Errorf("reset accepted %s", b)
		}
	}
	if code, _ := h.do("GET", "/deployments/d1", "tok-ops", "", ""); code != http.StatusOK {
		t.Fatal("a refused reset changed state")
	}
}

func TestExposurePagination(t *testing.T) {
	h := newFleet(t)
	h.libz()
	h.want(201)(h.post("tok-feed", "/advisories", `{"advisory_id":"A0","package":"libz",
	  "ranges":[{"introduced":null,"fixed":null}],"severity":10,"likelihood":1,"day":0}`))
	h.want(200)(h.post("tok-scan", "/deployments/d2/scans",
		`{"day":0,"packages":[{"package":"libz","version":"1.0.0"}]}`))
	// Open: d1/A0, d1/A1, d2/A0, d2/A1.
	var got []string
	after := ""
	for {
		path := "/exposures?limit=1"
		if after != "" {
			path += "&after=" + after
		}
		out := h.want(200)(h.do("GET", path, "tok-ops", "", ""))
		for _, x := range out["exposures"].([]interface{}) {
			e := x.(map[string]interface{})
			after = e["deployment_id"].(string) + "/" + e["advisory_id"].(string)
			got = append(got, after)
		}
		if !out["has_more"].(bool) {
			break
		}
	}
	if want := "d1/A0 d1/A1 d2/A0 d2/A1"; fmt.Sprint(got) != "["+want+"]" {
		t.Fatalf("pages %v, want %s", got, want)
	}
	out := h.want(200)(h.do("GET", "/exposures?after=d1/ZZZ", "tok-ops", "", ""))
	if n := len(out["exposures"].([]interface{})); n != 2 {
		t.Fatalf("after d1/ZZZ: %d exposures", n)
	}
	for _, q := range []string{"limit=0", "limit=501", "limit=x", "after=d1", "after=d1/A1/x"} {
		if code, _ := h.do("GET", "/exposures?"+q, "tok-ops", "", ""); code != 422 {
			t.Errorf("%s: %d", q, code)
		}
	}
}

// reserialise parses a JSON document and writes it again indented, with object keys in
// sorted order (Go writes map keys sorted, which reorders them against the original).
func reserialise(t *testing.T, doc string) string {
	t.Helper()
	var v interface{}
	dec := json.NewDecoder(strings.NewReader(doc))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	out, err := json.MarshalIndent(v, "", "   ")
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

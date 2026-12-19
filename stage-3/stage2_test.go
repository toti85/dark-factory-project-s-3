package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEcosystemsAreSeparatePackages(t *testing.T) {
	h := newFleet(t)
	h.want(201)(h.post("tok-feed", "/releases", `{"ecosystem":"heron","package":"libz","version":"1.0","day":0}`))
	h.want(201)(h.post("tok-feed", "/releases", `{"ecosystem":"crane","package":"libz","version":"1.0","day":0}`))
	// The same version written differently is already released.
	if code, out := h.post("tok-feed", "/releases", `{"ecosystem":"heron","package":"libz","version":"1.0.0","day":0}`); code != 409 || errCode(out) != "already_released" {
		t.Fatalf("same heron version: %d %v", code, out)
	}
	if code, _ := h.post("tok-feed", "/releases", `{"ecosystem":"npm","package":"libz","version":"1.0","day":0}`); code != 422 {
		t.Fatal("unknown ecosystem accepted")
	}
	if code, _ := h.post("tok-feed", "/releases", `{"package":"libz","version":"1.0","day":0}`); code != 422 {
		t.Fatal("1.0 is not a plain version")
	}
	h.want(201)(h.post("tok-feed", "/advisories", `{"advisory_id":"H1","ecosystem":"heron","package":"libz",
	  "ranges":[{"introduced":null,"fixed":"2.0"}],"severity":95,"likelihood":1,"day":0}`))
	// The scan writes 1.0.0; the record keeps that text and the release check uses the order.
	out := h.want(200)(h.post("tok-scan", "/deployments/d1/scans", `{"day":1,"packages":[
	  {"ecosystem":"heron","package":"libz","version":"1.0.0"},{"ecosystem":"crane","package":"libz","version":"1.0"}]}`))
	pkgs := out["deployment"].(map[string]interface{})["packages"].([]interface{})
	if pkgs[0].(map[string]interface{})["ecosystem"] != "crane" || pkgs[1].(map[string]interface{})["version"] != "1.0.0" {
		t.Fatalf("packages %v", pkgs)
	}
	list := exposures(h, "tok-ops")
	if len(list) != 1 || list[0].(map[string]interface{})["ecosystem"] != "heron" || list[0].(map[string]interface{})["version"] != "1.0.0" {
		t.Fatalf("exposures %v", list)
	}
	out = h.want(200)(h.do("GET", "/exposures?ecosystem=crane", "tok-ops", "", ""))
	if len(out["exposures"].([]interface{})) != 0 {
		t.Fatal("ecosystem filter")
	}
	if code, _ := h.do("GET", "/exposures?ecosystem=npm", "tok-ops", "", ""); code != 422 {
		t.Fatal("bad ecosystem filter")
	}
}

func TestYanks(t *testing.T) {
	h := newFleet(t)
	h.want(201)(h.post("tok-feed", "/releases", `{"ecosystem":"heron","package":"libz","version":"2.0","day":0}`))
	out := h.want(200)(h.post("tok-feed", "/yanks", `{"ecosystem":"heron","package":"libz","version":"2.0.0","day":9}`))
	y := out["yank"].(map[string]interface{})
	if y["version"] != "2.0" || y["ecosystem"] != "heron" {
		t.Fatalf("yank %v", y)
	}
	if code, out := h.post("tok-feed", "/yanks", `{"ecosystem":"heron","package":"libz","version":"2","day":9}`); code != 409 || errCode(out) != "already_yanked" {
		t.Fatalf("second yank: %d %v", code, out)
	}
	if code, out := h.post("tok-feed", "/yanks", `{"ecosystem":"heron","package":"libz","version":"2.1","day":9}`); code != 409 || errCode(out) != "unknown_release" {
		t.Fatalf("unreleased yank: %d %v", code, out)
	}
	if code, _ := h.post("tok-ops", "/yanks", `{"ecosystem":"heron","package":"libz","version":"2.0","day":9}`); code != 403 {
		t.Fatal("ops may not yank")
	}
	// A scan may still report a yanked release.
	h.want(200)(h.post("tok-scan", "/deployments/d1/scans", `{"day":9,"packages":[{"ecosystem":"heron","package":"libz","version":"2.0"}]}`))
}

func TestFreezes(t *testing.T) {
	h := newFleet(t)
	out := h.want(201)(h.post("tok-t1", "/freezes", `{"deployment_id":"d1","from":12,"until":15,"day":10}`))
	if out["freeze"].(map[string]interface{})["until"].(float64) != 15 {
		t.Fatalf("freeze %v", out)
	}
	if code, out := h.post("tok-t1", "/freezes", `{"deployment_id":"d2","from":12,"until":15,"day":10}`); code != 404 || errCode(out) != "not_found" {
		t.Fatalf("other team's deployment: %d %v", code, out)
	}
	for _, b := range []string{`{"deployment_id":"d1","from":9,"until":15,"day":10}`,
		`{"deployment_id":"d1","from":12,"until":11,"day":10}`} {
		if code, _ := h.post("tok-ops", "/freezes", b); code != 422 {
			t.Fatalf("%s accepted", b)
		}
	}
	if code, _ := h.post("tok-feed", "/freezes", `{"deployment_id":"d1","from":12,"until":15,"day":10}`); code != 403 {
		t.Fatal("feed may not freeze")
	}
	d := h.srv.state.deps["d1"]
	if !d.frozen(12) || !d.frozen(15) || d.frozen(11) || d.frozen(16) {
		t.Fatal("frozen days")
	}
}

func TestDashboardServed(t *testing.T) {
	h := newFleet(t)
	req := httptest.NewRequest("GET", "/dashboard", nil)
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("dashboard: %d", rec.Code)
	}
	for _, id := range []string{"dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
		"exposures-ecosystem", `"exposures"`, "summary-day", "summary-open-exposures", "summary-overdue",
		"summary-exploited-open", "summary-risk", "-package", "-version", "-due", "-state"} {
		if !strings.Contains(body, id) {
			t.Errorf("dashboard lacks %s", id)
		}
	}
	if strings.Contains(body, "http://") || strings.Contains(body, "https://") {
		t.Error("dashboard names another host")
	}
}

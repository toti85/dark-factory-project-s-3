package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// Server serialises state changes behind one lock; a change is journaled durably before
// the lock is released, so no reader sees, and no response reports, an unsaved change.
type Server struct {
	mu    sync.RWMutex
	store *Store
	state *State
	base  json.RawMessage
	log   []Entry
}

// emptyBase is the base before the first reset: no callers and no deployments.
func emptyBase() json.RawMessage { return json.RawMessage("null") }

func newServer(store *Store, doc *Doc, journal []Entry) (*Server, error) {
	srv := &Server{store: store}
	if doc == nil {
		doc = newDoc(emptyBase(), nil)
	}
	st, err := rebuild(doc.Base, append(append([]Entry(nil), doc.Log...), journal...))
	if err != nil {
		return nil, err
	}
	srv.state, srv.base = st, doc.Base
	srv.log = append(append([]Entry(nil), doc.Log...), journal...)
	return srv, nil
}

// rebuild replays a log onto a reset base.
func rebuild(base json.RawMessage, entries []Entry) (*State, error) {
	b := &ResetBody{}
	if !isNull(base) {
		var err error
		if b, err = parseReset(base); err != nil {
			return nil, err
		}
	}
	st := newState(b)
	for _, e := range entries {
		cmd, status, msg := parseCommand(st, e.Path, e.Body)
		if cmd == nil {
			return nil, &invalid{"log entry refused: " + strconv.Itoa(status) + " " + msg}
		}
		if _, _, logged := st.execute(e.Caller, e.Path, e.Key, e.Body, cmd); !logged {
			return nil, &invalid{"log entry is a repeat"}
		}
	}
	return st, nil
}

// parseCommand resolves path ids and validates the body of a state-changing request.
// On failure cmd is nil and status/msg describe the refusal.
func parseCommand(st *State, path string, raw []byte) (cmd Command, status int, msg string) {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	var err error
	switch {
	case len(segs) == 1 && segs[0] == "tokens":
		cmd, err = parseToken(raw)
	case len(segs) == 1 && segs[0] == "releases":
		cmd, err = parseRelease(raw)
	case len(segs) == 1 && segs[0] == "advisories":
		cmd, err = parseAdvisory(raw)
	case len(segs) == 1 && segs[0] == "plans":
		cmd, err = parsePlan(raw)
	case len(segs) == 3 && segs[0] == "advisories" && segs[2] == "exploited":
		if st.advs[segs[1]] == nil {
			return nil, 404, "unknown advisory"
		}
		cmd, err = parseExploited(segs[1], raw)
	case len(segs) == 3 && segs[0] == "deployments" && (segs[2] == "scans" || segs[2] == "changes"):
		if st.deps[segs[1]] == nil {
			return nil, 404, "unknown deployment"
		}
		if segs[2] == "scans" {
			cmd, err = parseScan(segs[1], raw)
		} else {
			cmd, err = parseChange(segs[1], raw)
		}
	default:
		return nil, 404, "no such endpoint"
	}
	if err != nil {
		return nil, 422, err.Error()
	}
	return cmd, 0, ""
}

// postRoles names who may make each state-changing call (§5).
func postRoles(path string) string {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case len(segs) == 1 && (segs[0] == "tokens" || segs[0] == "plans"):
		return callerOps
	case len(segs) == 1 && (segs[0] == "releases" || segs[0] == "advisories"):
		return callerFeed
	case len(segs) == 3 && segs[0] == "advisories" && segs[2] == "exploited":
		return callerFeed
	case len(segs) == 3 && segs[0] == "deployments" && segs[2] == "scans":
		return callerScanner
	case len(segs) == 3 && segs[0] == "deployments" && segs[2] == "changes":
		return callerOps
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(body)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	out, _ := json.Marshal(errBody(code, msg))
	writeJSON(w, status, out)
}

func writeValue(w http.ResponseWriter, status int, v interface{}) {
	out, _ := json.Marshal(v)
	writeJSON(w, status, out)
}

const maxBody = 64 << 20

func (srv *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/health" && r.Method == http.MethodGet:
		writeValue(w, 200, map[string]string{"status": "ok"})
		return
	case path == "/_test/reset" && r.Method == http.MethodPost:
		srv.handleReset(w, r)
		return
	case path == "/_test/import" && r.Method == http.MethodPost:
		srv.handleImport(w, r)
		return
	case path == "/_test/export" && r.Method == http.MethodGet:
		srv.handleExport(w)
		return
	}
	switch r.Method {
	case http.MethodPost:
		if postRoles(path) == "" {
			writeError(w, 404, "not_found", "no such endpoint")
			return
		}
		srv.handlePost(w, r)
	case http.MethodGet:
		srv.handleGet(w, r)
	default:
		writeError(w, 404, "not_found", "no such endpoint")
	}
}

// caller authenticates the request; ok is false when a 401 was written.
func (srv *Server) caller(w http.ResponseWriter, r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		if c, found := srv.state.tokens[h[len("Bearer "):]]; found && h[len("Bearer "):] != "" {
			return c, true
		}
	}
	writeError(w, 401, "unauthenticated", "missing or unknown token")
	return "", false
}

func validKey(k string) bool {
	n := utf8.RuneCountInString(k)
	return n >= 1 && n <= 200
}

func (srv *Server) handlePost(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	srv.mu.Lock()
	defer srv.mu.Unlock()
	caller, ok := srv.caller(w, r)
	if !ok {
		return
	}
	path := r.URL.Path
	if caller != postRoles(path) {
		writeError(w, 403, "forbidden", "caller may not make this call")
		return
	}
	cmd, status, msg := parseCommand(srv.state, path, raw)
	if cmd == nil {
		code := "validation_failed"
		if status == 404 {
			code = "not_found"
		}
		writeError(w, status, code, msg)
		return
	}
	if err != nil {
		writeError(w, 422, "validation_failed", "unreadable body")
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if _, present := r.Header["Idempotency-Key"]; !present || !validKey(key) {
		writeError(w, 422, "validation_failed", "Idempotency-Key must be 1 to 200 characters")
		return
	}
	status, resp, logged := srv.state.execute(caller, path, key, raw, cmd)
	if logged {
		e := Entry{Caller: caller, Path: path, Key: key, Body: compact(raw)}
		if err := srv.store.append(e); err != nil {
			log.Fatalf("journal write failed: %v", err)
		}
		srv.log = append(srv.log, e)
	}
	writeJSON(w, status, resp)
}

func compact(raw []byte) json.RawMessage {
	out, _ := json.Marshal(json.RawMessage(raw))
	return out
}

func (srv *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	segs := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	var allowTeam bool
	switch {
	case len(segs) == 2 && segs[0] == "deployments", len(segs) == 1 && segs[0] == "exposures":
		allowTeam = true
	case len(segs) == 2 && segs[0] == "advisories", len(segs) == 1 && segs[0] == "summary":
	default:
		writeError(w, 404, "not_found", "no such endpoint")
		return
	}
	srv.mu.RLock()
	defer srv.mu.RUnlock()
	caller, ok := srv.caller(w, r)
	if !ok {
		return
	}
	team := ""
	if strings.HasPrefix(caller, "team:") {
		team = strings.TrimPrefix(caller, "team:")
	}
	if !(caller == callerOps || (allowTeam && team != "")) {
		writeError(w, 403, "forbidden", "caller may not make this call")
		return
	}
	st := srv.state
	switch segs[0] {
	case "deployments":
		d := st.deps[segs[1]]
		if d == nil || (team != "" && d.Team != team) {
			writeError(w, 404, "not_found", "unknown deployment")
			return
		}
		writeValue(w, 200, map[string]interface{}{"deployment": deploymentJSON(d)})
	case "advisories":
		a := st.advs[segs[1]]
		if a == nil {
			writeError(w, 404, "not_found", "unknown advisory")
			return
		}
		writeValue(w, 200, map[string]interface{}{"advisory": advisoryJSON(a)})
	case "exposures":
		srv.listExposures(w, r, team)
	case "summary":
		writeValue(w, 200, st.summary())
	}
}

func (srv *Server) listExposures(w http.ResponseWriter, r *http.Request, team string) {
	st := srv.state
	q := r.URL.Query()
	only := ""
	if _, ok := q["deployment_id"]; ok {
		only = q.Get("deployment_id")
		d := st.deps[only]
		if d == nil || (team != "" && d.Team != team) {
			writeError(w, 404, "not_found", "unknown deployment")
			return
		}
	}
	limit := 100
	if _, ok := q["limit"]; ok {
		n, err := strconv.Atoi(q.Get("limit"))
		if err != nil || n < 1 || n > 500 || !intPattern.MatchString(q.Get("limit")) {
			writeError(w, 422, "validation_failed", "limit must be 1 to 500")
			return
		}
		limit = n
	}
	afterDep, afterAdv, hasAfter := "", "", false
	if _, ok := q["after"]; ok {
		parts := strings.Split(q.Get("after"), "/")
		if len(parts) != 2 || !idPattern.MatchString(parts[0]) || !idPattern.MatchString(parts[1]) {
			writeError(w, 422, "validation_failed", "after must be <deployment_id>/<advisory_id>")
			return
		}
		afterDep, afterAdv, hasAfter = parts[0], parts[1], true
	}
	all := st.openExposures(func(d *Deployment) bool {
		return (team == "" || d.Team == team) && (only == "" || d.ID == only)
	})
	page := make([]interface{}, 0, limit)
	hasMore := false
	for _, e := range all {
		if hasAfter && (e.Dep < afterDep || (e.Dep == afterDep && e.Adv <= afterAdv)) {
			continue
		}
		if len(page) == limit {
			hasMore = true
			break
		}
		page = append(page, st.exposureJSON(e))
	}
	writeValue(w, 200, map[string]interface{}{"exposures": page, "has_more": hasMore})
}

func (s *State) summary() map[string]interface{} {
	var open, overdue, exploited, risk int64
	for _, m := range s.exposures {
		for _, e := range m {
			open++
			if s.highestDay > e.FixBy {
				overdue++
			}
			if s.advs[e.Adv].Exploited != nil {
				exploited++
			}
			risk += s.weight(e, s.highestDay)
		}
	}
	return map[string]interface{}{"day": s.highestDay, "open_exposures": open,
		"overdue": overdue, "exploited_open": exploited, "risk": risk}
}

func (srv *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		writeError(w, 422, "validation_failed", "unreadable body")
		return
	}
	b, err := parseReset(raw)
	if err != nil {
		writeError(w, 422, "validation_failed", err.Error())
		return
	}
	srv.replace(w, newDoc(b.encode(), nil), newState(b))
}

func (srv *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, 422, "validation_failed", "unreadable body")
		return
	}
	doc, err := parseDoc(raw)
	if err != nil {
		writeError(w, 422, "validation_failed", "not an export of this service: "+err.Error())
		return
	}
	st, err := rebuild(doc.Base, doc.Log)
	if err != nil {
		writeError(w, 422, "validation_failed", "export does not replay: "+err.Error())
		return
	}
	srv.replace(w, doc, st)
}

// replace durably installs a new snapshot and its state, then answers 204.
func (srv *Server) replace(w http.ResponseWriter, doc *Doc, st *State) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if err := srv.store.rebase(doc); err != nil {
		log.Fatalf("snapshot write failed: %v", err)
	}
	srv.state, srv.base = st, doc.Base
	srv.log = append([]Entry(nil), doc.Log...)
	w.WriteHeader(204)
}

func (srv *Server) handleExport(w http.ResponseWriter) {
	srv.mu.RLock()
	doc := newDoc(srv.base, srv.log)
	srv.mu.RUnlock()
	writeValue(w, 200, doc)
}

package main

import (
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"
	"log"
	"net/http"
	"net/url"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// Server serialises state changes behind one lock and writes each to the journal before
// releasing it. A response is sent only once every journal entry written when it was made
// is on disk, so no response reports an unsaved change.
type Server struct {
	mu     sync.RWMutex
	store  *Store
	state  *State
	base   json.RawMessage
	stage1 []byte // JSON list of the commands run by an imported stage-1 service
	stage2 []byte // JSON list of the commands run by an imported stage-2 service
	stage3 []byte // JSON list of the commands run by an imported stage-3 service
	log    []byte // this service's journal entries, as JSON lines joined by commas
	sum    hash.Hash

	memoMu    sync.Mutex                          // guards summaries; readers share the state lock
	summaries map[[2]int64]map[string]interface{} // past days' summaries of the current state
}

// emptyBase is the base before the first reset: no callers and no deployments.
func emptyBase() json.RawMessage { return json.RawMessage("null") }

func newServer(store *Store, doc *Doc, journal []Entry) (*Server, error) {
	srv := &Server{store: store, summaries: map[[2]int64]map[string]interface{}{}}
	if doc == nil {
		doc = newDoc(emptyBase(), nil, nil, nil, nil)
	}
	log := append(append([]Entry(nil), doc.Log...), journal...)
	st, err := rebuild(doc, log)
	if err != nil {
		return nil, err
	}
	srv.install(doc, log, st)
	return srv, nil
}

// install makes st the state, with the export document's parts it was rebuilt from.
func (srv *Server) install(doc *Doc, log []Entry, st *State) {
	srv.state = st
	srv.base, _ = json.Marshal(doc.Base)
	srv.stage1, _ = json.Marshal(nonNil(doc.Stage1))
	srv.stage2, _ = json.Marshal(nonNil(doc.Stage2))
	srv.stage3, _ = json.Marshal(nonNil(doc.Stage3))
	srv.log = nil
	from := 0
	if doc.sum != nil && len(doc.lines) == len(doc.Log) {
		// Worked out when the document was read.
		srv.sum, from = doc.sum, len(doc.Log)
		size := len(doc.lines)
		for _, l := range doc.lines {
			size += len(l)
		}
		srv.log = make([]byte, 0, size)
		for i, l := range doc.lines {
			if i > 0 {
				srv.log = append(srv.log, ',')
			}
			srv.log = append(srv.log, l...)
		}
		doc.lines, doc.sum = nil, nil // the server's hash runs on from here
	} else {
		srv.sum = docHash(exportFormat, doc.Base, doc.earlier()...)
	}
	for _, e := range log[from:] {
		srv.appendLog(entryLine(e), e)
	}
}

// appendLog adds a journal entry, as line, to the export and its checksum.
func (srv *Server) appendLog(line []byte, e Entry) {
	if len(srv.log) > 0 {
		srv.log = append(srv.log, ',')
	}
	srv.log = append(srv.log, line...)
	if e.Body == nil {
		addLine(srv.sum, line) // already canonical
	} else {
		addLine(srv.sum, hashLine(e))
	}
}

// rebuild replays the commands of a stage-1, a stage-2 and a stage-3 service from doc, then
// this service's (entries), each in its own mode, onto the reset base. The past before the
// stage-3 commands is not recorded, so as_of may not go below the highest day reached by
// then; and the past before this service's commands was not known by moment, so late
// scans and known may not go below the highest day reached before them.
func rebuild(doc *Doc, entries []Entry) (*State, error) {
	b := &ResetBody{}
	if !isNull(doc.Base) {
		var err error
		if b, err = parseReset(doc.Base); err != nil {
			return nil, err
		}
	}
	st := newState(b)
	// A rebuild allocates much that soon is garbage: collect less often meanwhile (the
	// memory limit set at start still bounds the heap).
	defer debug.SetGCPercent(debug.SetGCPercent(800))
	for _, part := range []struct {
		mode    int
		entries []Entry
	}{{modeStage1, doc.Stage1}, {modeStage2, doc.Stage2}, {modeStage3, doc.Stage3}} {
		st.mode = part.mode
		if part.mode == modeStage3 {
			st.asOfFloor = st.highestDay
		}
		if err := replay(st, part.entries); err != nil {
			return nil, err
		}
	}
	st.mode = modeStage4
	st.knownFloor = st.highestDay
	if err := replay(st, entries); err != nil {
		return nil, err
	}
	return st, nil
}

func replay(st *State, entries []Entry) error {
	st.replaying = true
	defer func() { st.replaying = false }()
	scans := decodeScans(entries)
	for i, e := range entries {
		if !postAllowed(e.Path, e.Caller) {
			return &invalid{"log entry by a caller that may not make it"}
		}
		cmd, status, msg := scans[i], 0, ""
		if e.Scan != "" && (cmd == nil || st.deps[cmd.(*scanCmd).dep] == nil) {
			return &invalid{"log entry has an unreadable scan"}
		}
		if cmd == nil {
			cmd, status, msg = parseCommand(st, e.Caller, e.Path, e.Body)
		}
		if cmd == nil {
			return &invalid{"log entry refused: " + strconv.Itoa(status) + " " + msg}
		}
		if pc, isPlan := cmd.(*planCmd); isPlan && e.Plan != nil {
			ups, ok := decodePlan(e.Plan)
			if !ok {
				return &invalid{"log entry has an unreadable plan"}
			}
			pc.recorded = ups
		}
		digest, ok := entryDigest(e)
		if !ok {
			return &invalid{"log entry has an unreadable digest"}
		}
		if _, _, logged := st.execute(e.Caller, e.Path, e.Key, digest, cmd); !logged {
			return &invalid{"log entry is a repeat"}
		}
	}
	return nil
}

// parseCommand resolves path ids and validates the body of a state-changing request.
// On failure cmd is nil and status/msg describe the refusal.
func parseCommand(st *State, caller, path string, raw []byte) (cmd Command, status int, msg string) {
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
	case len(segs) == 1 && segs[0] == "yanks" && st.mode >= modeStage2:
		cmd, err = parseYank(raw)
	case len(segs) == 1 && segs[0] == "freezes" && st.mode >= modeStage2:
		cmd, err = parseFreeze(caller, raw)
	case len(segs) == 1 && segs[0] == "acceptances" && st.mode >= modeStage4:
		cmd, err = parseAcceptance(caller, raw)
	case len(segs) == 3 && segs[0] == "advisories" && (segs[2] == "exploited" ||
		(st.mode >= modeStage4 && (segs[2] == "amendments" || segs[2] == "withdrawal"))):
		a := st.advs[segs[1]]
		if a == nil {
			return nil, 404, "unknown advisory"
		}
		switch segs[2] {
		case "exploited":
			cmd, err = parseExploited(segs[1], raw)
		case "amendments":
			cmd, err = parseAmendment(a, raw)
		default:
			cmd, err = parseWithdrawal(segs[1], raw)
		}
	case len(segs) == 3 && segs[0] == "deployments" && (segs[2] == "scans" || segs[2] == "changes"):
		if st.deps[segs[1]] == nil {
			return nil, 404, "unknown deployment"
		}
		if segs[2] == "scans" && st.replaying {
			cmd, err = parseJournaledScan(segs[1], raw)
		} else if segs[2] == "scans" {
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

// postRole names who may make each state-changing call (§5); "team" is any team.
func postRole(path string) string {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case len(segs) == 1 && (segs[0] == "tokens" || segs[0] == "plans"):
		return callerOps
	case len(segs) == 1 && (segs[0] == "releases" || segs[0] == "advisories" || segs[0] == "yanks"):
		return callerFeed
	case len(segs) == 1 && (segs[0] == "freezes" || segs[0] == "acceptances"):
		return "ops or team"
	case len(segs) == 3 && segs[0] == "advisories" &&
		(segs[2] == "exploited" || segs[2] == "amendments" || segs[2] == "withdrawal"):
		return callerFeed
	case len(segs) == 3 && segs[0] == "deployments" && segs[2] == "scans":
		return callerScanner
	case len(segs) == 3 && segs[0] == "deployments" && segs[2] == "changes":
		return callerOps
	}
	return ""
}

func postAllowed(path, caller string) bool {
	role := postRole(path)
	if role == "ops or team" {
		return caller == callerOps || strings.HasPrefix(caller, "team:")
	}
	return role != "" && caller == role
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
	case path == "/dashboard" && r.Method == http.MethodGet:
		serveDashboard(w)
		return
	}
	p := &pending{header: http.Header{}, status: 200}
	switch r.Method {
	case http.MethodPost:
		if postRole(path) == "" {
			writeError(w, 404, "not_found", "no such endpoint")
			return
		}
		srv.handlePost(p, r)
	case http.MethodGet:
		srv.handleGet(p, r)
	default:
		writeError(w, 404, "not_found", "no such endpoint")
		return
	}
	if err := srv.store.waitDurable(p.seq); err != nil {
		log.Fatalf("journal sync failed: %v", err)
	}
	p.send(w)
}

// pending holds a response until the journal entries written when it was made are on
// disk: seq is the latest of them.
type pending struct {
	header http.Header
	status int
	body   []byte
	seq    uint64
}

func (p *pending) Header() http.Header         { return p.header }
func (p *pending) WriteHeader(status int)      { p.status = status }
func (p *pending) Write(b []byte) (int, error) { p.body = append(p.body, b...); return len(b), nil }

func (p *pending) send(w http.ResponseWriter) {
	for k, v := range p.header {
		w.Header()[k] = v
	}
	w.WriteHeader(p.status)
	w.Write(p.body)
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

func (srv *Server) handlePost(w *pending, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	srv.mu.Lock()
	defer srv.mu.Unlock()
	defer func() { w.seq = srv.store.seq() }() // runs before the unlock
	caller, ok := srv.caller(w, r)
	if !ok {
		return
	}
	path := r.URL.Path
	if !postAllowed(path, caller) {
		writeError(w, 403, "forbidden", "caller may not make this call")
		return
	}
	cmd, status, msg := parseCommand(srv.state, caller, path, raw)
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
	digest := bodyDigest(raw)
	status, resp, logged := srv.state.execute(caller, path, key, digest, cmd)
	if st := srv.state; st.rewrote >= 0 {
		srv.forget(st.rewrote) // a late scan or flag changed what earlier days were
		st.rewrote = -1
	}
	if logged {
		e := Entry{Caller: caller, Path: path, Key: key, Digest: hex.EncodeToString(digest[:])}
		if sc, isScan := cmd.(*scanCmd); isScan {
			e.Scan = encodeScan(sc)
		} else {
			e.Body = compact(raw)
		}
		if pc, isPlan := cmd.(*planCmd); isPlan && pc.made != nil {
			e.Plan = encodePlan(pc.made)
		}
		line := entryLine(e)
		if _, err := srv.store.write(line); err != nil {
			log.Fatalf("journal write failed: %v", err)
		}
		srv.appendLog(line, e)
	}
	writeJSON(w, status, resp)
}

func compact(raw []byte) json.RawMessage {
	out, _ := json.Marshal(json.RawMessage(raw))
	return out
}

func (srv *Server) handleGet(w *pending, r *http.Request) {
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
	defer func() { w.seq = srv.store.seq() }() // runs before the unlock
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
		day, ok := st.asOf(w, r.URL.Query())
		if !ok {
			return
		}
		writeValue(w, 200, map[string]interface{}{"deployment": st.deploymentAtJSON(d, st.viewAt(day).deployment(d))})
	case "advisories":
		a := st.advs[segs[1]]
		if a == nil {
			writeError(w, 404, "not_found", "unknown advisory")
			return
		}
		writeValue(w, 200, map[string]interface{}{"advisory": st.advisoryJSON(a)})
	case "exposures":
		srv.listExposures(w, r, team)
	case "summary":
		q := r.URL.Query()
		day, ok := st.asOf(w, q)
		if !ok {
			return
		}
		known, ok := st.known(w, q, day)
		if !ok {
			return
		}
		writeValue(w, 200, srv.summaryAt(day, known))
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
	day, ok := st.asOf(w, q)
	if !ok {
		return
	}
	known, ok := st.known(w, q, day)
	if !ok {
		return
	}
	eco := ""
	if _, ok := q["ecosystem"]; ok {
		eco = q.Get("ecosystem")
		if !validEcosystem(eco) {
			writeError(w, 422, "validation_failed", "unknown ecosystem")
			return
		}
	}
	view := st.viewKnown(day, known)
	exps, hasMore := view.page(func(d *Deployment) bool {
		return (team == "" || d.Team == team) && (only == "" || d.ID == only)
	}, func(a *Advisory) bool { return eco == "" || a.Pkg.Eco == eco }, afterDep, afterAdv, hasAfter, limit)
	page := make([]exposureView, 0, len(exps))
	for _, e := range exps {
		page = append(page, view.exposureJSON(e))
	}
	writeValue(w, 200, map[string]interface{}{"exposures": page, "has_more": hasMore})
}

// asOf reads the optional as_of query parameter (stage 3): a day from the earliest
// recorded day to the highest accepted day. Without it the day is the highest accepted day.
// ok is false when a 422 was written.
func (s *State) asOf(w http.ResponseWriter, q url.Values) (int64, bool) {
	if _, present := q["as_of"]; !present {
		return s.highestDay, true
	}
	text := q.Get("as_of")
	day, err := strconv.ParseInt(text, 10, 64)
	if err != nil || !intPattern.MatchString(text) || day < s.asOfFloor || day > s.highestDay {
		writeError(w, 422, "validation_failed", "as_of must be a recorded day up to the highest accepted day")
		return 0, false
	}
	return day, true
}

// known reads the optional known query parameter (stage 4), checked after as_of: a day
// from as_of (and from the earliest day known can name) to the highest accepted day, and
// only with as_of. Without it the result is the highest accepted day: all that is known.
// ok is false when a 422 was written.
func (s *State) known(w http.ResponseWriter, q url.Values, day int64) (int64, bool) {
	if _, present := q["known"]; !present {
		return s.highestDay, true
	}
	text := q.Get("known")
	known, err := strconv.ParseInt(text, 10, 64)
	_, asOf := q["as_of"]
	if !asOf || err != nil || !intPattern.MatchString(text) || known < day || known < s.knownFloor || known > s.highestDay {
		writeError(w, 422, "validation_failed", "known must come with as_of and be a day from as_of to the highest accepted day")
		return 0, false
	}
	return known, true
}

// summaryAt is GET /summary as of the end of day, as known at the end of day known.
// Before the highest accepted day it changes only when a late scan or a late exploited
// flag rewrites the past (forget), so it is computed once.
func (srv *Server) summaryAt(day, known int64) map[string]interface{} {
	st := srv.state
	if known == st.highestDay && day == st.highestDay {
		return st.viewAt(day).summary()
	}
	key := [2]int64{day, known}
	srv.memoMu.Lock()
	defer srv.memoMu.Unlock()
	if out, ok := srv.summaries[key]; ok {
		return out
	}
	out := st.viewKnown(day, known).summary()
	srv.summaries[key] = out
	return out
}

// forget drops memoised summaries of days from day on, as known now.
func (srv *Server) forget(day int64) {
	srv.memoMu.Lock()
	defer srv.memoMu.Unlock()
	for key := range srv.summaries {
		if key[0] >= day && key[1] == srv.state.highestDay {
			delete(srv.summaries, key)
		}
	}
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
	doc := newDoc(b.encode(), nil, nil, nil, nil)
	raw, _ = json.Marshal(doc)
	srv.replace(w, raw, doc, newState(b))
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
	if doc.converted {
		raw, _ = json.Marshal(doc) // an earlier service's export, kept in this format
	}
	// The document is ours. Replace the state under the write lock, letting go of the old
	// one first: a large rebuild then has the memory, and the collector less to trace.
	srv.mu.Lock()
	defer srv.mu.Unlock()
	srv.state, srv.log = nil, nil
	st, err := rebuild(doc, doc.Log)
	if err != nil {
		srv.restore() // what is on disk is everything acknowledged
		writeError(w, 422, "validation_failed", "export does not replay: "+err.Error())
		return
	}
	if err := srv.store.rebase(raw); err != nil {
		log.Fatalf("snapshot write failed: %v", err)
	}
	raw = nil
	srv.installFresh(doc, st)
	w.WriteHeader(204)
}

// restore rebuilds the state from the data directory.
func (srv *Server) restore() {
	doc, journal, err := srv.store.readBack()
	if err == nil {
		var st *State
		if st, err = rebuild(doc, append(doc.Log, journal...)); err == nil {
			srv.install(doc, append(doc.Log, journal...), st)
			return
		}
	}
	log.Fatalf("cannot restore the state from disk: %v", err)
}

// replace durably installs a new snapshot (raw, the export document doc) and its state,
// then answers 204.
func (srv *Server) replace(w http.ResponseWriter, raw []byte, doc *Doc, st *State) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if err := srv.store.rebase(raw); err != nil {
		log.Fatalf("snapshot write failed: %v", err)
	}
	srv.installFresh(doc, st)
	w.WriteHeader(204)
}

// installFresh installs a state that replaces everything, then gives memory the old one
// held back to the system once the answer is on its way.
func (srv *Server) installFresh(doc *Doc, st *State) {
	srv.install(doc, doc.Log, st)
	srv.memoMu.Lock()
	srv.summaries = map[[2]int64]map[string]interface{}{}
	srv.memoMu.Unlock()
	go debug.FreeOSMemory()
}

// handleExport writes the export document from the parts kept for it, so its cost is
// the copy of the journal lines, not a pass over the state.
func (srv *Server) handleExport(w http.ResponseWriter) {
	srv.mu.RLock()
	base, s1, s2, s3, lines := srv.base, srv.stage1, srv.stage2, srv.stage3, srv.log
	state, _ := srv.sum.(encoding.BinaryMarshaler).MarshalBinary()
	seq := srv.store.seq()
	srv.mu.RUnlock()
	sum := sha256.New()
	sum.(encoding.BinaryUnmarshaler).UnmarshalBinary(state)
	if err := srv.store.waitDurable(seq); err != nil {
		log.Fatalf("journal sync failed: %v", err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	for _, part := range [][]byte{
		[]byte(`{"format":"` + exportFormat + `","base":`), base,
		[]byte(`,"stage1":`), s1, []byte(`,"stage2":`), s2, []byte(`,"stage3":`), s3, []byte(`,"log":[`), lines,
		[]byte(`],"checksum":"` + hex.EncodeToString(sum.Sum(nil)) + `"}`),
	} {
		w.Write(part)
	}
}

// bodyDigest identifies a request body by its canonical form, so equal bodies written
// differently are the same request (§12).
func bodyDigest(raw []byte) [32]byte {
	canon, _ := canonical(raw)
	return sha256.Sum256([]byte(canon))
}

// entryDigest is a journal entry's body digest: recorded with the entry, or computed for
// entries of earlier services' exports, which do not carry it.
func entryDigest(e Entry) ([32]byte, bool) {
	var d [32]byte
	if e.Digest == "" {
		return bodyDigest(e.Body), true
	}
	b, err := hex.DecodeString(e.Digest)
	if err != nil || len(b) != len(d) {
		return d, false
	}
	copy(d[:], b)
	return d, true
}

// decodeScans decodes the journaled scans among entries in parallel: they are most of a
// long journal, and decoding needs no state. Other entries are left nil.
func decodeScans(entries []Entry) []Command {
	out := make([]Command, len(entries))
	workers := runtime.GOMAXPROCS(0)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < len(entries); i += workers {
				segs := strings.Split(strings.Trim(entries[i].Path, "/"), "/")
				if len(segs) != 3 || segs[0] != "deployments" || segs[2] != "scans" {
					continue
				}
				var cmd Command
				var err error
				if entries[i].Scan != "" {
					cmd, err = decodeScan(segs[1], entries[i].Scan)
				} else {
					cmd, err = parseJournaledScan(segs[1], entries[i].Body)
				}
				if err == nil {
					out[i] = cmd
				}
			}
		}(w)
	}
	wg.Wait()
	return out
}

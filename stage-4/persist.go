package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// Durability (§2): the state is a reset base plus a log of journaled commands. The base and
// the log up to the last reset or import live in snapshot.json; commands accepted since then
// are appended to journal-<gen>.log and fsynced before the response is sent. A snapshot is
// replaced atomically (write, fsync, rename, fsync dir), and the journal it belongs to is
// named by its generation, so a crash at any point leaves a consistent pair.

// exportFormat is this service's export. Exports of the stage-1, stage-2 and stage-3
// services are imported too: their commands are replayed in the mode of the service that
// ran them, so their stored responses repeat exactly.
const (
	exportFormat = "exposure-export-v4"
	stage3Format = "exposure-export-v3"
	stage2Format = "exposure-export-v2"
	stage1Format = "exposure-export-v1"
)

// Entry is one journaled command.
type Entry struct {
	Caller string          `json:"c"`
	Path   string          `json:"p"`
	Key    string          `json:"k"`
	Body   json.RawMessage `json:"b,omitempty"`
	Scan   string          `json:"s,omitempty"` // a scan, compactly (see encodeScan), in place of Body
	Plan   []planRecord    `json:"r,omitempty"` // the upgrades a stage-3 plan made
	Digest string          `json:"h,omitempty"` // hex sha256 of the canonical body
}

// Doc is the export document (§13) and the snapshot content: a reset base, then the
// commands run by a stage-1, a stage-2 and a stage-3 service, and by this one.
type Doc struct {
	Format    string          `json:"format"`
	Base      json.RawMessage `json:"base"`
	Stage1    []Entry         `json:"stage1"`
	Stage2    []Entry         `json:"stage2"`
	Stage3    []Entry         `json:"stage3"`
	Log       []Entry         `json:"log"`
	Checksum  string          `json:"checksum"`
	lines     [][]byte        // each Log entry's line, when parsed
	converted bool            // read from an earlier service's export
	sum       hash.Hash       // the checksum's running hash after Log, when parsed
}

// stage2Doc and stage1Doc are the export documents of the earlier services.
type stage2Doc struct {
	Format   string          `json:"format"`
	Base     json.RawMessage `json:"base"`
	Legacy   []Entry         `json:"legacy"`
	Log      []Entry         `json:"log"`
	Checksum string          `json:"checksum"`
}

type stage1Doc struct {
	Format   string          `json:"format"`
	Base     json.RawMessage `json:"base"`
	Log      []Entry         `json:"log"`
	Checksum string          `json:"checksum"`
}

func nonNil(es []Entry) []Entry {
	if es == nil {
		return []Entry{}
	}
	return es
}

func sha(v interface{}) string {
	payload, _ := json.Marshal(v)
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// docHash starts the checksum of an export document: the format, the base and the
// imported earlier logs, each on its own line; every log entry's line then follows
// (addLine). Everything hashed is in canonical form (hashLine), so a document that was
// parsed and written again, with other whitespace or key order, keeps its checksum. The
// service keeps the hash running as entries are journaled, so an export needs no pass
// over the log.
func docHash(format string, base json.RawMessage, earlier ...[]Entry) hash.Hash {
	h := sha256.New()
	canon, _ := canonical(base)
	addLine(h, []byte(format))
	addLine(h, []byte(canon))
	for _, part := range earlier {
		list := []byte{'['}
		for i, e := range part {
			if i > 0 {
				list = append(list, ',')
			}
			list = append(list, hashLine(e)...)
		}
		addLine(h, append(list, ']'))
	}
	return h
}

func addLine(h hash.Hash, line []byte) {
	h.Write(line)
	h.Write([]byte{'\n'})
}

// entryLine is a journal entry as written to the journal and the export.
func entryLine(e Entry) []byte {
	line, _ := json.Marshal(e)
	return line
}

// hashLine is a journal entry in canonical form, as the checksum takes it.
func hashLine(e Entry) []byte {
	if e.Body != nil {
		canon, _ := canonical(e.Body)
		e.Body = json.RawMessage(canon)
	}
	return entryLine(e)
}

func (d *Doc) earlier() [][]Entry { return [][]Entry{d.Stage1, d.Stage2, d.Stage3} }

func docChecksum(d *Doc) string {
	h := docHash(exportFormat, d.Base, d.earlier()...)
	for _, e := range d.Log {
		addLine(h, hashLine(e))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// stage2Checksum and stage1Checksum are the earlier services' document checksums.
func stage2Checksum(base json.RawMessage, legacy, log []Entry) string {
	return sha(struct {
		F string          `json:"f"`
		B json.RawMessage `json:"b"`
		G []Entry         `json:"g"`
		L []Entry         `json:"l"`
	}{stage2Format, base, nonNil(legacy), nonNil(log)})
}

func stage1Checksum(base json.RawMessage, log []Entry) string {
	return sha(struct {
		F string          `json:"f"`
		B json.RawMessage `json:"b"`
		L []Entry         `json:"l"`
	}{stage1Format, base, nonNil(log)})
}

func newDoc(base json.RawMessage, s1, s2, s3, log []Entry) *Doc {
	d := &Doc{Format: exportFormat, Base: base, Stage1: nonNil(s1), Stage2: nonNil(s2),
		Stage3: nonNil(s3), Log: nonNil(log)}
	d.Checksum = docChecksum(d)
	return d
}

func decodeStrict(raw []byte, v interface{}) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

var errNotOurs = errors.New("not an intact export document")

// docFormat reads the top-level "format" of a document without decoding the rest.
func docFormat(raw []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return "", errNotOurs
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return "", err
		}
		if key == "format" {
			var f string
			if err := dec.Decode(&f); err != nil {
				return "", err
			}
			return f, nil
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return "", err
		}
	}
	return "", errNotOurs
}

// parseOwnDoc reads this service's export, or the stage-3 service's (format), which has the
// same form without stage3. Its log is most of it: the entries are decoded, and their lines
// worked out, in parallel.
func parseOwnDoc(raw []byte, format string) (*Doc, error) {
	var shell struct {
		Format   string            `json:"format"`
		Base     json.RawMessage   `json:"base"`
		Stage1   []Entry           `json:"stage1"`
		Stage2   []Entry           `json:"stage2"`
		Stage3   []Entry           `json:"stage3"`
		Log      []json.RawMessage `json:"log"`
		Checksum string            `json:"checksum"`
	}
	// One pass with Unmarshal (a Decoder reads a large document twice). Fields this form
	// does not name are ignored, not refused: the checksum covers everything that counts.
	if json.Unmarshal(raw, &shell) != nil || shell.Base == nil || shell.Stage1 == nil || shell.Stage2 == nil || shell.Log == nil {
		return nil, errNotOurs
	}
	if (format == exportFormat) != (shell.Stage3 != nil) {
		return nil, errNotOurs
	}
	n := len(shell.Log)
	d := &Doc{Format: shell.Format, Base: shell.Base, Stage1: shell.Stage1, Stage2: shell.Stage2,
		Stage3: shell.Stage3, Log: make([]Entry, n), Checksum: shell.Checksum, lines: make([][]byte, n)}
	hashed := make([][]byte, n)
	failed := make([]bool, n)
	workers := runtime.GOMAXPROCS(0)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := w; i < n; i += workers {
				if json.Unmarshal(shell.Log[i], &d.Log[i]) != nil {
					failed[i] = true
					continue
				}
				d.lines[i] = entryLine(d.Log[i])
				if d.Log[i].Body != nil {
					hashed[i] = hashLine(d.Log[i])
				} else {
					hashed[i] = d.lines[i]
				}
			}
		}(w)
	}
	wg.Wait()
	earlier := d.earlier()
	if format != exportFormat {
		earlier = earlier[:2]
	}
	h := docHash(format, d.Base, earlier...)
	for i := range hashed {
		if failed[i] {
			return nil, errNotOurs
		}
		addLine(h, hashed[i])
	}
	if hex.EncodeToString(h.Sum(nil)) != d.Checksum {
		return nil, errNotOurs
	}
	d.sum = h
	return d, nil
}

// parseDoc accepts only a document this service, the stage-2 or the stage-1 service produced.
func parseDoc(raw []byte) (*Doc, error) {
	format, err := docFormat(raw)
	if err != nil {
		return nil, err
	}
	switch format {
	case exportFormat:
		return parseOwnDoc(raw, exportFormat)
	case stage3Format:
		d, err := parseOwnDoc(raw, stage3Format)
		if err != nil {
			return nil, err
		}
		doc := newDoc(d.Base, d.Stage1, d.Stage2, d.Log, nil)
		doc.converted = true
		return doc, nil
	case stage2Format:
		var d stage2Doc
		if decodeStrict(raw, &d) != nil || d.Base == nil || d.Legacy == nil || d.Log == nil ||
			d.Checksum != stage2Checksum(d.Base, d.Legacy, d.Log) {
			return nil, errNotOurs
		}
		doc := newDoc(d.Base, d.Legacy, d.Log, nil, nil)
		doc.converted = true
		return doc, nil
	case stage1Format:
		var d stage1Doc
		if decodeStrict(raw, &d) != nil || d.Base == nil || d.Log == nil || d.Checksum != stage1Checksum(d.Base, d.Log) {
			return nil, errNotOurs
		}
		doc := newDoc(d.Base, d.Log, nil, nil, nil)
		doc.converted = true
		return doc, nil
	}
	return nil, errNotOurs
}

type snapshotFile struct {
	Gen int64           `json:"gen"`
	Doc json.RawMessage `json:"doc"`
}

// Store owns the data directory. Journal writes happen under the server's write lock;
// their fsyncs are shared: whoever waits for durability first syncs everything written so
// far, and everyone whose write that covered goes on (group commit).
type Store struct {
	dir     string
	gen     int64
	journal *os.File

	mu      sync.Mutex
	synced  *sync.Cond
	written uint64 // entries written to the journal file
	durable uint64 // entries known to be on disk
	syncing bool
}

// openStore loads the snapshot (nil when there is none) and the journal entries after it.
func openStore(dir string) (*Store, *Doc, []Entry, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, nil, err
	}
	st := &Store{dir: dir}
	st.synced = sync.NewCond(&st.mu)
	doc, gen, err := st.readSnapshot()
	if err != nil {
		return nil, nil, nil, err
	}
	st.gen = gen
	entries, err := st.openJournal()
	if err != nil {
		return nil, nil, nil, err
	}
	return st, doc, entries, nil
}

// readSnapshot reads the snapshot: the export document and its generation. With no
// snapshot yet the document is nil.
func (st *Store) readSnapshot() (*Doc, int64, error) {
	raw, err := os.ReadFile(st.snapshotPath())
	if os.IsNotExist(err) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var sf snapshotFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return nil, 0, fmt.Errorf("snapshot unreadable: %v", err)
	}
	doc, err := parseDoc(sf.Doc)
	if err != nil {
		return nil, 0, fmt.Errorf("snapshot unreadable: %v", err)
	}
	return doc, sf.Gen, nil
}

// readBack reads the snapshot and the journal written since, as they are on disk.
func (st *Store) readBack() (*Doc, []Entry, error) {
	doc, _, err := st.readSnapshot()
	if err != nil {
		return nil, nil, err
	}
	if doc == nil {
		doc = newDoc(json.RawMessage("null"), nil, nil, nil, nil)
	}
	f, err := os.Open(st.journalPath(st.gen))
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	var entries []Entry
	r := bufio.NewReaderSize(f, 1<<20)
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			break
		}
		var e Entry
		if json.Unmarshal(line, &e) != nil {
			break
		}
		entries = append(entries, e)
	}
	return doc, entries, nil
}

func (st *Store) snapshotPath() string { return filepath.Join(st.dir, "snapshot.json") }

func (st *Store) journalPath(gen int64) string {
	return filepath.Join(st.dir, fmt.Sprintf("journal-%d.log", gen))
}

// openJournal reads complete entries of the current journal, drops a torn tail left by a
// crash mid-write (it was never acknowledged), and opens the journal for appending.
func (st *Store) openJournal() ([]Entry, error) {
	f, err := os.OpenFile(st.journalPath(st.gen), os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	var good int64
	r := bufio.NewReaderSize(f, 1<<20)
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			break
		}
		var e Entry
		if json.Unmarshal(line, &e) != nil {
			break
		}
		entries = append(entries, e)
		good += int64(len(line))
	}
	if err := f.Truncate(good); err != nil {
		f.Close()
		return nil, err
	}
	if _, err := f.Seek(good, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	st.journal = f
	return entries, syncDir(st.dir)
}

// write appends one entry's line to the journal and returns its sequence number. It is
// on disk once waitDurable(seq) returns.
func (st *Store) write(line []byte) (uint64, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if _, err := st.journal.Write(append(line, '\n')); err != nil {
		return 0, err
	}
	st.written++
	return st.written, nil
}

// seq is the sequence number of the latest entry written.
func (st *Store) seq() uint64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.written
}

// waitDurable returns once every entry up to seq is on disk.
func (st *Store) waitDurable(seq uint64) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	for st.durable < seq {
		if st.syncing {
			st.synced.Wait()
			continue
		}
		st.syncing = true
		target, f := st.written, st.journal
		st.mu.Unlock()
		err := f.Sync()
		st.mu.Lock()
		st.syncing = false
		st.synced.Broadcast()
		if err != nil {
			return err
		}
		if target > st.durable {
			st.durable = target
		}
	}
	return nil
}

// rebase makes doc (an export document) the new snapshot with an empty journal.
func (st *Store) rebase(doc []byte) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	for st.syncing {
		st.synced.Wait()
	}
	next := st.gen + 1
	tmp := st.snapshotPath() + ".tmp"
	if err := writeSynced(tmp, snapshotBytes(next, doc)); err != nil {
		return err
	}
	if err := writeSynced(st.journalPath(next), nil); err != nil {
		return err
	}
	if err := os.Rename(tmp, st.snapshotPath()); err != nil {
		return err
	}
	if err := syncDir(st.dir); err != nil {
		return err
	}
	old := st.gen
	st.journal.Close()
	st.gen = next
	if _, err := st.openJournal(); err != nil {
		return err
	}
	os.Remove(st.journalPath(old))
	st.durable = st.written // everything before is in the snapshot
	st.synced.Broadcast()
	return nil
}

func snapshotBytes(gen int64, doc []byte) []byte {
	out := make([]byte, 0, len(doc)+40)
	out = append(out, fmt.Sprintf(`{"gen":%d,"doc":`, gen)...)
	out = append(out, doc...)
	return append(out, '}')
}

func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

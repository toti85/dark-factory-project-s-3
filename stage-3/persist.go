package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Durability (§2): the state is a reset base plus a log of journaled commands. The base and
// the log up to the last reset or import live in snapshot.json; commands accepted since then
// are appended to journal-<gen>.log and fsynced before the response is sent. A snapshot is
// replaced atomically (write, fsync, rename, fsync dir), and the journal it belongs to is
// named by its generation, so a crash at any point leaves a consistent pair.

// exportFormat is this service's export. Exports of the stage-1 and stage-2 services are
// imported too: their commands are replayed in the mode of the service that ran them, so
// their stored responses repeat exactly.
const (
	exportFormat = "exposure-export-v3"
	stage2Format = "exposure-export-v2"
	stage1Format = "exposure-export-v1"
)

// Entry is one journaled command.
type Entry struct {
	Caller string          `json:"c"`
	Path   string          `json:"p"`
	Key    string          `json:"k"`
	Body   json.RawMessage `json:"b"`
	Plan   json.RawMessage `json:"r,omitempty"` // the upgrades a stage-3 plan made
}

// Doc is the export document (§13) and the snapshot content: a reset base, then the
// commands run by a stage-1 service, by a stage-2 service, and by this one.
type Doc struct {
	Format   string          `json:"format"`
	Base     json.RawMessage `json:"base"`
	Stage1   []Entry         `json:"stage1"`
	Stage2   []Entry         `json:"stage2"`
	Log      []Entry         `json:"log"`
	Checksum string          `json:"checksum"`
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

func docChecksum(base json.RawMessage, s1, s2, log []Entry) string {
	return sha(struct {
		F  string          `json:"f"`
		B  json.RawMessage `json:"b"`
		S1 []Entry         `json:"s1"`
		S2 []Entry         `json:"s2"`
		L  []Entry         `json:"l"`
	}{exportFormat, base, nonNil(s1), nonNil(s2), nonNil(log)})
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

func newDoc(base json.RawMessage, s1, s2, log []Entry) *Doc {
	s1, s2, log = nonNil(s1), nonNil(s2), nonNil(log)
	return &Doc{Format: exportFormat, Base: base, Stage1: s1, Stage2: s2, Log: log,
		Checksum: docChecksum(base, s1, s2, log)}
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

// parseDoc accepts only a document this service, the stage-2 or the stage-1 service produced.
func parseDoc(raw []byte) (*Doc, error) {
	var probe struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, err
	}
	switch probe.Format {
	case exportFormat:
		var d Doc
		if decodeStrict(raw, &d) != nil || d.Base == nil || d.Stage1 == nil || d.Stage2 == nil || d.Log == nil ||
			d.Checksum != docChecksum(d.Base, d.Stage1, d.Stage2, d.Log) {
			return nil, errNotOurs
		}
		return &d, nil
	case stage2Format:
		var d stage2Doc
		if decodeStrict(raw, &d) != nil || d.Base == nil || d.Legacy == nil || d.Log == nil ||
			d.Checksum != stage2Checksum(d.Base, d.Legacy, d.Log) {
			return nil, errNotOurs
		}
		return newDoc(d.Base, d.Legacy, d.Log, nil), nil
	case stage1Format:
		var d stage1Doc
		if decodeStrict(raw, &d) != nil || d.Base == nil || d.Log == nil || d.Checksum != stage1Checksum(d.Base, d.Log) {
			return nil, errNotOurs
		}
		return newDoc(d.Base, d.Log, nil, nil), nil
	}
	return nil, errNotOurs
}

type snapshotFile struct {
	Gen int64 `json:"gen"`
	Doc *Doc  `json:"doc"`
}

// Store owns the data directory.
type Store struct {
	dir     string
	gen     int64
	journal *os.File
}

// openStore loads the snapshot (nil when there is none) and the journal entries after it.
func openStore(dir string) (*Store, *Doc, []Entry, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, nil, err
	}
	st := &Store{dir: dir}
	var doc *Doc
	raw, err := os.ReadFile(st.snapshotPath())
	switch {
	case err == nil:
		var sf snapshotFile
		if err := json.Unmarshal(raw, &sf); err != nil || sf.Doc == nil {
			return nil, nil, nil, fmt.Errorf("snapshot unreadable: %v", err)
		}
		st.gen, doc = sf.Gen, sf.Doc
	case !os.IsNotExist(err):
		return nil, nil, nil, err
	}
	entries, err := st.openJournal()
	if err != nil {
		return nil, nil, nil, err
	}
	return st, doc, entries, nil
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
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadBytes('\n')
		if err == io.EOF || err != nil {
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

// append journals one entry durably.
func (st *Store) append(e Entry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := st.journal.Write(append(line, '\n')); err != nil {
		return err
	}
	return st.journal.Sync()
}

// rebase makes doc the new snapshot with an empty journal.
func (st *Store) rebase(doc *Doc) error {
	next := st.gen + 1
	raw, err := json.Marshal(snapshotFile{Gen: next, Doc: doc})
	if err != nil {
		return err
	}
	tmp := st.snapshotPath() + ".tmp"
	if err := writeSynced(tmp, raw); err != nil {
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
	return nil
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

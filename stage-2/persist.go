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

// exportFormat is this service's export; stage1Format is the stage-1 service's, which
// import also accepts (stage 2, "Upgrades"): its log is replayed in the stage-1 shape.
const (
	exportFormat = "exposure-export-v2"
	stage1Format = "exposure-export-v1"
)

// Entry is one journaled command.
type Entry struct {
	Caller string          `json:"c"`
	Path   string          `json:"p"`
	Key    string          `json:"k"`
	Body   json.RawMessage `json:"b"`
}

// Doc is the export document (§13) and the snapshot content: a reset base, the commands
// of an imported stage-1 export (Legacy), then this service's commands (Log).
type Doc struct {
	Format   string          `json:"format"`
	Base     json.RawMessage `json:"base"`
	Legacy   []Entry         `json:"legacy"`
	Log      []Entry         `json:"log"`
	Checksum string          `json:"checksum"`
}

// stage1Doc is the export document of the stage-1 service.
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

func docChecksum(base json.RawMessage, legacy, log []Entry) string {
	payload, _ := json.Marshal(struct {
		F string          `json:"f"`
		B json.RawMessage `json:"b"`
		G []Entry         `json:"g"`
		L []Entry         `json:"l"`
	}{exportFormat, base, nonNil(legacy), nonNil(log)})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// stage1Checksum is the stage-1 service's document checksum.
func stage1Checksum(base json.RawMessage, log []Entry) string {
	payload, _ := json.Marshal(struct {
		F string          `json:"f"`
		B json.RawMessage `json:"b"`
		L []Entry         `json:"l"`
	}{stage1Format, base, nonNil(log)})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func newDoc(base json.RawMessage, legacy, log []Entry) *Doc {
	legacy, log = nonNil(legacy), nonNil(log)
	return &Doc{Format: exportFormat, Base: base, Legacy: legacy, Log: log,
		Checksum: docChecksum(base, legacy, log)}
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

// parseDoc accepts only a document this service or the stage-1 service produced.
func parseDoc(raw []byte) (*Doc, error) {
	var d Doc
	if decodeStrict(raw, &d) == nil && d.Format == exportFormat {
		if d.Base == nil || d.Legacy == nil || d.Log == nil || d.Checksum != docChecksum(d.Base, d.Legacy, d.Log) {
			return nil, errors.New("not an intact export document")
		}
		return &d, nil
	}
	var old stage1Doc
	if err := decodeStrict(raw, &old); err != nil {
		return nil, err
	}
	if old.Format != stage1Format || old.Base == nil || old.Log == nil || old.Checksum != stage1Checksum(old.Base, old.Log) {
		return nil, errors.New("not an intact export document")
	}
	return newDoc(old.Base, old.Log, nil), nil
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

package main

import (
	"encoding/json"
	"runtime"
	"strings"
	"sync/atomic"
)

// decodedLog is a log of journal entries being decoded by background workers, chunk by
// chunk in log order, so a replay can start on the first chunks while later ones decode.
// Workers also pre-parse scans, which are most of a long log.
type decodedLog struct {
	entries []Entry
	scans   []Command // pre-parsed scans; nil for other entries
	lines   [][]byte  // each entry as written to the journal, when decoded from raw lines
	hashed  [][]byte  // each entry in canonical form (hashLine), likewise
	failed  []bool
	ready   []chan struct{} // closed when a chunk is decoded
}

const decodeChunk = 256

// decodeLog starts decoding: from raw JSON lines when raws is not nil, otherwise from
// already decoded entries.
func decodeLog(entries []Entry, raws []json.RawMessage) *decodedLog {
	n := len(entries)
	if raws != nil {
		n = len(raws)
	}
	l := &decodedLog{entries: entries, scans: make([]Command, n), failed: make([]bool, n),
		ready: make([]chan struct{}, (n+decodeChunk-1)/decodeChunk)}
	if raws != nil {
		l.entries = make([]Entry, n)
		l.lines, l.hashed = make([][]byte, n), make([][]byte, n)
	}
	for c := range l.ready {
		l.ready[c] = make(chan struct{})
	}
	var next int64 = -1
	workers := runtime.GOMAXPROCS(0)
	for w := 0; w < workers; w++ {
		go func() {
			for {
				c := int(atomic.AddInt64(&next, 1))
				if c >= len(l.ready) {
					return
				}
				for i := c * decodeChunk; i < n && i < (c+1)*decodeChunk; i++ {
					l.decode(i, raws)
				}
				close(l.ready[c])
			}
		}()
	}
	return l
}

func (l *decodedLog) decode(i int, raws []json.RawMessage) {
	if raws != nil {
		if json.Unmarshal(raws[i], &l.entries[i]) != nil {
			l.failed[i] = true
			return
		}
		l.lines[i] = entryLine(l.entries[i])
		if l.entries[i].Body != nil {
			l.hashed[i] = hashLine(l.entries[i])
		} else {
			l.hashed[i] = l.lines[i] // already canonical
		}
	}
	e := &l.entries[i]
	segs := strings.Split(strings.Trim(e.Path, "/"), "/")
	if len(segs) != 3 || segs[0] != "deployments" || segs[2] != "scans" {
		return
	}
	var cmd Command
	var err error
	if e.Scan != "" {
		cmd, err = decodeScan(segs[1], e.Scan)
	} else {
		cmd, err = parseJournaledScan(segs[1], e.Body)
	}
	if err == nil {
		l.scans[i] = cmd
	}
}

func (l *decodedLog) len() int { return len(l.failed) }

// at waits for entry i and returns it with its pre-parsed scan, if any; ok is false when it
// could not be decoded.
func (l *decodedLog) at(i int) (Entry, Command, bool) {
	<-l.ready[i/decodeChunk]
	return l.entries[i], l.scans[i], !l.failed[i]
}

// wait waits for every entry.
func (l *decodedLog) wait() {
	for _, c := range l.ready {
		<-c
	}
}

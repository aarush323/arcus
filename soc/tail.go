package soc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/aarush323/zscalerthon/internal/audit"
)

// tailer follows the audit log strictly read-only. It replays archived
// segments at startup and tracks completed segments plus a high-water sequence
// number so rotation never re-reads completed archives or double-emits seen
// records. Incomplete final lines are held until they are newline-terminated.
type tailer struct {
	path    string
	dir     string
	onLine  func([]byte)
	onReset func() // called when the active file is replaced or truncated
	period  time.Duration

	active            *os.FileInfo
	offset            int64
	pending           []byte
	highWaterSeq      int64
	completedSegments map[string]bool
}

func newTailer(path string, onLine func([]byte), onReset func()) *tailer {
	return &tailer{
		path:              path,
		dir:               filepath.Dir(path),
		onLine:            onLine,
		onReset:           onReset,
		period:            100 * time.Millisecond,
		completedSegments: make(map[string]bool),
	}
}

// Run replays history and then follows the active segment until ctx is done.
func (t *tailer) Run(ctx context.Context) error {
	if err := t.replayAll(); err != nil {
		// A log may not exist yet at startup; keep polling for it.
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	ticker := time.NewTicker(t.period)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := t.poll(); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
}

// replayAll reads unread archived audit segments and the active segment.
// Archived segments already read through EOF are skipped via completedSegments,
// and emitLine enforces highWaterSeq so rotation never replays old records.
func (t *tailer) replayAll() error {
	paths, err := auditSegments(t.dir)
	if err != nil {
		return err
	}
	activeClean := filepath.Clean(t.path)
	var activePath string
	t.offset = 0
	t.pending = nil
	for _, p := range paths {
		if filepath.Clean(p) == activeClean {
			activePath = p
			continue
		}
		base := filepath.Base(p)
		if t.completedSegments[base] {
			continue
		}
		t.pending = nil
		if err := t.readLine(p, 0, true); err != nil {
			return err
		}
		t.completedSegments[base] = true
	}
	// Read the active segment last so t.offset and t.pending track only t.path.
	t.offset = 0
	t.pending = nil
	if activePath != "" {
		if err := t.readLine(activePath, 0, true); err != nil {
			return err
		}
	}
	// readLine already recorded the exact read offset and any incomplete trailing line
	// for the active segment; reset if the active file is not present.
	if info, err := os.Stat(t.path); err == nil {
		t.active = &info
	} else {
		t.active = nil
		t.offset = 0
		t.pending = nil
	}
	return nil
}

func (t *tailer) poll() error {
	info, err := os.Stat(t.path)
	if errors.Is(err, fs.ErrNotExist) {
		t.active = nil
		t.offset = 0
		t.pending = nil
		return err
	}
	if err != nil {
		return err
	}
	rotated := t.active == nil || !os.SameFile(*t.active, info)
	if rotated || info.Size() < t.offset {
		// New file (rename + create), or truncation: replay every segment and
		// then resume at the end of the new active file.
		if err := t.replayAll(); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if t.onReset != nil {
			t.onReset()
		}
		return nil
	}
	if info.Size() == t.offset {
		return nil
	}
	return t.readLine(t.path, t.offset, false)
}

const tailChunkBytes = 4 << 20

// readLine reads all available bytes from offset in bounded chunks (supporting full 64 MiB
// segments without truncation), emits every complete newline-terminated line, and advances
// t.offset strictly by bytes read from disk while retaining only an incomplete trailing line.
// When dedupe is true (startup/resync/rotation replay), records with seq <= highWaterSeq are suppressed.
func (t *tailer) readLine(path string, offset int64, dedupe bool) error {
	f, err := os.Open(path) // read-only: the dashboard never writes to the log
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	chunk := make([]byte, tailChunkBytes)
	curOffset := offset
	for {
		n, rerr := f.Read(chunk)
		if n > 0 {
			curOffset += int64(n)
			buf := make([]byte, 0, len(t.pending)+n)
			buf = append(buf, t.pending...)
			buf = append(buf, chunk[:n]...)

			lastNL := bytes.LastIndexByte(buf, '\n')
			if lastNL < 0 {
				if len(buf) > audit.MaxRecordBytes {
					// Bound memory on a corrupted line with no newline.
					t.pending = nil
				} else {
					t.pending = buf
				}
			} else {
				for _, line := range bytes.Split(buf[:lastNL], []byte{'\n'}) {
					if len(line) == 0 {
						continue
					}
					t.emitLine(line, dedupe)
				}
				rem := buf[lastNL+1:]
				if len(rem) > audit.MaxRecordBytes {
					t.pending = nil
				} else if len(rem) > 0 {
					t.pending = append([]byte(nil), rem...)
				} else {
					t.pending = nil
				}
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			t.offset = curOffset
			return rerr
		}
	}
	t.offset = curOffset
	return nil
}

// emitLine advances highWaterSeq on emission and, during replay/resync (dedupe=true),
// suppresses any parsed record whose sequence number was already emitted.
func (t *tailer) emitLine(line []byte, dedupe bool) {
	var rec struct {
		Seq int64 `json:"seq"`
	}
	if json.Unmarshal(line, &rec) == nil && rec.Seq > 0 {
		if dedupe && rec.Seq <= t.highWaterSeq {
			return
		}
		if rec.Seq > t.highWaterSeq {
			t.highWaterSeq = rec.Seq
		}
	}
	t.onLine(line)
}

// auditSegments lists rotated segments first and the active segment last.
func auditSegments(dir string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "audit*.jsonl"))
	if err != nil {
		return nil, err
	}
	var segments []string
	for _, p := range matches {
		info, err := os.Stat(p)
		if err == nil && !info.IsDir() {
			segments = append(segments, p)
		}
	}
	sort.Strings(segments)
	return segments, nil
}

// decodeRecord ignores unknown JSON fields and never logs the raw line: the
// dashboard consumes only the audited, redacted fields it needs.
func decodeRecord(line []byte) (audit.Record, bool) {
	var r audit.Record
	if err := json.Unmarshal(line, &r); err != nil {
		return audit.Record{}, false
	}
	if r.Seq <= 0 {
		return audit.Record{}, false
	}
	return r, true
}

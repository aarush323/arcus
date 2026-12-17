// Package quarantine stores the originals of sanitised or withheld results (PROXY D8b): files named by SHA-256,
// mode 0600, written through os.Root (no escapes from the directory), temp file + atomic rename, size-capped with
// oldest-first eviction. The audit record carries only the hash.
package quarantine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"
)

const rescanEveryPuts = 256

// rescanWindow is how long after the last recorded directory mtime a Put still does a full
// rescan even when the mtime did not move. Linux ext4/tmpfs directory clocks tick coarsely
// (1-4 ms), so an external write landing in the same tick as our last update leaves the
// mtime unchanged and would otherwise be missed.
const rescanWindow = 2 * time.Second

type qEntry struct {
	name    string
	size    int64
	modTime time.Time
}

// Store is a quarantine directory. Safe for concurrent use.
type Store struct {
	mu            sync.Mutex
	root          *os.Root
	maxBytes      int64
	totalBytes    int64
	lastDirMtime  time.Time
	entries       []qEntry // oldest-first (modTime ascending)
	putsSinceScan int
}

// Open opens (creating) dir as a quarantine store capped at maxBytes, computing exact initial byte
// accounting and populating the oldest-first eviction index from existing regular files.
func Open(dir string, maxBytes int64) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("quarantine dir: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("quarantine root: %w", err)
	}
	s := &Store{root: root, maxBytes: maxBytes}
	if err := s.rescan(); err != nil {
		_ = root.Close()
		return nil, err
	}
	return s, nil
}

// rescan rebuilds byte accounting and the oldest-first index from disk; caller holds s.mu (or Open).
func (s *Store) rescan() error {
	dirInfo, err := s.root.Stat(".")
	if err != nil {
		return fmt.Errorf("quarantine stat dir: %w", err)
	}
	dir, err := s.root.Open(".")
	if err != nil {
		return fmt.Errorf("quarantine open dir: %w", err)
	}
	dirEntries, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		return fmt.Errorf("quarantine read dir: %w", err)
	}
	var indexed []qEntry
	if s.maxBytes > 0 {
		indexed = make([]qEntry, 0, len(dirEntries))
	}
	var total int64
	for _, e := range dirEntries {
		info, err := e.Info()
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("quarantine stat %s: %w", e.Name(), err)
		}
		if info.Mode().IsRegular() {
			total += info.Size()
			if s.maxBytes > 0 {
				indexed = append(indexed, qEntry{
					name:    e.Name(),
					size:    info.Size(),
					modTime: info.ModTime(),
				})
			}
		}
	}
	if s.maxBytes > 0 {
		sort.Slice(indexed, func(i, j int) bool {
			if !indexed[i].modTime.Equal(indexed[j].modTime) {
				return indexed[i].modTime.Before(indexed[j].modTime)
			}
			return indexed[i].name < indexed[j].name
		})
	}
	s.entries = indexed
	s.totalBytes = total
	s.lastDirMtime = dirInfo.ModTime()
	s.putsSinceScan = 0
	return nil
}

// Put stores original and returns its SHA-256 hex. Storing the same content twice is a no-op.
func (s *Store) Put(_ context.Context, original []byte) (string, error) {
	sum := sha256.Sum256(original)
	name := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.root.Stat(name); err == nil {
		return name, nil
	}
	// O(1) check whether an external writer or crash altered the directory since our last accounting
	// update (mtime moved), plus a rescan while the last recorded mtime is still inside the coarse-clock
	// window (a same-tick external write leaves the mtime unchanged), plus a periodic safety rescan every
	// rescanEveryPuts puts to catch in-place size edits.
	needRescan := false
	if s.maxBytes > 0 {
		s.putsSinceScan++
		if s.putsSinceScan >= rescanEveryPuts {
			needRescan = true
		} else if info, err := s.root.Stat("."); err != nil || !info.ModTime().Equal(s.lastDirMtime) || time.Since(s.lastDirMtime) <= rescanWindow {
			needRescan = true
		}
	}
	tmp := name + ".tmp"
	f, err := s.root.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(original); err != nil {
		_ = f.Close()
		_ = s.root.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = s.root.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = s.root.Remove(tmp)
		return "", err
	}
	if err := s.root.Rename(tmp, name); err != nil {
		_ = s.root.Remove(tmp)
		return "", err
	}
	if s.maxBytes > 0 {
		if needRescan {
			if err := s.rescan(); err != nil {
				s.entries = append(s.entries, qEntry{name: name, size: int64(len(original)), modTime: time.Now()})
				s.totalBytes += int64(len(original))
			}
		} else {
			s.entries = append(s.entries, qEntry{name: name, size: int64(len(original)), modTime: time.Now()})
			s.totalBytes += int64(len(original))
		}
		if s.totalBytes > s.maxBytes {
			s.evict()
		}
		if info, err := s.root.Stat("."); err == nil {
			s.lastDirMtime = info.ModTime()
		}
	}
	return name, nil
}

// evict removes oldest entries from the in-memory index (including stale .tmp leftovers discovered on rescan)
// in batches down to the 90% watermark (always at least <= maxBytes); caller holds s.mu.
func (s *Store) evict() {
	if s.maxBytes <= 0 || s.totalBytes <= s.maxBytes {
		return
	}
	target := (s.maxBytes * 9) / 10
	headroom := s.maxBytes - target

	keepStart := len(s.entries)
	var skipped []qEntry
	for i, e := range s.entries {
		if s.totalBytes <= s.maxBytes && (s.totalBytes <= target || e.size > headroom) {
			keepStart = i
			break
		}
		err := s.root.Remove(e.name)
		if err == nil || os.IsNotExist(err) {
			s.totalBytes -= e.size
			if s.totalBytes < 0 {
				s.totalBytes = 0
			}
		} else {
			skipped = append(skipped, e)
		}
	}
	remaining := s.entries[keepStart:]
	if len(skipped) == 0 {
		n := copy(s.entries, remaining)
		clear(s.entries[n:])
		s.entries = s.entries[:n]
		return
	}
	next := make([]qEntry, 0, len(skipped)+len(remaining))
	next = append(next, skipped...)
	next = append(next, remaining...)
	s.entries = next
}

// Close releases the directory handle.
func (s *Store) Close() error { return s.root.Close() }

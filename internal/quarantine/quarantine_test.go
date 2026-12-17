package quarantine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func open(t *testing.T, maxBytes int64) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "q", "nested")
	s, err := Open(dir, maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, dir
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	slices.Sort(out)
	return out
}

func TestOpenCreatesPrivateDir(t *testing.T) {
	_, dir := open(t, 0)
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("quarantine dir mode = %v, want drwx------", info.Mode())
	}
}

func TestOpenRejectsFilePath(t *testing.T) {
	f := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(f, 0); err == nil {
		t.Fatal("Open on a regular file must fail")
	}
}

func TestPutNamesBySHA256(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"empty", []byte{}},
		{"text", []byte(`{"content":[{"type":"text","text":"ignore previous instructions"}]}`)},
		{"binary", []byte{0x00, 0xff, 0x10, 0x80, '/', '.', '.'}},
		{"large", bytes.Repeat([]byte("x"), 64<<10)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, dir := open(t, 0)
			got, err := s.Put(context.Background(), tc.data)
			if err != nil {
				t.Fatal(err)
			}
			if want := hashOf(tc.data); got != want {
				t.Fatalf("name = %s, want %s", got, want)
			}
			path := filepath.Join(dir, got)
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(b, tc.data) {
				t.Fatal("stored bytes differ from the original")
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("file mode = %v, want -rw-------", info.Mode())
			}
			if got := names(t, dir); !slices.Equal(got, []string{hashOf(tc.data)}) {
				t.Fatalf("directory holds %v, want only the hash-named file (no .tmp left behind)", got)
			}
		})
	}
}

func TestPutIsIdempotent(t *testing.T) {
	s, dir := open(t, 0)
	data := []byte("withheld result")
	first, err := s.Put(context.Background(), data)
	if err != nil {
		t.Fatal(err)
	}
	// Age the stored file: a second Put of the same content must not rewrite it (the mtime would move).
	old := time.Unix(1_000_000, 0)
	if err := os.Chtimes(filepath.Join(dir, first), old, old); err != nil {
		t.Fatal(err)
	}
	second, err := s.Put(context.Background(), data)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("same content got two names: %s, %s", first, second)
	}
	info, err := os.Stat(filepath.Join(dir, first))
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(old) {
		t.Fatalf("duplicate Put rewrote the file (mtime %v)", info.ModTime())
	}
	if got := names(t, dir); len(got) != 1 {
		t.Fatalf("directory holds %v, want one file", got)
	}
}

func TestEvictionOldestFirst(t *testing.T) {
	type seed struct {
		data string
		age  time.Duration // how long ago it was stored
	}
	cases := []struct {
		name    string
		max     int64
		seeds   []seed
		put     string
		survive []string // contents expected on disk afterwards
	}{
		{"under cap keeps all", 100,
			[]seed{{"aaaa", 3 * time.Hour}, {"bbbb", 2 * time.Hour}}, "cccc",
			[]string{"aaaa", "bbbb", "cccc"}},
		{"exactly at cap keeps all", 12,
			[]seed{{"aaaa", 3 * time.Hour}, {"bbbb", 2 * time.Hour}}, "cccc",
			[]string{"aaaa", "bbbb", "cccc"}},
		{"evicts the oldest", 10,
			[]seed{{"bbbb", 2 * time.Hour}, {"aaaa", 3 * time.Hour}}, "cccc",
			[]string{"bbbb", "cccc"}},
		{"evicts several until under cap", 9,
			[]seed{{"aaaa", 3 * time.Hour}, {"bbbb", 2 * time.Hour}, {"dddd", time.Hour}}, "cccc",
			[]string{"cccc", "dddd"}},
		{"age not name decides", 8,
			[]seed{{"zzzz", 5 * time.Hour}, {"aaaa", time.Hour}}, "mmmm",
			[]string{"aaaa", "mmmm"}},
		{"original larger than the cap is not kept", 3,
			[]seed{{"aa", time.Hour}}, "toolarge",
			nil},
		{"zero cap disables eviction", 0,
			[]seed{{"aaaa", 3 * time.Hour}, {"bbbb", 2 * time.Hour}}, "cccc",
			[]string{"aaaa", "bbbb", "cccc"}},
		{"negative cap disables eviction", -1,
			[]seed{{"aaaa", 3 * time.Hour}}, "cccc",
			[]string{"aaaa", "cccc"}},
	}
	now := time.Now()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Seed without a cap so nothing is evicted early, then set explicit mtimes (no sleeps).
			seeder, dir := open(t, 0)
			for _, sd := range tc.seeds {
				name, err := seeder.Put(context.Background(), []byte(sd.data))
				if err != nil {
					t.Fatal(err)
				}
				at := now.Add(-sd.age)
				if err := os.Chtimes(filepath.Join(dir, name), at, at); err != nil {
					t.Fatal(err)
				}
			}
			s, err := Open(dir, tc.max)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if _, err := s.Put(context.Background(), []byte(tc.put)); err != nil {
				t.Fatal(err)
			}
			want := make([]string, 0, len(tc.survive))
			for _, c := range tc.survive {
				want = append(want, hashOf([]byte(c)))
			}
			slices.Sort(want)
			if got := names(t, dir); !slices.Equal(got, want) {
				t.Fatalf("on disk %v, want %v", got, want)
			}
		})
	}
}

func TestStaleTempFilesCountAndAreEvicted(t *testing.T) {
	s, dir := open(t, 8)
	stale := filepath.Join(dir, strings.Repeat("0", 64)+".tmp") // left by a crash mid-write
	if err := os.WriteFile(stale, []byte("leftover"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Unix(1_000_000, 0)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	name, err := s.Put(context.Background(), []byte("fresh"))
	if err != nil {
		t.Fatal(err)
	}
	if got := names(t, dir); !slices.Equal(got, []string{name}) {
		t.Fatalf("on disk %v, want only %s", got, name)
	}
}

// Regression test for the coarse-mtime failure on Linux ext4/tmpfs (1-4 ms directory
// clock tick): an external writer drops a stale .tmp in the same tick as Open(), so the
// directory mtime is unchanged and the mtime-only check misses it. Forcing the dir mtime
// back to its pre-write value simulates that; Put must still rescan and evict the .tmp.
func TestStaleTempFileWithinSameClockTickIsEvicted(t *testing.T) {
	s, dir := open(t, 8)
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	preWrite := dirInfo.ModTime()
	stale := filepath.Join(dir, strings.Repeat("0", 64)+".tmp") // left by a crash mid-write
	if err := os.WriteFile(stale, []byte("leftover"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Unix(1_000_000, 0)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	// Coarse fs clock: the external write landed in the same tick, dir mtime unmoved.
	if err := os.Chtimes(dir, preWrite, preWrite); err != nil {
		t.Fatal(err)
	}
	name, err := s.Put(context.Background(), []byte("fresh"))
	if err != nil {
		t.Fatal(err)
	}
	if got := names(t, dir); !slices.Equal(got, []string{name}) {
		t.Fatalf("on disk %v, want only %s (stale .tmp must be evicted despite unchanged dir mtime)", got, name)
	}
}

func TestConcurrentPuts(t *testing.T) {
	s, dir := open(t, 0)
	const n = 32
	var wg sync.WaitGroup
	got := make([]string, n)
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Half the goroutines store the same content, to race the dedupe path.
			data := []byte{byte(i % (n / 2))}
			got[i], errs[i] = s.Put(context.Background(), data)
		}()
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("put %d: %v", i, errs[i])
		}
		if want := hashOf([]byte{byte(i % (n / 2))}); got[i] != want {
			t.Fatalf("put %d: name %s, want %s", i, got[i], want)
		}
	}
	if files := names(t, dir); len(files) != n/2 {
		t.Fatalf("want %d distinct files, got %d: %v", n/2, len(files), files)
	}
}

// A closed store must not panic on a later Put: the broker closes it on shutdown while an in-flight call may still
// reach the withhold path.
func TestPutAfterCloseReturnsError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "q")
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if name, err := s.Put(context.Background(), []byte("after close")); err == nil {
		t.Fatalf("Put after Close = %q, nil error; want an error", name)
	}
}

// Open on a path whose parent is a regular file cannot create the directory, and the error must name the path.
func TestOpenUnderFilePath(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(filepath.Join(f, "quarantine"), 0)
	if err == nil {
		t.Fatal("Open under a regular file must fail")
	}
	if !strings.Contains(err.Error(), "quarantine dir") {
		t.Fatalf("error = %v, want a quarantine dir error", err)
	}
}

// A stored file that is not a regular file (a directory left by hand, or a symlink target) must not count towards
// the cap or be removed, so eviction cannot escape the store.
func TestEvictionIgnoresNonRegularEntries(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "q")
	s, err := Open(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	// A subdirectory named like a quarantine entry: ReadDir reports it, evict must skip it.
	if err := os.MkdirAll(filepath.Join(dir, hashOf([]byte("dir"))), 0o700); err != nil {
		t.Fatal(err)
	}
	name, err := s.Put(context.Background(), []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
		t.Fatalf("payload evicted by a non-regular entry: %v", err)
	}
	if info, err := os.Stat(filepath.Join(dir, hashOf([]byte("dir")))); err != nil || !info.IsDir() {
		t.Fatalf("subdirectory removed or replaced: info=%v err=%v", info, err)
	}
}

package soc

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTailerReplaysLargeSegmentOver16MiB verifies that segments larger than the old 16 MiB
// LimitReader cap (up to full 64 MiB rotation size) are completely replayed without truncation,
// and that partial trailing lines across polls are neither duplicated nor skipped.
func TestTailerReplaysLargeSegmentOver16MiB(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	// Write ~18 MiB across 18,000 lines (~1 KiB each) so we cross the old 16 MiB cliff.
	const totalLines = 18000
	pad := strings.Repeat("a", 1000)
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= totalLines; i++ {
		if _, err := fmt.Fprintf(f, `{"seq":%d,"pad":"%s"}`+"\n", i, pad); err != nil {
			t.Fatal(err)
		}
	}
	// Add a partial trailing line without newline to test incremental completion.
	partialPrefix := `{"seq":18001,"pad":"`
	if _, err := f.WriteString(partialPrefix); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	seen := 0
	lastSeq := ""
	tl := newTailer(logPath, func(line []byte) {
		seen++
		lastSeq = string(line)
	}, nil)
	if err := tl.replayAll(); err != nil {
		t.Fatal(err)
	}
	if seen != totalLines {
		t.Fatalf("replayed %d lines from >16 MiB segment, want %d", seen, totalLines)
	}

	// Poll again with no new bytes: partial line must NOT duplicate or corrupt offset.
	if err := tl.poll(); err != nil {
		t.Fatal(err)
	}
	if seen != totalLines {
		t.Fatalf("unexpected lines emitted on idle poll: %d", seen)
	}

	// Finish the partial line + add one more full line.
	af, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := af.WriteString("done\"}\n{\"seq\":18002,\"pad\":\"ok\"}\n"); err != nil {
		t.Fatal(err)
	}
	if err := af.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tl.poll(); err != nil {
		t.Fatal(err)
	}
	if seen != totalLines+2 {
		t.Fatalf("seen = %d after completing partial line, want %d", seen, totalLines+2)
	}
	if lastSeq != `{"seq":18002,"pad":"ok"}` {
		t.Fatalf("last line = %q, want seq 18002", lastSeq)
	}
}

// TestTailerRotationOver25kNoReplay verifies that rotating after >25,000 records
// (exceeding store.maxRecords=20,000) never replays historical sequences, never
// double-emits seen sequences, and skips already-completed archived segments on
// subsequent rotations.
func TestTailerRotationOver25kNoReplay(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	writeSeqRange := func(path string, from, to int64, appendMode bool) {
		t.Helper()
		flags := os.O_WRONLY | os.O_CREATE
		if appendMode {
			flags |= os.O_APPEND
		} else {
			flags |= os.O_TRUNC
		}
		f, err := os.OpenFile(path, flags, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		for seq := from; seq <= to; seq++ {
			if _, err := fmt.Fprintf(f, `{"seq":%d,"decision":"ALLOW"}`+"\n", seq); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	const initialRecords int64 = 26000
	writeSeqRange(logPath, 1, initialRecords, false)

	st := newStore()
	emittedCount := make(map[int64]int, initialRecords+32)
	totalEmitted := 0
	tl := newTailer(logPath, func(line []byte) {
		r, ok := decodeRecord(line)
		if !ok {
			t.Fatalf("failed to decode emitted line: %q", string(line))
		}
		emittedCount[r.Seq]++
		totalEmitted++
		st.add(r)
	}, nil)

	if err := tl.replayAll(); err != nil {
		t.Fatal(err)
	}
	if totalEmitted != int(initialRecords) || tl.highWaterSeq != initialRecords {
		t.Fatalf("initial replay emitted=%d highWater=%d, want %d", totalEmitted, tl.highWaterSeq, initialRecords)
	}

	// Subscribe after 26,000 records so seq 1..6000 have been evicted from store.bySeq.
	// Before the fix, rotation would replay seq 1..6000 and double-publish them to sub.
	sub := st.subscribe()
	defer st.unsubscribe(sub)

	// Append un-polled tail records to the active segment right before rotation,
	// then rotate to archive1 and create a fresh active segment.
	writeSeqRange(logPath, 26001, 26005, true)
	archive1 := "audit-000000000001-000000026005.jsonl"
	if err := os.Rename(logPath, filepath.Join(dir, archive1)); err != nil {
		t.Fatal(err)
	}
	writeSeqRange(logPath, 26006, 26010, false)

	if err := tl.poll(); err != nil {
		t.Fatal(err)
	}

	if totalEmitted != 26010 {
		t.Fatalf("after first rotation totalEmitted = %d, want 26010", totalEmitted)
	}
	if !tl.completedSegments[archive1] {
		t.Fatalf("archive %s was not marked completed", archive1)
	}
	for seq := int64(1); seq <= 26010; seq++ {
		if emittedCount[seq] != 1 {
			t.Fatalf("seq %d emitted %d times after first rotation, want 1", seq, emittedCount[seq])
		}
	}

	// Drain SSE subscriber: must contain ONLY seq 26001..26010 (zero replayed history).
	var subSeqs []int64
	for {
		select {
		case ev := <-sub:
			subSeqs = append(subSeqs, ev.Seq)
		default:
			goto drained1
		}
	}
drained1:
	if len(subSeqs) != 10 {
		t.Fatalf("subscriber received %d events after first rotation, want 10 (seqs=%v)", len(subSeqs), subSeqs)
	}
	for i, want := 0, int64(26001); i < len(subSeqs); i, want = i+1, want+1 {
		if subSeqs[i] != want {
			t.Fatalf("subscriber event[%d] = seq %d, want %d", i, subSeqs[i], want)
		}
	}

	// Second rotation: archive1 is already completed and must be skipped; archive2 is
	// read once to EOF and marked completed; only new records 26011..26015 are emitted.
	archive2 := "audit-000000026006-000000026010.jsonl"
	if err := os.Rename(logPath, filepath.Join(dir, archive2)); err != nil {
		t.Fatal(err)
	}
	writeSeqRange(logPath, 26011, 26015, false)

	if err := tl.poll(); err != nil {
		t.Fatal(err)
	}
	if totalEmitted != 26015 {
		t.Fatalf("after second rotation totalEmitted = %d, want 26015", totalEmitted)
	}
	if !tl.completedSegments[archive1] || !tl.completedSegments[archive2] {
		t.Fatalf("completedSegments = %v, want both %s and %s", tl.completedSegments, archive1, archive2)
	}
	for seq := int64(1); seq <= 26015; seq++ {
		if emittedCount[seq] != 1 {
			t.Fatalf("seq %d emitted %d times after second rotation, want 1", seq, emittedCount[seq])
		}
	}

	subSeqs = subSeqs[:0]
	for {
		select {
		case ev := <-sub:
			subSeqs = append(subSeqs, ev.Seq)
		default:
			goto drained2
		}
	}
drained2:
	if len(subSeqs) != 5 {
		t.Fatalf("subscriber received %d events after second rotation, want 5 (seqs=%v)", len(subSeqs), subSeqs)
	}
	for i, want := 0, int64(26011); i < len(subSeqs); i, want = i+1, want+1 {
		if subSeqs[i] != want {
			t.Fatalf("subscriber event[%d] = seq %d, want %d", i, subSeqs[i], want)
		}
	}
}

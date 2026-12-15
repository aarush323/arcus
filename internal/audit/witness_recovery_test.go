package audit

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// TestWitnessFailureRecoversAutomatically verifies that a transient witness outage flips Healthy()=false
// (fail closed) and then automatically recovers on the checkpoint ticker once the witness comes back,
// without staying permanently stuck unhealthy due to recordsSinceCheckpoint == 0.
func TestWitnessFailureRecoversAutomatically(t *testing.T) {
	dir := t.TempDir()
	brokerKey := filepath.Join(dir, "audit.key")
	brokerPub := filepath.Join(dir, "audit.pub")
	brokerSKey, brokerVKey, err := GenerateKeypair("zt-broker")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(brokerKey, []byte(brokerSKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(brokerPub, []byte(brokerVKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	witnessKey := filepath.Join(dir, "witness.key")
	witnessPub := filepath.Join(dir, "witness.pub")
	witnessSKey, witnessVKey, err := GenerateKeypair("zerotrust-witness-w1")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(witnessKey, []byte(witnessSKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(witnessPub, []byte(witnessVKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wSigner, err := LoadSigner(witnessKey)
	if err != nil {
		t.Fatal(err)
	}

	sockDir, err := os.MkdirTemp("/tmp", "ztw-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "w.sock")
	var failWitness atomic.Bool
	failWitness.Store(true)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				if !sc.Scan() {
					return
				}
				var req WitnessRequest
				if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
					return
				}
				if failWitness.Load() {
					_ = json.NewEncoder(c).Encode(WitnessResponse{OK: false, Error: "simulated outage"})
					return
				}
				// Cosign the checkpoint note.
				n, err := note.Open([]byte(req.Checkpoint), note.VerifierList())
				if err != nil {
					var unv *note.UnverifiedNoteError
					if err == nil || unv == nil {
						// Extract unverified note directly.
					}
					if u, ok := err.(*note.UnverifiedNoteError); ok && u.Note != nil {
						n = u.Note
					} else {
						return
					}
				}
				cosigned, err := note.Sign(&note.Note{Text: n.Text}, wSigner)
				if err != nil {
					return
				}
				// Extract the signature line ("— zerotrust-witness-w1 ...").
				lines := splitNonEmptyLines(cosigned)
				cosigLine := lines[len(lines)-1]
				_ = json.NewEncoder(c).Encode(WitnessResponse{OK: true, Cosignature: cosigLine})
			}(conn)
		}
	}()

	w, err := Open(WriterConfig{
		Path:               filepath.Join(dir, "audit.jsonl"),
		KeyPath:            brokerKey,
		CheckpointDir:      filepath.Join(dir, "checkpoints"),
		CheckpointRecords:  2,
		CheckpointInterval: 60 * time.Millisecond,
		WitnessSock:        sockPath,
		WitnessPubkeyPath:  witnessPub,
		BrokerID:           "test-broker",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close(context.Background()) }()

	for range 2 {
		if _, err := w.Append(context.Background(), core.AuditInput{
			Kind:      core.KindMCPEvent,
			EventType: "test_event",
			At:        time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Wait until witness failure flips Healthy()=false.
	deadline := time.Now().Add(2 * time.Second)
	for w.Healthy() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if w.Healthy() {
		t.Fatal("expected writer Healthy()=false after witness failure")
	}

	// Restore witness WITHOUT appending any new external requests: ticker must retry and recover.
	failWitness.Store(false)
	deadline = time.Now().Add(2 * time.Second)
	for !w.Healthy() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !w.Healthy() {
		t.Fatal("writer stayed permanently unhealthy after witness recovered")
	}
}

// TestWitnessLostAckReconcilesFromAnchorDir verifies P1-6: when a consistency-proof-enforcing
// witness verifies and persists a cosigned checkpoint to WitnessAnchorReadDir but drops the
// Unix socket reply before the broker receives it, the broker flips Healthy()=false, appends
// its witness_unavailable event (advancing seq past the witnessed size), and on retry reconciles
// lastWitnessedSize from WitnessAnchorReadDir so its RFC 6962 consistency proof succeeds and
// Healthy() recovers to true.
func TestWitnessLostAckReconcilesFromAnchorDir(t *testing.T) {
	dir := t.TempDir()
	brokerKey := filepath.Join(dir, "audit.key")
	brokerPub := filepath.Join(dir, "audit.pub")
	brokerSKey, brokerVKey, err := GenerateKeypair("zt-broker")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(brokerKey, []byte(brokerSKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(brokerPub, []byte(brokerVKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	brokerVerifiers, err := LoadVerifiers(brokerPub)
	if err != nil {
		t.Fatal(err)
	}

	witnessKey := filepath.Join(dir, "witness.key")
	witnessPub := filepath.Join(dir, "witness.pub")
	witnessSKey, witnessVKey, err := GenerateKeypair("zerotrust-witness-w1")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(witnessKey, []byte(witnessSKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(witnessPub, []byte(witnessVKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wSigner, err := LoadSigner(witnessKey)
	if err != nil {
		t.Fatal(err)
	}
	witnessVerifiers, err := LoadVerifiers(witnessPub)
	if err != nil {
		t.Fatal(err)
	}

	witnessAnchorDir := filepath.Join(dir, "witness-anchor")
	checkpointDir := filepath.Join(dir, "checkpoints")

	sockDir, err := os.MkdirTemp("/tmp", "ztw-ack-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "w.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var (
		mu                sync.Mutex
		lastSize          int64
		lastRoot          tlog.Hash
		initialWitnessed  atomic.Int64
		dropNextReply     atomic.Bool
		droppedSize       atomic.Int64
		reconciledOldSize atomic.Int64
		reconciledNewSize atomic.Int64
		rejectErr         atomic.Value
	)
	droppedCh := make(chan struct{})
	var droppedOnce sync.Once
	releaseRetry := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(releaseRetry) }) }
	t.Cleanup(closeRelease)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				sc.Buffer(make([]byte, 4096), MaxRecordBytes)
				if !sc.Scan() {
					return
				}
				var req WitnessRequest
				if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
					_ = json.NewEncoder(c).Encode(WitnessResponse{OK: false, Error: err.Error()})
					return
				}
				// Pause any post-drop retry until the test confirms Healthy()==false.
				if droppedSize.Load() > 0 {
					<-releaseRetry
				}

				mu.Lock()
				defer mu.Unlock()

				cp, err := VerifyCheckpoint([]byte(req.Checkpoint), brokerVerifiers, nil)
				if err != nil {
					msg := fmt.Sprintf("invalid broker checkpoint: %v", err)
					rejectErr.Store(msg)
					_ = json.NewEncoder(c).Encode(WitnessResponse{OK: false, Error: msg})
					return
				}
				if cp.Size < lastSize {
					msg := fmt.Sprintf("rollback detected: %d < %d", cp.Size, lastSize)
					rejectErr.Store(msg)
					_ = json.NewEncoder(c).Encode(WitnessResponse{OK: false, Error: msg})
					return
				}
				if lastSize > 0 {
					if cp.Size == lastSize {
						if cp.Root != lastRoot {
							msg := "split-view detected"
							rejectErr.Store(msg)
							_ = json.NewEncoder(c).Encode(WitnessResponse{OK: false, Error: msg})
							return
						}
					} else {
						if req.OldSize != lastSize {
							msg := fmt.Sprintf("expected consistency proof from old_size=%d, got %d", lastSize, req.OldSize)
							rejectErr.Store(msg)
							_ = json.NewEncoder(c).Encode(WitnessResponse{OK: false, Error: msg})
							return
						}
						proof := make(tlog.TreeProof, len(req.Proof))
						for i, s := range req.Proof {
							b, err := base64.StdEncoding.DecodeString(s)
							if err != nil || len(b) != tlog.HashSize {
								msg := "invalid proof encoding"
								rejectErr.Store(msg)
								_ = json.NewEncoder(c).Encode(WitnessResponse{OK: false, Error: msg})
								return
							}
							copy(proof[i][:], b)
						}
						if err := tlog.CheckTree(proof, cp.Size, cp.Root, lastSize, lastRoot); err != nil {
							msg := fmt.Sprintf("RFC 6962 consistency proof failed: %v", err)
							rejectErr.Store(msg)
							_ = json.NewEncoder(c).Encode(WitnessResponse{OK: false, Error: msg})
							return
						}
					}
				}

				body := FormatCheckpointBody(cp.Origin, cp.Size, cp.Root, cp.Head)
				cosignedByWitness, err := note.Sign(&note.Note{Text: body}, wSigner)
				if err != nil {
					_ = json.NewEncoder(c).Encode(WitnessResponse{OK: false, Error: err.Error()})
					return
				}
				lines := splitNonEmptyLines(cosignedByWitness)
				cosigLine := lines[len(lines)-1]
				fullSigned := AppendCosignature([]byte(req.Checkpoint), cosigLine)

				// Witness persists the cosigned checkpoint to its anchor dir before replying.
				if _, err := WriteCheckpointAtomic(witnessAnchorDir, cp.Size, fullSigned); err != nil {
					_ = json.NewEncoder(c).Encode(WitnessResponse{OK: false, Error: err.Error()})
					return
				}
				lastSize = cp.Size
				lastRoot = cp.Root

				// Simulate a lost Unix socket acknowledgement after witness persistence.
				if dropNextReply.CompareAndSwap(true, false) {
					droppedSize.Store(cp.Size)
					droppedOnce.Do(func() { close(droppedCh) })
					return
				}

				if initialWitnessed.Load() == 0 {
					initialWitnessed.Store(cp.Size)
				} else if droppedSize.Load() > 0 && reconciledNewSize.Load() == 0 {
					reconciledOldSize.Store(req.OldSize)
					reconciledNewSize.Store(cp.Size)
				}
				_ = json.NewEncoder(c).Encode(WitnessResponse{OK: true, Cosignature: cosigLine})
			}(conn)
		}
	}()

	w, err := Open(WriterConfig{
		Path:                 filepath.Join(dir, "audit.jsonl"),
		KeyPath:              brokerKey,
		CheckpointDir:        checkpointDir,
		CheckpointRecords:    2,
		CheckpointInterval:   60 * time.Millisecond,
		WitnessSock:          sockPath,
		WitnessPubkeyPath:    witnessPub,
		WitnessAnchorReadDir: witnessAnchorDir,
		BrokerID:             "test-broker",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close(context.Background()) }()

	// Phase 1: Establish an initial cosigned checkpoint at seq=2.
	for range 2 {
		if _, err := w.Append(context.Background(), core.AuditInput{
			Kind:      core.KindMCPEvent,
			EventType: "test_event",
			At:        time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for initialWitnessed.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if initialWitnessed.Load() != 2 || !w.Healthy() {
		t.Fatalf("phase 1 failed: initialWitnessed=%d healthy=%v", initialWitnessed.Load(), w.Healthy())
	}

	// Phase 2: Arm lost-reply simulation and trigger checkpoint #2 (seq=4).
	dropNextReply.Store(true)
	for range 2 {
		if _, err := w.Append(context.Background(), core.AuditInput{
			Kind:      core.KindMCPEvent,
			EventType: "test_event",
			At:        time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
	}

	select {
	case <-droppedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for witness to persist checkpoint and drop reply")
	}

	// Confirm the broker flipped unhealthy after the lost witness reply.
	deadline = time.Now().Add(2 * time.Second)
	for w.Healthy() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if w.Healthy() {
		t.Fatal("expected writer Healthy()=false after lost witness reply")
	}

	// Phase 3: Allow retry; broker must reconcile lastWitnessedSize=4 from WitnessAnchorReadDir
	// and submit a valid RFC 6962 consistency proof from 4 -> 5+.
	closeRelease()
	deadline = time.Now().Add(2 * time.Second)
	for !w.Healthy() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !w.Healthy() {
		t.Fatalf("writer failed to recover Healthy()==true after lost witness ack (witness reject=%v)", rejectErr.Load())
	}
	if dropped := droppedSize.Load(); dropped != 4 {
		t.Fatalf("droppedSize = %d, want 4", dropped)
	}
	if gotOld := reconciledOldSize.Load(); gotOld != 4 {
		t.Fatalf("reconciled retry OldSize = %d, want 4", gotOld)
	}
	if gotNew := reconciledNewSize.Load(); gotNew < 5 {
		t.Fatalf("reconciled retry Size = %d, want >= 5", gotNew)
	}
	if rej := rejectErr.Load(); rej != nil {
		t.Fatalf("witness unexpectedly rejected a request: %v", rej)
	}

	// Confirm the recovered cosigned checkpoint is persisted to the broker's CheckpointDir.
	// Note: witnessHealthy flips true just before WriteCheckpointAtomic finishes fsync+rename.
	var cp Checkpoint
	var lastErr error
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		latestRaw, err := os.ReadFile(filepath.Join(checkpointDir, "latest.ckpt"))
		if err != nil {
			lastErr = err
			time.Sleep(10 * time.Millisecond)
			continue
		}
		parsed, err := VerifyCheckpoint(latestRaw, brokerVerifiers, witnessVerifiers)
		if err != nil {
			lastErr = err
			time.Sleep(10 * time.Millisecond)
			continue
		}
		cp = parsed
		lastErr = nil
		if cp.Size >= 5 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("verify recovered broker latest.ckpt: %v", lastErr)
	}
	if cp.Size < 5 {
		t.Fatalf("recovered latest.ckpt size = %d, want >= 5", cp.Size)
	}
}

func splitNonEmptyLines(b []byte) []string {
	var out []string
	start := 0
	for i := 0; i <= len(b); i++ {
		if i == len(b) || b[i] == '\n' {
			if i > start {
				out = append(out, string(b[start:i]))
			}
			start = i + 1
		}
	}
	return out
}

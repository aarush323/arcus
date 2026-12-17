package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/core"
)

func TestWitnessEndToEndAndSplitViewRejection(t *testing.T) {
	dir := t.TempDir()

	brokerSkey, brokerVkey, err := audit.GenerateKeypair("zerotrust-broker-k1")
	if err != nil {
		t.Fatal(err)
	}
	witnessSkey, witnessVkey, err := audit.GenerateKeypair("zerotrust-witness-w1")
	if err != nil {
		t.Fatal(err)
	}

	brokerKeyPath := filepath.Join(dir, "broker.key")
	brokerPubPath := filepath.Join(dir, "broker.pub")
	witnessKeyPath := filepath.Join(dir, "witness.key")
	witnessPubPath := filepath.Join(dir, "witness.pub")
	statePath := filepath.Join(dir, "witness.state")

	// Use a short /tmp path for the Unix socket to stay well under Linux's 108-byte sun_path limit.
	sockDir, err := os.MkdirTemp("/tmp", "ztw-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "w.sock")

	_ = os.WriteFile(brokerKeyPath, []byte(brokerSkey+"\n"), 0o600)
	_ = os.WriteFile(brokerPubPath, []byte(brokerVkey+"\n"), 0o644)
	_ = os.WriteFile(witnessKeyPath, []byte(witnessSkey+"\n"), 0o600)
	_ = os.WriteFile(witnessPubPath, []byte(witnessVkey+"\n"), 0o644)

	srv, err := NewServer(witnessKeyPath, brokerPubPath, statePath, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()

	logPath := filepath.Join(dir, "audit.jsonl")
	ckptDir := filepath.Join(dir, "checkpoints")
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

	w, err := audit.Open(audit.WriterConfig{
		Path:               logPath,
		KeyPath:            brokerKeyPath,
		CheckpointDir:      ckptDir,
		CheckpointRecords:  10,
		CheckpointInterval: time.Hour,
		WitnessSock:        sockPath,
		BrokerID:           "broker-witness-test",
		Clock:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Open writer: %v", err)
	}

	for i := 1; i <= 25; i++ {
		_, err := w.Append(context.Background(), core.AuditInput{
			Kind:      core.KindCallCompleted,
			MCPMethod: "tools/call",
			Verdict:   &core.Verdict{Outcome: core.Allow},
			Outcome:   core.OutcomeExecuted,
		})
		if err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
	}
	if err := w.Close(context.Background()); err != nil {
		t.Fatalf("Close writer: %v", err)
	}

	// Verify log with BOTH broker pubkey AND witness pubkey + witness state anchor!
	rep, err := audit.Verify(audit.VerifyOptions{
		LogPath:           logPath,
		PubkeyPath:        brokerPubPath,
		CheckpointDir:     ckptDir,
		WitnessPubkeyPath: witnessPubPath,
		AnchorPath:        statePath,
	})
	if err != nil {
		t.Fatalf("Verify error: %v", err)
	}
	if rep.ExitCode != 0 || rep.CheckpointsVerified != 3 || !rep.AnchorVerified {
		t.Fatalf("expected 3 witness-cosigned checkpoints + anchor verified, got %+v", rep)
	}
	if rep.LatestWitness != "zerotrust-witness-w1" {
		t.Fatalf("expected witness zerotrust-witness-w1, got %q", rep.LatestWitness)
	}

	// Verify witness rejects rollback (size 10 < witnessed 25).
	ckpt10, err := os.ReadFile(filepath.Join(ckptDir, "000000000010.ckpt"))
	if err != nil {
		t.Fatal(err)
	}
	resp := srv.HandleRequest(audit.WitnessRequest{Checkpoint: string(ckpt10), OldSize: 0})
	if resp.OK {
		t.Fatal("expected witness to reject rollback checkpoint")
	}

	// Verify witness rejects split-view (same size 25, forged root signed with stolen broker key).
	brokerSigner, _ := note.NewSigner(brokerSkey)
	var fakeHash audit.Hash
	fakeHash[0] = 0xFF
	fakeMerkle := audit.NewMerkleTree()
	for i := 0; i < 25; i++ {
		_, _, _ = fakeMerkle.Append(fakeHash)
	}
	fakeRoot, _ := fakeMerkle.Root()
	forgedCP, _ := audit.SignCheckpoint(audit.CheckpointOrigin("broker-witness-test"), 25, fakeRoot, fakeHash, brokerSigner)
	resp = srv.HandleRequest(audit.WitnessRequest{Checkpoint: string(forgedCP), OldSize: 25})
	if resp.OK {
		t.Fatal("expected witness to reject split-view checkpoint with divergent root")
	}

	// Verify witness rejects unknown/attacker signature.
	attSkey, _, _ := audit.GenerateKeypair("attacker")
	attSigner, _ := note.NewSigner(attSkey)
	attCP, _ := audit.SignCheckpoint(audit.CheckpointOrigin("broker-witness-test"), 30, fakeRoot, fakeHash, attSigner)
	resp = srv.HandleRequest(audit.WitnessRequest{Checkpoint: string(attCP), OldSize: 25})
	if resp.OK {
		t.Fatal("expected witness to reject forged attacker signature")
	}

	// Verify witness persistence across restart (reloading statePath retains lastSize=25).
	cancel()
	<-done
	srv2, err := NewServer(witnessKeyPath, brokerPubPath, statePath, nil)
	if err != nil {
		t.Fatalf("NewServer reload: %v", err)
	}
	if srv2.lastSize != 25 {
		t.Fatalf("expected reloaded witness lastSize=25, got %d", srv2.lastSize)
	}
}

// TestWitnessSocketIsNotWorldConnectable covers the shared-volume case the demo stack uses: the socket carries
// signed checkpoints and cosignatures, so a process outside the broker's group must not be able to connect to it.
func TestWitnessSocketIsNotWorldConnectable(t *testing.T) {
	dir := t.TempDir()
	brokerSkey, brokerVkey, err := audit.GenerateKeypair("zerotrust-broker-k1")
	if err != nil {
		t.Fatal(err)
	}
	witnessSkey, witnessVkey, err := audit.GenerateKeypair("zerotrust-witness-w1")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "broker.key"), brokerSkey)
	writeFile(t, filepath.Join(dir, "broker.pub"), brokerVkey)
	writeFile(t, filepath.Join(dir, "witness.key"), witnessSkey)
	writeFile(t, filepath.Join(dir, "witness.pub"), witnessVkey)

	srv, err := NewServer(filepath.Join(dir, "witness.key"), filepath.Join(dir, "broker.pub"), filepath.Join(dir, "witness.state"), nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	// A short path: Linux caps a Unix socket path at 108 bytes.
	sockDir, err := os.MkdirTemp("/tmp", "ztw-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "w.sock")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- listenAndServeReady(ctx, srv, slog.New(slog.NewTextHandler(io.Discard, nil)), sockPath, "state", ready)
	}()

	// Wait until the listener has bound and applied socket permissions.
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("listenAndServeReady exited before ready: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for witness socket %s", sockPath)
	}
	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat witness socket %s: %v", sockPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o660 {
		t.Fatalf("witness socket mode = %04o, want 0660 (owner rw, group rw, others none)", perm)
	}
	cancel()
	<-done
}

func TestWitnessRejectsPermissiveKeyModes(t *testing.T) {
	dir := t.TempDir()
	brokerSkey, brokerVkey, err := audit.GenerateKeypair("zerotrust-broker-k1")
	if err != nil {
		t.Fatal(err)
	}
	witnessSkey, _, err := audit.GenerateKeypair("zerotrust-witness-w1")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "broker.pub"), brokerVkey)
	writeFile(t, filepath.Join(dir, "broker.key"), brokerSkey)
	writeFile(t, filepath.Join(dir, "witness.key"), witnessSkey)
	keyPath := filepath.Join(dir, "witness.key")
	pubPath := filepath.Join(dir, "broker.pub")
	statePath := filepath.Join(dir, "witness.state")

	if err := os.Chmod(keyPath, 0o644); err != nil { // #nosec G302 -- the refusing mode under test
		t.Fatal(err)
	}
	if _, err := NewServer(keyPath, pubPath, statePath, nil); err == nil || !strings.Contains(err.Error(), "--key") {
		t.Fatalf("group/world-readable witness key accepted or error missing --key: %v", err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pubPath, 0o666); err != nil { // #nosec G302 -- the refusing mode under test
		t.Fatal(err)
	}
	if _, err := NewServer(keyPath, pubPath, statePath, nil); err == nil || !strings.Contains(err.Error(), "--broker-pubkey") {
		t.Fatalf("group/world-writable broker pubkey accepted or error missing --broker-pubkey: %v", err)
	}
}

func TestWitnessAnchorDirPersistsCosignedCheckpoint(t *testing.T) {
	dir := t.TempDir()
	brokerSkey, brokerVkey, err := audit.GenerateKeypair("zerotrust-broker-k1")
	if err != nil {
		t.Fatal(err)
	}
	witnessSkey, witnessVkey, err := audit.GenerateKeypair("zerotrust-witness-w1")
	if err != nil {
		t.Fatal(err)
	}
	brokerKeyPath := filepath.Join(dir, "broker.key")
	brokerPubPath := filepath.Join(dir, "broker.pub")
	witnessKeyPath := filepath.Join(dir, "witness.key")
	witnessPubPath := filepath.Join(dir, "witness.pub")
	statePath := filepath.Join(dir, "witness.state")
	anchorDir := filepath.Join(dir, "anchor")
	writeFile(t, brokerKeyPath, brokerSkey)
	writeFile(t, brokerPubPath, brokerVkey)
	writeFile(t, witnessKeyPath, witnessSkey)
	writeFile(t, witnessPubPath, witnessVkey)

	srv, err := NewServer(witnessKeyPath, brokerPubPath, statePath, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.anchorDir = anchorDir

	brokerSigner, err := note.NewSigner(brokerSkey)
	if err != nil {
		t.Fatal(err)
	}
	merkle := audit.NewMerkleTree()
	var head audit.Hash
	head[0] = 1
	if _, _, err := merkle.Append(head); err != nil {
		t.Fatal(err)
	}
	root, err := merkle.Root()
	if err != nil {
		t.Fatal(err)
	}
	cp, err := audit.SignCheckpoint(audit.CheckpointOrigin("broker-anchor-test"), 1, root, head, brokerSigner)
	if err != nil {
		t.Fatal(err)
	}
	resp := srv.HandleRequest(audit.WitnessRequest{Checkpoint: string(cp), OldSize: 0})
	if !resp.OK {
		t.Fatalf("HandleRequest rejected checkpoint: %s", resp.Error)
	}

	brokerVerifiers, err := audit.LoadVerifiers(brokerPubPath)
	if err != nil {
		t.Fatal(err)
	}
	witnessVerifiers, err := audit.LoadVerifiers(witnessPubPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"000000000001.ckpt", "latest.ckpt"} {
		raw, err := os.ReadFile(filepath.Join(anchorDir, name))
		if err != nil {
			t.Fatalf("anchor checkpoint %s missing: %v", name, err)
		}
		parsed, err := audit.VerifyCheckpoint(raw, brokerVerifiers, witnessVerifiers)
		if err != nil {
			t.Fatalf("anchor checkpoint %s failed verification: %v", name, err)
		}
		if len(parsed.WitnessSigs) == 0 || parsed.WitnessSigs[0].Name != "zerotrust-witness-w1" {
			t.Fatalf("anchor checkpoint %s missing witness cosignature: %+v", name, parsed.WitnessSigs)
		}
	}
}

func TestWitnessRestartRecoveryPreservesLastWitnessedSize(t *testing.T) {
	dir := t.TempDir()
	brokerSkey, brokerVkey, err := audit.GenerateKeypair("zerotrust-broker-k1")
	if err != nil {
		t.Fatal(err)
	}
	witnessSkey, witnessVkey, err := audit.GenerateKeypair("zerotrust-witness-w1")
	if err != nil {
		t.Fatal(err)
	}
	brokerKeyPath := filepath.Join(dir, "broker.key")
	brokerPubPath := filepath.Join(dir, "broker.pub")
	witnessKeyPath := filepath.Join(dir, "witness.key")
	witnessPubPath := filepath.Join(dir, "witness.pub")
	statePath := filepath.Join(dir, "witness.state")
	writeFile(t, brokerKeyPath, brokerSkey)
	writeFile(t, brokerPubPath, brokerVkey)
	writeFile(t, witnessKeyPath, witnessSkey)
	writeFile(t, witnessPubPath, witnessVkey)

	sockDir, err := os.MkdirTemp("/tmp", "ztw-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "w.sock")

	srv, err := NewServer(witnessKeyPath, brokerPubPath, statePath, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()

	logPath := filepath.Join(dir, "audit.jsonl")
	ckptDir := filepath.Join(dir, "checkpoints")
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	cfg := audit.WriterConfig{
		Path:               logPath,
		KeyPath:            brokerKeyPath,
		CheckpointDir:      ckptDir,
		CheckpointRecords:  5,
		CheckpointInterval: time.Hour,
		WitnessSock:        sockPath,
		WitnessPubkeyPath:  witnessPubPath,
		BrokerID:           "broker-restart-test",
		Clock:              func() time.Time { return now },
	}
	appendN := func(w *audit.Writer, n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			if _, err := w.Append(context.Background(), core.AuditInput{
				Kind:      core.KindCallCompleted,
				MCPMethod: "tools/call",
				Verdict:   &core.Verdict{Outcome: core.Allow},
				Outcome:   core.OutcomeExecuted,
			}); err != nil {
				t.Fatalf("Append: %v", err)
			}
		}
	}

	w1, err := audit.Open(cfg)
	if err != nil {
		t.Fatalf("Open first writer: %v", err)
	}
	appendN(w1, 5)
	if err := w1.Close(context.Background()); err != nil {
		t.Fatalf("Close first writer: %v", err)
	}
	srv.mu.Lock()
	firstSize := srv.lastSize
	srv.mu.Unlock()
	if firstSize != 5 {
		t.Fatalf("witness lastSize after first run = %d, want 5", firstSize)
	}

	// Restart the broker against the same log/checkpoints; it must resume from witnessed size 5.
	w2, err := audit.Open(cfg)
	if err != nil {
		t.Fatalf("Open restarted writer: %v", err)
	}
	appendN(w2, 5)
	if err := w2.Close(context.Background()); err != nil {
		t.Fatalf("Close restarted writer: %v", err)
	}
	srv.mu.Lock()
	secondSize := srv.lastSize
	srv.mu.Unlock()
	if secondSize != 10 {
		t.Fatalf("witness lastSize after restart = %d, want 10 (consistency proof rejected)", secondSize)
	}

	rep, err := audit.Verify(audit.VerifyOptions{
		LogPath:           logPath,
		PubkeyPath:        brokerPubPath,
		CheckpointDir:     ckptDir,
		WitnessPubkeyPath: witnessPubPath,
		AnchorPath:        statePath,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if rep.ExitCode != 0 || rep.CheckpointsVerified != 2 || !rep.AnchorVerified || rep.LatestWitness != "zerotrust-witness-w1" {
		t.Fatalf("expected 2 witness-cosigned checkpoints after restart, got %+v", rep)
	}
}

func writeFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

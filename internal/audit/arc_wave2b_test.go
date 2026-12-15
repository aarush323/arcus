package audit

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/aarush323/zscalerthon/internal/core"
)

func TestVerifyUnmatchedCallDispatched(t *testing.T) {
	env := setupTestEnv(t)
	w, err := Open(WriterConfig{
		Path:              env.logPath,
		KeyPath:           env.keyPath,
		CheckpointDir:     env.ckptDir,
		CheckpointRecords: 100,
		BrokerID:          "broker-test",
		Clock:             env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	appendCall := func(kind core.AuditKind, decisionID string, outcome core.CallOutcome) {
		t.Helper()
		if _, err := w.Append(ctx, core.AuditInput{
			Kind:       kind,
			DecisionID: decisionID,
			MCPMethod:  "tools/call",
			Verdict:    &core.Verdict{Outcome: core.Allow},
			Outcome:    outcome,
		}); err != nil {
			t.Fatalf("Append(%s, %s): %v", kind, decisionID, err)
		}
	}
	appendCall(core.KindCallDispatched, "dec_paired", core.OutcomeExecuted)
	appendCall(core.KindCallCompleted, "dec_paired", core.OutcomeExecuted)
	appendCall(core.KindCallDispatched, "dec_refused", core.OutcomeExecuted)
	appendCall(core.KindCallRefused, "dec_refused", core.OutcomeRefused)
	appendCall(core.KindCallDispatched, "dec_unmatched", core.OutcomeExecuted)
	if err := w.Close(ctx); err != nil {
		t.Fatal(err)
	}

	rep, err := Verify(VerifyOptions{
		LogPath:       env.logPath,
		PubkeyPath:    env.pubPath,
		CheckpointDir: env.ckptDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Status != "TAMPER_DETECTED" || rep.ExitCode != 1 {
		t.Fatalf("expected TAMPER_DETECTED exit 1, got %+v", rep)
	}
	if len(rep.UnmatchedDispatches) != 1 || rep.UnmatchedDispatches[0] != "dec_unmatched" {
		t.Fatalf("unexpected unmatched dispatches: %v", rep.UnmatchedDispatches)
	}
	f := hasFindingClass(rep, FindingUnmatchedDispatch)
	if f == nil || f.Seq != 5 || !strings.Contains(f.Detail, "dec_unmatched") {
		t.Fatalf("expected unmatched_dispatch finding at seq 5, got %+v", rep.Findings)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("expected only the unmatched_dispatch finding, got %+v", rep.Findings)
	}
}

func TestVerifyMatchedCallDispatchedOK(t *testing.T) {
	env := setupTestEnv(t)
	w, err := Open(WriterConfig{
		Path:              env.logPath,
		KeyPath:           env.keyPath,
		CheckpointDir:     env.ckptDir,
		CheckpointRecords: 100,
		BrokerID:          "broker-test",
		Clock:             env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, in := range []core.AuditInput{
		{Kind: core.KindCallDispatched, DecisionID: "dec_1", MCPMethod: "tools/call", Verdict: &core.Verdict{Outcome: core.Allow}, Outcome: core.OutcomeExecuted},
		{Kind: core.KindCallCompleted, DecisionID: "dec_1", MCPMethod: "tools/call", Verdict: &core.Verdict{Outcome: core.Allow}, Outcome: core.OutcomeExecuted},
		{Kind: core.KindCallDispatched, DecisionID: "dec_2", MCPMethod: "tools/call", Verdict: &core.Verdict{Outcome: core.Allow}, Outcome: core.OutcomeExecuted},
		{Kind: core.KindCallRefused, DecisionID: "dec_2", MCPMethod: "tools/call", Verdict: &core.Verdict{Outcome: core.Block}, Outcome: core.OutcomeRefused},
	} {
		if _, err := w.Append(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(ctx); err != nil {
		t.Fatal(err)
	}
	rep, err := Verify(VerifyOptions{
		LogPath:       env.logPath,
		PubkeyPath:    env.pubPath,
		CheckpointDir: env.ckptDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ExitCode != 0 || rep.Status != "OK" || len(rep.UnmatchedDispatches) != 0 {
		t.Fatalf("matched dispatches should verify OK: %+v", rep)
	}
}

func TestWitnessFailureFlipsHealthyFalse(t *testing.T) {
	env := setupTestEnv(t)
	w, err := Open(WriterConfig{
		Path:               env.logPath,
		KeyPath:            env.keyPath,
		CheckpointDir:      env.ckptDir,
		CheckpointRecords:  1,
		CheckpointInterval: time.Hour,
		WitnessSock:        filepath.Join(env.dir, "missing.sock"),
		BrokerID:           "broker-test",
		Clock:              env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close(context.Background()) })
	if _, err := w.Append(context.Background(), sampleInput(1)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for w.Healthy() {
		if time.Now().After(deadline) {
			t.Fatal("witness failure did not flip Healthy() false")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if w.Healthy() {
		t.Fatal("witness failure should fail closed")
	}

	// Explicit fail-open keeps readiness healthy while still recording the event.
	envOpen := setupTestEnv(t)
	wOpen, err := Open(WriterConfig{
		Path:               envOpen.logPath,
		KeyPath:            envOpen.keyPath,
		CheckpointDir:      envOpen.ckptDir,
		CheckpointRecords:  1,
		CheckpointInterval: time.Hour,
		WitnessSock:        filepath.Join(envOpen.dir, "missing.sock"),
		WitnessFailOpen:    true,
		BrokerID:           "broker-test",
		Clock:              envOpen.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wOpen.Close(context.Background()) })
	if _, err := wOpen.Append(context.Background(), sampleInput(1)); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for {
		data, _ := os.ReadFile(envOpen.logPath)
		if strings.Contains(string(data), `"witness_unavailable"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("witness_unavailable event not recorded")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !wOpen.Healthy() {
		t.Fatal("WitnessFailOpen should keep Healthy() true")
	}
}

func TestRestartRecoveryRestoresWitnessedSizeFromAnchor(t *testing.T) {
	env := setupTestEnv(t)
	generateLog(t, env, 10, 10, 64<<20)

	brokerVerifiers, err := LoadVerifiers(env.pubPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(env.ckptDir, "latest.ckpt"))
	if err != nil {
		t.Fatal(err)
	}
	cp, err := VerifyCheckpoint(raw, brokerVerifiers, nil)
	if err != nil {
		t.Fatal(err)
	}
	witnessSigner, err := LoadSigner(env.witnessKey)
	if err != nil {
		t.Fatal(err)
	}
	body := FormatCheckpointBody(cp.Origin, cp.Size, cp.Root, cp.Head)
	witnessSigned, err := note.Sign(&note.Note{Text: body}, witnessSigner)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(witnessSigned)), "\n")
	cosigned := AppendCosignature(raw, lines[len(lines)-1])
	if _, err := WriteCheckpointAtomic(env.anchorDir, cp.Size, cosigned); err != nil {
		t.Fatal(err)
	}

	// CheckpointDir holds only the broker-signed copy; AnchorDir holds the witness-cosigned copy.
	w, err := Open(WriterConfig{
		Path:              env.logPath,
		KeyPath:           env.keyPath,
		CheckpointDir:     env.ckptDir,
		AnchorDir:         env.anchorDir,
		WitnessPubkeyPath: env.witnessPub,
		BrokerID:          "broker-test",
		Clock:             env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if w.lastWitnessedSize != 10 {
		t.Fatalf("lastWitnessedSize = %d, want 10 from anchor checkpoint", w.lastWitnessedSize)
	}
	if err := w.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestWriterMaxPolicyVersionRecovery(t *testing.T) {
	env := setupTestEnv(t)
	w, err := Open(WriterConfig{
		Path:              env.logPath,
		KeyPath:           env.keyPath,
		CheckpointDir:     env.ckptDir,
		CheckpointRecords: 100,
		BrokerID:          "broker-test",
		Clock:             env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	digestFor := func(v int64) string {
		return strings.Repeat(string(rune('a'+v)), 64)
	}
	appendReload := func(version int64, reloadErr string) {
		t.Helper()
		if _, err := w.Append(ctx, core.AuditInput{
			Kind:          core.KindPolicyReload,
			EventType:     "policy_reloaded",
			PolicyVersion: version,
			PolicyDigest:  digestFor(version),
			PolicyReload: &core.PolicyReloadRecord{
				NewVersion: version,
				NewDigest:  digestFor(version),
				Trigger:    "sighup",
				Error:      reloadErr,
			},
		}); err != nil {
			t.Fatalf("Append policy_reload v%d: %v", version, err)
		}
	}
	appendReload(2, "")
	appendReload(5, "")
	appendReload(9, "bundle rejected")
	if got := w.MaxPolicyVersion(); got != 5 {
		t.Fatalf("live MaxPolicyVersion = %d, want 5", got)
	}
	if got := w.MaxPolicyDigest(); got != digestFor(5) {
		t.Fatalf("live MaxPolicyDigest = %q, want %q", got, digestFor(5))
	}
	if err := w.Close(ctx); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(WriterConfig{
		Path:              env.logPath,
		KeyPath:           env.keyPath,
		CheckpointDir:     env.ckptDir,
		CheckpointRecords: 100,
		BrokerID:          "broker-test",
		Clock:             env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close(context.Background()) }()
	if got := reopened.MaxPolicyVersion(); got != 5 {
		t.Fatalf("recovered MaxPolicyVersion = %d, want 5", got)
	}
	if got := reopened.MaxPolicyDigest(); got != digestFor(5) {
		t.Fatalf("recovered MaxPolicyDigest = %q, want %q", got, digestFor(5))
	}
}

func readDirCkpts(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".ckpt") {
			out = append(out, e.Name())
		}
	}
	return out
}

// ARC-08 (a): an invalid witness cosignature must be rejected before it is accepted.
func TestInvalidWitnessCosignatureRejected(t *testing.T) {
	env := setupTestEnv(t)
	wrongSkey, _, err := GenerateKeypair("zerotrust-witness-w1")
	if err != nil {
		t.Fatal(err)
	}
	wrongSigner, err := note.NewSigner(wrongSkey)
	if err != nil {
		t.Fatal(err)
	}
	sockDir, err := os.MkdirTemp("/tmp", "ztw-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "bad.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var req WitnessRequest
			if err := json.NewDecoder(conn).Decode(&req); err == nil {
				idx := strings.Index(req.Checkpoint, "\n\n")
				text := req.Checkpoint
				if idx >= 0 {
					text = req.Checkpoint[:idx+1]
				}
				signed, serr := note.Sign(&note.Note{Text: text}, wrongSigner)
				if serr == nil {
					lines := strings.Split(strings.TrimSpace(string(signed)), "\n")
					cosig := lines[len(lines)-1]
					payload, _ := json.Marshal(WitnessResponse{OK: true, Cosignature: cosig})
					payload = append(payload, '\n')
					_, _ = conn.Write(payload)
				}
			}
			_ = conn.Close()
		}
	}()

	w, err := Open(WriterConfig{
		Path:               env.logPath,
		KeyPath:            env.keyPath,
		CheckpointDir:      env.ckptDir,
		CheckpointRecords:  1,
		CheckpointInterval: time.Hour,
		WitnessSock:        sockPath,
		WitnessPubkeyPath:  env.witnessPub,
		BrokerID:           "broker-test",
		Clock:              env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), sampleInput(1)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for w.Healthy() {
		if time.Now().After(deadline) {
			t.Fatal("invalid witness cosignature was accepted; Healthy() stayed true")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ckpts := readDirCkpts(t, env.ckptDir); len(ckpts) != 0 {
		t.Fatalf("unexpected checkpoint persisted after invalid cosignature: %v", ckpts)
	}
	_ = w.Close(context.Background())
}

// ARC-08 (b): failed witness submission must not pollute CheckpointDir with an uncosigned checkpoint when fail-closed.
func TestFailedWitnessDoesNotPolluteCheckpointDir(t *testing.T) {
	env := setupTestEnv(t)
	w, err := Open(WriterConfig{
		Path:               env.logPath,
		KeyPath:            env.keyPath,
		CheckpointDir:      env.ckptDir,
		CheckpointRecords:  1,
		CheckpointInterval: time.Hour,
		WitnessSock:        filepath.Join(env.dir, "missing-witness.sock"),
		WitnessPubkeyPath:  env.witnessPub,
		BrokerID:           "broker-test",
		Clock:              env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), sampleInput(1)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for w.Healthy() {
		if time.Now().After(deadline) {
			t.Fatal("witness failure did not flip Healthy() false")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ckpts := readDirCkpts(t, env.ckptDir); len(ckpts) != 0 {
		t.Fatalf("uncosigned checkpoint polluted CheckpointDir: %v", ckpts)
	}
	if err := w.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ckpts := readDirCkpts(t, env.ckptDir); len(ckpts) != 0 {
		t.Fatalf("uncosigned checkpoint polluted CheckpointDir after close: %v", ckpts)
	}
	data, err := os.ReadFile(env.logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "witness_unavailable") {
		t.Fatal("witness_unavailable internal event not recorded")
	}
}

// ARC-08 (c): a read-only witness-owned anchor directory recovers lastWitnessedSize without being written by the broker.
func TestRestartRecoveryRestoresWitnessedSizeFromWitnessAnchorReadDir(t *testing.T) {
	env := setupTestEnv(t)
	generateLog(t, env, 10, 10, 64<<20)

	brokerVerifiers, err := LoadVerifiers(env.pubPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(env.ckptDir, "latest.ckpt"))
	if err != nil {
		t.Fatal(err)
	}
	cp, err := VerifyCheckpoint(raw, brokerVerifiers, nil)
	if err != nil {
		t.Fatal(err)
	}
	witnessSigner, err := LoadSigner(env.witnessKey)
	if err != nil {
		t.Fatal(err)
	}
	body := FormatCheckpointBody(cp.Origin, cp.Size, cp.Root, cp.Head)
	witnessSigned, err := note.Sign(&note.Note{Text: body}, witnessSigner)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(witnessSigned)), "\n")
	cosigned := AppendCosignature(raw, lines[len(lines)-1])
	witnessAnchorDir := filepath.Join(env.dir, "witness-owned-anchor")
	if _, err := WriteCheckpointAtomic(witnessAnchorDir, cp.Size, cosigned); err != nil {
		t.Fatal(err)
	}

	w, err := Open(WriterConfig{
		Path:                 env.logPath,
		KeyPath:              env.keyPath,
		CheckpointDir:        env.ckptDir,
		WitnessAnchorReadDir: witnessAnchorDir,
		WitnessPubkeyPath:    env.witnessPub,
		BrokerID:             "broker-test",
		Clock:                env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if w.lastWitnessedSize != 10 {
		t.Fatalf("lastWitnessedSize = %d, want 10 from WitnessAnchorReadDir", w.lastWitnessedSize)
	}
	if err := w.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if files := readDirCkpts(t, witnessAnchorDir); len(files) != 2 {
		t.Fatalf("witness anchor dir modified unexpectedly: %v", files)
	}
}

package audit

import (
	"context"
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
	appendReload := func(version int64, reloadErr string) {
		t.Helper()
		if _, err := w.Append(ctx, core.AuditInput{
			Kind:          core.KindPolicyReload,
			EventType:     "policy_reloaded",
			PolicyVersion: version,
			PolicyDigest:  strings.Repeat("c", 64),
			PolicyReload: &core.PolicyReloadRecord{
				NewVersion: version,
				NewDigest:  strings.Repeat("c", 64),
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
}

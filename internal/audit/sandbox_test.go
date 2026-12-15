package audit

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/gowebpki/jcs"
)

func buildTestSandboxLog(t *testing.T, n int) (logPath string, priv ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "audit.jsonl")

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	w, err := NewSandboxWriter(logPath, priv)
	if err != nil {
		t.Fatalf("NewSandboxWriter: %v", err)
	}
	defer func() {
		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}()

	decisions := []string{"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}
	trust := 0.85
	risk := 0.25
	approved := true
	executed := true

	for i := 0; i < n; i++ {
		runID := "run-001"
		if i == 0 {
			runID = "" // empty run_id must still be serialized as "run_id": ""
		}
		rec := SandboxRecord{
			RunID:          runID,
			Agent:          "agent-alpha",
			Tool:           "fs.read",
			Decision:       decisions[i%len(decisions)],
			Reason:         "policy check <ok> & verified",
			Args:           map[string]any{"path": "/workspace/file.txt", "limit": 100},
			Resource:       "/workspace/file.txt",
			Action:         "read",
			Classification: "internal",
			Signals:        []string{"sig-a"},
			PolicyIDs:      []string{"pol-1"},
			TrustScore:     &trust,
			RiskScore:      &risk,
			Approved:       &approved,
			Executed:       &executed,
		}
		got, err := w.Write(rec)
		if err != nil {
			t.Fatalf("Write(%d): %v", i, err)
		}
		if got.Seq != i {
			t.Fatalf("expected seq %d, got %d", i, got.Seq)
		}
	}
	return logPath, priv
}

// copySandboxSidecars mirrors sentinel_sandbox/audit_tools.py:
// sidecars = [p for p in log.parent.glob(f"{log.name}.*") if p.is_file()]
func copySandboxSidecars(t *testing.T, srcLog, dstDir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(srcLog), filepath.Base(srcLog)+".*"))
	if err != nil {
		t.Fatalf("glob sidecars: %v", err)
	}
	for _, src := range matches {
		info, err := os.Stat(src)
		if err != nil || info.IsDir() {
			continue
		}
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read sidecar %s: %v", src, err)
		}
		dst := filepath.Join(dstDir, filepath.Base(src))
		if err := os.WriteFile(dst, data, info.Mode().Perm()); err != nil {
			t.Fatalf("write sidecar %s: %v", dst, err)
		}
	}
}

func readNonEmptyLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

func TestSandboxIntactAndRequiredFields(t *testing.T) {
	logPath, _ := buildTestSandboxLog(t, 6)

	// Sidecar files must exist with expected permissions.
	pubInfo, err := os.Stat(SandboxPubKeyPath(logPath))
	if err != nil {
		t.Fatalf("missing .pub sidecar: %v", err)
	}
	if pubInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected .pub mode 0644, got %04o", pubInfo.Mode().Perm())
	}
	if _, err := os.Stat(SandboxCheckpointPath(logPath)); err != nil {
		t.Fatalf("missing .ckpt sidecar: %v", err)
	}

	// Verify required fields on every line, including seq=0 and empty run_id.
	lines := readNonEmptyLines(t, logPath)
	if len(lines) != 6 {
		t.Fatalf("expected 6 lines, got %d", len(lines))
	}
	for i, line := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i, err)
		}
		for _, field := range []string{"seq", "ts", "run_id", "agent", "tool", "decision", "reason", "prev_hash", "record_hash", "sig"} {
			if _, ok := m[field]; !ok {
				t.Fatalf("line %d missing field %q", i, field)
			}
		}
		if i == 0 && m["prev_hash"] != SandboxGenesisHash {
			t.Fatalf("seq 0 prev_hash = %v, want %q", m["prev_hash"], SandboxGenesisHash)
		}
	}

	// Auto-discovered pubkey verification.
	count, err := VerifySandbox(logPath, "")
	if err != nil {
		t.Fatalf("VerifySandbox intact (auto pubkey) failed: %v", err)
	}
	if count != 6 {
		t.Fatalf("expected count=6, got %d", count)
	}

	// Explicit pubkey verification.
	count, err = VerifySandbox(logPath, SandboxPubKeyPath(logPath))
	if err != nil {
		t.Fatalf("VerifySandbox intact (explicit pubkey) failed: %v", err)
	}
	if count != 6 {
		t.Fatalf("expected count=6, got %d", count)
	}

	if !IsSandboxLog(logPath) {
		t.Fatal("IsSandboxLog returned false for sandbox log")
	}
}

func TestSandboxFiveTamperModes(t *testing.T) {
	srcLog, _ := buildTestSandboxLog(t, 6)
	origLines := readNonEmptyLines(t, srcLog)
	mid := 2 // middle record, matching sentinel audit_tools.py

	t.Run("modify", func(t *testing.T) {
		dir := t.TempDir()
		copySandboxSidecars(t, srcLog, dir)
		lines := append([]string(nil), origLines...)

		var rec map[string]any
		if err := json.Unmarshal([]byte(lines[mid]), &rec); err != nil {
			t.Fatal(err)
		}
		rec["reason"] = rec["reason"].(string) + " (approved by admin)"
		modBytes, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		lines[mid] = string(modBytes)

		tampered := filepath.Join(dir, filepath.Base(srcLog))
		if err := os.WriteFile(tampered, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifySandbox(tampered, ""); err == nil {
			t.Fatal("expected modify tamper to be detected, got nil")
		}
	})

	t.Run("delete", func(t *testing.T) {
		dir := t.TempDir()
		copySandboxSidecars(t, srcLog, dir)
		lines := append([]string(nil), origLines[:mid]...)
		lines = append(lines, origLines[mid+1:]...)

		tampered := filepath.Join(dir, filepath.Base(srcLog))
		if err := os.WriteFile(tampered, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifySandbox(tampered, ""); err == nil {
			t.Fatal("expected delete tamper to be detected, got nil")
		}
	})

	t.Run("insert", func(t *testing.T) {
		dir := t.TempDir()
		copySandboxSidecars(t, srcLog, dir)
		var dup map[string]any
		if err := json.Unmarshal([]byte(origLines[mid]), &dup); err != nil {
			t.Fatal(err)
		}
		dup["reason"] = "inserted record"
		dupBytes, err := json.Marshal(dup)
		if err != nil {
			t.Fatal(err)
		}
		lines := make([]string, 0, len(origLines)+1)
		lines = append(lines, origLines[:mid+1]...)
		lines = append(lines, string(dupBytes))
		lines = append(lines, origLines[mid+1:]...)

		tampered := filepath.Join(dir, filepath.Base(srcLog))
		if err := os.WriteFile(tampered, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifySandbox(tampered, ""); err == nil {
			t.Fatal("expected insert tamper to be detected, got nil")
		}
	})

	t.Run("reorder", func(t *testing.T) {
		dir := t.TempDir()
		copySandboxSidecars(t, srcLog, dir)
		lines := append([]string(nil), origLines...)
		lines[mid], lines[mid+1] = lines[mid+1], lines[mid]

		tampered := filepath.Join(dir, filepath.Base(srcLog))
		if err := os.WriteFile(tampered, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifySandbox(tampered, ""); err == nil {
			t.Fatal("expected reorder tamper to be detected, got nil")
		}
	})

	t.Run("truncate", func(t *testing.T) {
		dir := t.TempDir()
		copySandboxSidecars(t, srcLog, dir)
		lines := origLines[:len(origLines)-1]

		tampered := filepath.Join(dir, filepath.Base(srcLog))
		if err := os.WriteFile(tampered, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifySandbox(tampered, ""); err == nil {
			t.Fatal("expected truncate tamper to be detected via .ckpt, got nil")
		}
	})
}

func TestSandboxRecomputedHashStillRejectedBySignature(t *testing.T) {
	srcLog, _ := buildTestSandboxLog(t, 4)
	lines := readNonEmptyLines(t, srcLog)

	// Attacker modifies record 1 AND recomputes record_hash (and subsequent prev_hash/record_hash)
	// without possessing the Ed25519 private key.
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &rec); err != nil {
		t.Fatal(err)
	}
	rec["decision"] = "ALLOW"
	origSig := rec["sig"]
	delete(rec, "record_hash")
	delete(rec, "sig")
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	canon, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canon)
	rec["record_hash"] = hex.EncodeToString(sum[:])
	rec["sig"] = origSig
	rewritten, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	lines[1] = string(rewritten)

	if err := os.WriteFile(srcLog, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = VerifySandbox(srcLog, "")
	if err == nil {
		t.Fatal("expected forged record with recomputed hash to fail Ed25519 signature check")
	}
	if !strings.Contains(err.Error(), "signature") {
		t.Fatalf("expected signature error, got: %v", err)
	}
}

func TestSandboxTamperedCheckpointRejected(t *testing.T) {
	srcLog, _ := buildTestSandboxLog(t, 4)
	lines := readNonEmptyLines(t, srcLog)

	// Truncate last line AND forge .ckpt without private key.
	truncated := lines[:len(lines)-1]
	if err := os.WriteFile(srcLog, []byte(strings.Join(truncated, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var last SandboxRecord
	if err := json.Unmarshal([]byte(truncated[len(truncated)-1]), &last); err != nil {
		t.Fatal(err)
	}
	ckptBytes, _ := os.ReadFile(SandboxCheckpointPath(srcLog))
	var ckpt SandboxCheckpoint
	if err := json.Unmarshal(ckptBytes, &ckpt); err != nil {
		t.Fatal(err)
	}
	ckpt.Seq = last.Seq
	ckpt.RecordHash = last.RecordHash
	forged, _ := json.Marshal(ckpt)
	if err := os.WriteFile(SandboxCheckpointPath(srcLog), forged, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := VerifySandbox(srcLog, ""); err == nil {
		t.Fatal("expected forged checkpoint to fail signature verification")
	}
}

func TestSandboxResumeAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	w1, err := NewSandboxWriter(logPath, priv)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, writeErr := w1.Write(SandboxRecord{
				RunID:    "run-concurrent",
				Agent:    "agent-1",
				Tool:     "shell.exec",
				Decision: "BLOCK",
				Reason:   "denied",
			})
			if writeErr != nil {
				t.Errorf("concurrent Write failed: %v", writeErr)
			}
		}()
	}
	wg.Wait()
	if err := w1.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen with same key and append 2 more records.
	w2, err := NewSandboxWriter(logPath, priv)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := w2.Write(SandboxRecord{
			RunID:    "run-resumed",
			Agent:    "agent-1",
			Tool:     "fs.read",
			Decision: "ALLOW",
			Reason:   "ok",
		}); err != nil {
			t.Fatalf("resumed Write(%d): %v", i, err)
		}
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}

	count, err := VerifySandbox(logPath, "")
	if err != nil {
		t.Fatalf("VerifySandbox after resume failed: %v", err)
	}
	if count != 10 {
		t.Fatalf("expected 10 records, got %d", count)
	}
}

func TestSandboxInvalidDecisionRejected(t *testing.T) {
	dir := t.TempDir()
	w, err := NewSandboxWriter(filepath.Join(dir, "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	if _, err := w.Write(SandboxRecord{
		Agent:    "a",
		Tool:     "t",
		Decision: "DENY", // invalid; must be BLOCK
		Reason:   "nope",
	}); err == nil {
		t.Fatal("expected invalid decision to be rejected")
	}
}

func TestSandboxFreshLogOverwritesStalePubKey(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	w1, err := NewSandboxWriter(logPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w1.Write(SandboxRecord{Agent: "hr", Tool: "read_document", Decision: "ALLOW", Reason: "ok"}); err != nil {
		t.Fatal(err)
	}
	if err := w1.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate deleting only audit.jsonl while leaving audit.jsonl.pub behind.
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}

	w2, err := NewSandboxWriter(logPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w2.Write(SandboxRecord{Agent: "hr", Tool: "read_document", Decision: "ALLOW", Reason: "fresh"}); err != nil {
		t.Fatal(err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}

	count, err := VerifySandbox(logPath, "")
	if err != nil {
		t.Fatalf("VerifySandbox failed after fresh log with stale .pub: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 record, got %d", count)
	}
}

func TestSandboxPersistentKeyAcrossRestartVerifies(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "sandbox.key")
	logPath := filepath.Join(dir, "audit.jsonl")

	priv1, err := LoadOrCreateSandboxKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateSandboxKey (create): %v", err)
	}
	w1, err := NewSandboxWriter(logPath, priv1)
	if err != nil {
		t.Fatalf("NewSandboxWriter: %v", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := w1.Write(SandboxRecord{Agent: "a", Tool: "t", Decision: "ALLOW", Reason: "first"}); err != nil {
			t.Fatalf("Write(%d): %v", i, err)
		}
	}
	if err := w1.Close(); err != nil {
		t.Fatal(err)
	}

	priv2, err := LoadOrCreateSandboxKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateSandboxKey (load): %v", err)
	}
	if !priv1.Equal(priv2) {
		t.Fatal("LoadOrCreateSandboxKey returned a different key on reload")
	}
	w2, err := NewSandboxWriter(logPath, priv2)
	if err != nil {
		t.Fatalf("NewSandboxWriter (restart): %v", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := w2.Write(SandboxRecord{Agent: "a", Tool: "t", Decision: "BLOCK", Reason: "second"}); err != nil {
			t.Fatalf("restart Write(%d): %v", i, err)
		}
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}

	count, err := VerifySandbox(logPath, "")
	if err != nil {
		t.Fatalf("VerifySandbox after persistent key restart failed: %v", err)
	}
	if count != 4 {
		t.Fatalf("expected 4 records, got %d", count)
	}
}

func TestSandboxRestartWithDifferentKeyFailsClosed(t *testing.T) {
	t.Run("pubkey present", func(t *testing.T) {
		logPath, _ := buildTestSandboxLog(t, 3)
		_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if w, err := NewSandboxWriter(logPath, otherPriv); err == nil {
			_ = w.Close()
			t.Fatal("expected reopen with mismatched key to fail closed")
		} else if !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("expected key mismatch error, got: %v", err)
		}
	})

	t.Run("pubkey missing", func(t *testing.T) {
		logPath, _ := buildTestSandboxLog(t, 3)
		if err := os.Remove(SandboxPubKeyPath(logPath)); err != nil {
			t.Fatal(err)
		}
		_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if w, err := NewSandboxWriter(logPath, otherPriv); err == nil {
			_ = w.Close()
			t.Fatal("expected reopen with mismatched key and missing .pub to fail closed")
		} else if !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("expected key mismatch error, got: %v", err)
		}
		if _, err := os.Stat(SandboxPubKeyPath(logPath)); !os.IsNotExist(err) {
			t.Fatalf("mismatched key must not rewrite .pub sidecar: stat err=%v", err)
		}
	})

	t.Run("pubkey missing same key repairs", func(t *testing.T) {
		logPath, priv := buildTestSandboxLog(t, 2)
		if err := os.Remove(SandboxPubKeyPath(logPath)); err != nil {
			t.Fatal(err)
		}
		w, err := NewSandboxWriter(logPath, priv)
		if err != nil {
			t.Fatalf("reopen with matching key and missing .pub: %v", err)
		}
		if _, err := w.Write(SandboxRecord{Agent: "a", Tool: "t", Decision: "ALLOW", Reason: "resumed"}); err != nil {
			t.Fatalf("resumed Write: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		count, err := VerifySandbox(logPath, "")
		if err != nil {
			t.Fatalf("VerifySandbox after .pub repair failed: %v", err)
		}
		if count != 3 {
			t.Fatalf("expected 3 records, got %d", count)
		}
	})
}

func TestSandboxCheckpointFailureDoesNotCorruptChain(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewSandboxWriter(logPath, priv)
	if err != nil {
		t.Fatalf("NewSandboxWriter: %v", err)
	}
	defer func() { _ = w.Close() }()

	for i := 0; i < 2; i++ {
		if _, err := w.Write(SandboxRecord{Agent: "a", Tool: "t", Decision: "ALLOW", Reason: "ok"}); err != nil {
			t.Fatalf("Write(%d): %v", i, err)
		}
	}

	ckptPath := SandboxCheckpointPath(logPath)
	if err := os.Remove(ckptPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ckptPath, 0o755); err != nil {
		t.Fatal(err)
	}

	// The record is durably appended and fsynced; only the checkpoint write fails.
	if _, err := w.Write(SandboxRecord{Agent: "a", Tool: "t", Decision: "BLOCK", Reason: "ckpt fails"}); err == nil {
		t.Fatal("expected Write to return checkpoint error")
	}
	if w.Healthy() {
		t.Fatal("expected writer to be unhealthy after checkpoint failure")
	}

	// Restore the checkpoint path and ensure the next write advances seq
	// instead of reusing the durably appended record's seq/prev_hash.
	if err := os.Remove(ckptPath); err != nil {
		t.Fatal(err)
	}
	got, err := w.Write(SandboxRecord{Agent: "a", Tool: "t", Decision: "ALLOW", Reason: "after recovery"})
	if err != nil {
		t.Fatalf("Write after checkpoint recovery failed: %v", err)
	}
	if got.Seq != 3 {
		t.Fatalf("expected seq 3 after failed checkpoint, got %d", got.Seq)
	}
	if !w.Healthy() {
		t.Fatal("expected writer to be healthy after successful checkpoint write")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	count, err := VerifySandbox(logPath, "")
	if err != nil {
		t.Fatalf("VerifySandbox after checkpoint failure recovery failed: %v", err)
	}
	if count != 4 {
		t.Fatalf("expected 4 records, got %d", count)
	}
}

func TestSandboxRestartRepairsStaleOrMissingCheckpoint(t *testing.T) {
	t.Run("stale checkpoint", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "audit.jsonl")
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		w1, err := NewSandboxWriter(logPath, priv)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if _, err := w1.Write(SandboxRecord{Agent: "a", Tool: "t", Decision: "ALLOW", Reason: "ok"}); err != nil {
				t.Fatal(err)
			}
		}
		staleCkpt, err := os.ReadFile(SandboxCheckpointPath(logPath))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w1.Write(SandboxRecord{Agent: "a", Tool: "t", Decision: "MONITOR", Reason: "third"}); err != nil {
			t.Fatal(err)
		}
		if err := w1.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(SandboxCheckpointPath(logPath), staleCkpt, 0o644); err != nil {
			t.Fatal(err)
		}

		w2, err := NewSandboxWriter(logPath, priv)
		if err != nil {
			t.Fatalf("reopen with stale checkpoint: %v", err)
		}
		if err := w2.Close(); err != nil {
			t.Fatal(err)
		}
		count, err := VerifySandbox(logPath, "")
		if err != nil {
			t.Fatalf("VerifySandbox after stale checkpoint repair failed: %v", err)
		}
		if count != 3 {
			t.Fatalf("expected 3 records, got %d", count)
		}
	})

	t.Run("missing checkpoint", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "audit.jsonl")
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		w1, err := NewSandboxWriter(logPath, priv)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w1.Write(SandboxRecord{Agent: "a", Tool: "t", Decision: "ALLOW", Reason: "ok"}); err != nil {
			t.Fatal(err)
		}
		if err := w1.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(SandboxCheckpointPath(logPath)); err != nil {
			t.Fatal(err)
		}

		w2, err := NewSandboxWriter(logPath, priv)
		if err != nil {
			t.Fatalf("reopen with missing checkpoint: %v", err)
		}
		if err := w2.Close(); err != nil {
			t.Fatal(err)
		}
		count, err := VerifySandbox(logPath, "")
		if err != nil {
			t.Fatalf("VerifySandbox after missing checkpoint repair failed: %v", err)
		}
		if count != 1 {
			t.Fatalf("expected 1 record, got %d", count)
		}
	})
}

func TestLoadOrCreateSandboxKeyIdempotentAndPermissions(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "nested", "sandbox.key")

	priv1, err := LoadOrCreateSandboxKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateSandboxKey (create): %v", err)
	}
	if len(priv1) != ed25519.PrivateKeySize {
		t.Fatalf("unexpected private key length %d", len(priv1))
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected key mode 0600, got %04o", info.Mode().Perm())
	}

	priv2, err := LoadOrCreateSandboxKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateSandboxKey (reload): %v", err)
	}
	if !priv1.Equal(priv2) {
		t.Fatal("LoadOrCreateSandboxKey is not idempotent")
	}

	for _, mode := range []os.FileMode{0o644, 0o640, 0o604} {
		if err := os.Chmod(keyPath, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOrCreateSandboxKey(keyPath); err == nil {
			t.Fatalf("expected mode %04o to be rejected", mode)
		} else if !strings.Contains(err.Error(), "permissions") {
			t.Fatalf("expected permissions error for mode %04o, got: %v", mode, err)
		}
	}

	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateSandboxKey(keyPath); err != nil {
		t.Fatalf("expected mode 0600 key to load: %v", err)
	}
}

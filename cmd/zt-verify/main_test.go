package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/core"
)

func buildTestLog(t *testing.T, count int) (logPath, pubPath, ckptDir string) {
	t.Helper()
	dir := t.TempDir()
	skey, vkey, err := audit.GenerateKeypair("zerotrust-broker-k1")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "audit.key")
	pubPath = filepath.Join(dir, "audit.pub")
	if err := os.WriteFile(keyPath, []byte(skey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, []byte(vkey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	logPath = filepath.Join(dir, "audit.jsonl")
	ckptDir = filepath.Join(dir, "checkpoints")
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

	w, err := audit.Open(audit.WriterConfig{
		Path:               logPath,
		KeyPath:            keyPath,
		CheckpointDir:      ckptDir,
		CheckpointRecords:  10,
		CheckpointInterval: time.Hour,
		BrokerID:           "broker-cli-test",
		Clock:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= count; i++ {
		outcome := core.Allow
		if i == 5 {
			outcome = core.Block
		}
		_, err := w.Append(context.Background(), core.AuditInput{
			Kind:      core.KindCallCompleted,
			MCPMethod: "tools/call",
			Verdict: &core.Verdict{
				Outcome: outcome,
				Operator: core.OperatorExplanation{
					Summary: "cli test record",
				},
			},
			Outcome: core.OutcomeExecuted,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	return logPath, pubPath, ckptDir
}

func TestCLICheckExitCodesAndOutput(t *testing.T) {
	t.Run("exit_0_OK_human_and_json", func(t *testing.T) {
		logPath, pubPath, ckptDir := buildTestLog(t, 20)

		var out, errBuf bytes.Buffer
		code := run([]string{"check", "--log", logPath, "--pubkey", pubPath, "--checkpoints", ckptDir}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "OK: 20 records verified across 1 segment (seq 1..20)") {
			t.Fatalf("unexpected human output:\n%s", out.String())
		}

		out.Reset()
		code = run([]string{"check", "--log", logPath, "--pubkey", pubPath, "--checkpoints", ckptDir, "--json"}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("expected exit 0, got %d", code)
		}
		var rep audit.VerifyReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("invalid JSON output: %v", err)
		}
		if rep.Status != "OK" || rep.ExitCode != 0 || rep.RecordsChecked != 20 {
			t.Fatalf("unexpected JSON report: %+v", rep)
		}
	})

	t.Run("exit_1_MODIFIED_human_and_json", func(t *testing.T) {
		logPath, pubPath, ckptDir := buildTestLog(t, 20)
		raw, _ := os.ReadFile(logPath)
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		lines[4] = strings.Replace(lines[4], `"BLOCK"`, `"ALLOW"`, 1)
		_ = os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o640)

		var out, errBuf bytes.Buffer
		code := run([]string{"check", "--log", logPath, "--pubkey", pubPath, "--checkpoints", ckptDir}, &out, &errBuf)
		if code != exitTamperDetected {
			t.Fatalf("expected exit 1, got %d", code)
		}
		if !strings.Contains(out.String(), "TAMPER DETECTED [MODIFIED]") {
			t.Fatalf("unexpected human output:\n%s", out.String())
		}

		out.Reset()
		code = run([]string{"check", "--log", logPath, "--pubkey", pubPath, "--checkpoints", ckptDir, "--json"}, &out, &errBuf)
		if code != exitTamperDetected {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var rep audit.VerifyReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Status != "TAMPER_DETECTED" || len(rep.Findings) == 0 || rep.Findings[0].Class != audit.ClassModified {
			t.Fatalf("unexpected JSON report: %+v", rep)
		}
	})

	t.Run("exit_1_TRUNCATED_human_and_json", func(t *testing.T) {
		logPath, pubPath, ckptDir := buildTestLog(t, 20)
		raw, _ := os.ReadFile(logPath)
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		_ = os.WriteFile(logPath, []byte(strings.Join(lines[:15], "\n")+"\n"), 0o640)

		var out, errBuf bytes.Buffer
		code := run([]string{"check", "--log", logPath, "--pubkey", pubPath, "--checkpoints", ckptDir}, &out, &errBuf)
		if code != exitTamperDetected {
			t.Fatalf("expected exit 1, got %d", code)
		}
		if !strings.Contains(out.String(), "TAMPER DETECTED [TRUNCATED]") {
			t.Fatalf("unexpected human output:\n%s", out.String())
		}

		out.Reset()
		code = run([]string{"check", "--log", logPath, "--pubkey", pubPath, "--checkpoints", ckptDir, "--json"}, &out, &errBuf)
		if code != exitTamperDetected {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var rep audit.VerifyReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Findings[0].Class != audit.ClassTruncated {
			t.Fatalf("expected TRUNCATED, got %+v", rep.Findings)
		}
	})

	t.Run("exit_1_REORDERED_human_and_json", func(t *testing.T) {
		logPath, pubPath, ckptDir := buildTestLog(t, 20)
		raw, _ := os.ReadFile(logPath)
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		lines[3], lines[4] = lines[4], lines[3]
		_ = os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o640)

		var out, errBuf bytes.Buffer
		code := run([]string{"check", "--log", logPath, "--pubkey", pubPath, "--checkpoints", ckptDir}, &out, &errBuf)
		if code != exitTamperDetected {
			t.Fatalf("expected exit 1, got %d", code)
		}
		if !strings.Contains(out.String(), "TAMPER DETECTED [REORDERED]") {
			t.Fatalf("unexpected human output:\n%s", out.String())
		}

		out.Reset()
		code = run([]string{"check", "--log", logPath, "--pubkey", pubPath, "--checkpoints", ckptDir, "--json"}, &out, &errBuf)
		if code != exitTamperDetected {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var rep audit.VerifyReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Findings[0].Class != audit.ClassReordered {
			t.Fatalf("expected REORDERED, got %+v", rep.Findings)
		}
	})

	t.Run("exit_2_usage_and_missing_file", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := run([]string{}, &out, &errBuf); code != exitUsageOrIO {
			t.Fatalf("expected exit 2 for empty args, got %d", code)
		}
		if code := run([]string{"check", "--log", "/nonexistent/audit.jsonl", "--pubkey", "/nonexistent/audit.pub"}, &out, &errBuf); code != exitUsageOrIO {
			t.Fatalf("expected exit 2 for missing file, got %d", code)
		}
	})
}

func TestCLIInspectAndExport(t *testing.T) {
	logPath, pubPath, ckptDir := buildTestLog(t, 10)

	var out, errBuf bytes.Buffer
	code := run([]string{"inspect", "--log", logPath, "--seq", "5"}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("inspect exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Record seq=5") || !strings.Contains(out.String(), "hash_matches:  true") {
		t.Fatalf("unexpected inspect output:\n%s", out.String())
	}

	out.Reset()
	code = run([]string{"export", "--log", logPath, "--pubkey", pubPath, "--checkpoints", ckptDir, "--format", "ocsf"}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("export ocsf exit=%d stderr=%s", code, errBuf.String())
	}
	if got := len(strings.Split(strings.TrimSpace(out.String()), "\n")); got != 10 {
		t.Fatalf("expected 10 OCSF lines, got %d", got)
	}

	out.Reset()
	code = run([]string{"export", "--log", logPath, "--pubkey", pubPath, "--checkpoints", ckptDir, "--format", "ocsf-findings"}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("export ocsf-findings exit=%d stderr=%s", code, errBuf.String())
	}
	// Only record 5 is BLOCK; the other 9 are ALLOW with 0 signals.
	if got := len(strings.Split(strings.TrimSpace(out.String()), "\n")); got != 1 {
		t.Fatalf("expected 1 OCSF finding line, got %d", got)
	}
}

func TestCLIExportECS(t *testing.T) {
	logPath, pubPath, ckptDir := buildTestLog(t, 10)

	var out, errBuf bytes.Buffer
	code := run([]string{"export", "--log", logPath, "--pubkey", pubPath, "--checkpoints", ckptDir, "--format", "ecs"}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("export ecs exit=%d stderr=%s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 10 {
		t.Fatalf("expected 10 ECS lines, got %d", len(lines))
	}
	for i, line := range lines {
		var doc map[string]any
		if err := json.Unmarshal([]byte(line), &doc); err != nil {
			t.Fatalf("line %d is not JSON: %v", i+1, err)
		}
		ecsMeta, ok := doc["ecs"].(map[string]any)
		if !ok || ecsMeta["version"] != "8.11.0" {
			t.Fatalf("line %d ecs.version = %v, want 8.11.0", i+1, doc["ecs"])
		}
		if doc["@timestamp"] == "" || doc["event"] == nil || doc["arcus"] == nil {
			t.Fatalf("line %d missing @timestamp/event/arcus: %v", i+1, doc)
		}
		arcus, _ := doc["arcus"].(map[string]any)
		if arcus["seq"] != float64(i+1) {
			t.Fatalf("line %d arcus.seq = %v, want %d", i+1, arcus["seq"], i+1)
		}
		if i > 0 {
			if arcus["prev_hash"] == nil || arcus["prev_hash"] == "" {
				t.Fatalf("line %d arcus.prev_hash empty, want the previous record hash", i+1)
			}
		}
	}

	// An unknown format is a usage error (exit 2).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"export", "--log", logPath, "--pubkey", pubPath, "--format", "yaml"}, &out, &errBuf); code != exitUsageOrIO {
		t.Fatalf("export --format yaml exit=%d, want 2 (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "ocsf") || !strings.Contains(errBuf.String(), "ecs") {
		t.Fatalf("error should list the supported formats, got: %s", errBuf.String())
	}
}

func TestCLICheckSandboxAutoDetectAndTamper(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	w, err := audit.NewSandboxWriter(logPath, nil)
	if err != nil {
		t.Fatalf("NewSandboxWriter: %v", err)
	}
	decisions := []string{"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}
	for i := 0; i < 5; i++ {
		if _, err := w.Write(audit.SandboxRecord{
			RunID:    "run-cli",
			Agent:    "agent-1",
			Tool:     "fs.read",
			Decision: decisions[i%len(decisions)],
			Reason:   "cli sandbox test",
		}); err != nil {
			t.Fatalf("Write(%d): %v", i, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// Auto-detect sandbox format and auto-discover <log>.pub without --pubkey or --format.
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "--log", logPath}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "OK: 5 sandbox records verified (seq 0..4)") {
		t.Fatalf("unexpected human output: %s", out.String())
	}

	// Explicit --format sandbox --json.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--log", logPath, "--format", "sandbox", "--json"}, &out, &errBuf)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	var rep sandboxVerifyOutput
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if rep.Status != "OK" || rep.RecordsChecked != 5 || rep.Format != "sandbox" {
		t.Fatalf("unexpected JSON report: %+v", rep)
	}

	// Truncate last line -> must exit 1 (detected via <log>.ckpt).
	raw, _ := os.ReadFile(logPath)
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if err := os.WriteFile(logPath, []byte(strings.Join(lines[:len(lines)-1], "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--log", logPath}, &out, &errBuf)
	if code != exitTamperDetected {
		t.Fatalf("expected exit 1 on truncated sandbox log, got %d (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "TAMPER DETECTED") {
		t.Fatalf("unexpected tamper output: %s", out.String())
	}
}

func TestKeygen(t *testing.T) {
	dir := t.TempDir()
	key, pub := filepath.Join(dir, "key"), filepath.Join(dir, "pub")
	invoke := func(name, k, p string, want int) {
		t.Helper()
		var out, diag bytes.Buffer
		code := run([]string{"keygen", "--name", name, "--out-key", k, "--out-pub", p}, &out, &diag)
		if code != want || out.Len() != 0 || (want == exitOK) != (diag.Len() == 0) || strings.Contains(diag.String(), "PRIVATE+KEY") {
			t.Fatalf("unexpected keygen result: code %d, output lengths %d/%d", code, out.Len(), diag.Len())
		}
	}
	invoke("broker", key, pub, exitOK)
	for _, path := range []string{key, pub} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("expected private file", path)
		}
	}
	signer, err := audit.LoadSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := audit.LoadVerifiers(pub)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := ring.Verifier("broker", signer.KeyHash())
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("test checkpoint")
	sig, err := signer.Sign(msg)
	if err != nil || !verifier.Verify(msg, sig) {
		t.Fatal("key pair mismatch")
	}
	fresh := filepath.Join(dir, "fresh")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(fresh, link); err != nil {
		t.Fatal(err)
	}
	for _, existing := range []string{key, pub, link} {
		before, err := os.Lstat(existing)
		if err != nil {
			t.Fatal(err)
		}
		invoke("other", fresh, existing, exitUsageOrIO)
		invoke("other", existing, fresh, exitUsageOrIO)
		after, err := os.Lstat(existing)
		if err != nil || !os.SameFile(before, after) {
			t.Fatal("changed existing path")
		}
		if _, err := os.Lstat(fresh); !os.IsNotExist(err) {
			t.Fatal("unexpected leftover file")
		}
	}
	invoke("broker", fresh, fresh, exitUsageOrIO)
	invoke("broker", fresh, filepath.Join(dir, "absent", "pub"), exitUsageOrIO)
	if _, err := os.Lstat(fresh); !os.IsNotExist(err) {
		t.Fatal("failed to clean up key")
	}
}

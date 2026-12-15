package soc

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/core"
)

func verifyReport(t *testing.T, logPath, pubPath, ckptDir string) *audit.VerifyReport {
	t.Helper()
	report, err := audit.Verify(audit.VerifyOptions{
		LogDir:        filepath.Dir(logPath),
		PubkeyPath:    pubPath,
		CheckpointDir: ckptDir,
	})
	if err != nil {
		t.Fatalf("audit.Verify: %v", err)
	}
	return report
}

// The dashboard must not invent its own verdict: its classes and status come
// straight from the same verifier zt-verify calls.
func TestIntegrityStatusMatchesVerify(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tamper bool
		wantOK bool
	}{
		{name: "untampered", wantOK: true},
		{name: "tampered", tamper: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, logPath, pubPath, ckptDir := fixtureLog(t, 20)
			if tc.tamper {
				raw, err := os.ReadFile(logPath)
				if err != nil {
					t.Fatal(err)
				}
				lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
				found := false
				for i, line := range lines {
					if strings.Contains(line, `"decision":"BLOCK"`) {
						lines[i] = strings.Replace(line, `"BLOCK"`, `"ALLOW"`, 1)
						found = true
						break
					}
				}
				if !found {
					t.Fatal("fixture has no BLOCK decision to tamper with")
				}
				if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o640); err != nil {
					t.Fatal(err)
				}
			}
			report := verifyReport(t, logPath, pubPath, ckptDir)
			checker := newIntegrityChecker(logPath, pubPath, ckptDir, "", "")
			checker.refresh()
			status := checker.snapshot()
			if status.Status != report.Status {
				t.Fatalf("status = %q, zt-verify = %q (findings: %+v)", status.Status, report.Status, report.Findings)
			}
			if len(status.Classes) != len(report.Findings) {
				t.Fatalf("classes = %v, findings = %+v", status.Classes, report.Findings)
			}
			wantClasses := make(map[string]bool)
			for _, f := range report.Findings {
				wantClasses[string(f.Class)] = true
			}
			for _, c := range status.Classes {
				if !wantClasses[c] {
					t.Fatalf("class %q not reported by zt-verify: %+v", c, report.Findings)
				}
			}
			if tc.wantOK {
				if status.Status != "OK" || status.VerifiedSeq != report.HeadSeq {
					t.Fatalf("clean log status: %+v (report head %d)", status, report.HeadSeq)
				}
			} else {
				if status.Status != "TAMPER_DETECTED" || len(status.Classes) == 0 || status.Detail == "" {
					t.Fatalf("tamper status: %+v", status)
				}
			}
		})
	}
}

func rewriteCheckpoints(t *testing.T, dir string, transform func([]byte) []byte) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".ckpt") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, transform(raw), 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWitnessCosignatureRequiresRealSignature(t *testing.T) {
	w, logPath, pubPath, ckptDir := fixtureLog(t, 4)
	if err := w.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	brokerVerifiers, err := audit.LoadVerifiers(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(ckptDir, "latest.ckpt"))
	if err != nil {
		t.Fatal(err)
	}

	witnessSkey, witnessVkey, err := audit.GenerateKeypair("zerotrust-witness-w1")
	if err != nil {
		t.Fatal(err)
	}
	witnessPubPath := filepath.Join(t.TempDir(), "witness.pub")
	if err := os.WriteFile(witnessPubPath, []byte(witnessVkey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// A fake witness text line with a well-formed but bogus signature must not count.
	fakeSig := base64.StdEncoding.EncodeToString(make([]byte, 68))
	fakeRaw := audit.AppendCosignature(raw, "— zerotrust-witness-w1 "+fakeSig)
	rewriteCheckpoints(t, ckptDir, func([]byte) []byte { return fakeRaw })
	checker := newIntegrityChecker(logPath, pubPath, ckptDir, witnessPubPath, "")
	checker.refresh()
	fakeStatus := checker.snapshot()
	if fakeStatus.WitnessCosigned || fakeStatus.LatestWitness != "" {
		t.Fatalf("fake witness cosignature accepted: %+v", fakeStatus)
	}
	if fakeStatus.Status != "TAMPER_DETECTED" {
		t.Fatalf("fake witness signature should fail crypto verification: %+v", fakeStatus)
	}

	// A real Ed25519 witness cosignature over the checkpoint body must verify.
	cp, err := audit.VerifyCheckpoint(raw, brokerVerifiers, nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(witnessSkey)
	if err != nil {
		t.Fatal(err)
	}
	body := audit.FormatCheckpointBody(cp.Origin, cp.Size, cp.Root, cp.Head)
	witnessSigned, err := note.Sign(&note.Note{Text: body}, signer)
	if err != nil {
		t.Fatal(err)
	}
	sigLines := strings.Split(strings.TrimSpace(string(witnessSigned)), "\n")
	realRaw := audit.AppendCosignature(raw, sigLines[len(sigLines)-1])
	rewriteCheckpoints(t, ckptDir, func([]byte) []byte { return realRaw })

	realChecker := newIntegrityChecker(logPath, pubPath, ckptDir, witnessPubPath, "")
	realChecker.refresh()
	realStatus := realChecker.snapshot()
	if realStatus.Status != "OK" || !realStatus.WitnessCosigned || realStatus.LatestWitness != "zerotrust-witness-w1" {
		t.Fatalf("real witness cosignature not verified: %+v", realStatus)
	}

	// Without a witness public key there is no cryptographic verification, so it must not claim cosigning.
	noKeyChecker := newIntegrityChecker(logPath, pubPath, ckptDir, "", "")
	noKeyChecker.refresh()
	if noKeyStatus := noKeyChecker.snapshot(); noKeyStatus.WitnessCosigned || noKeyStatus.LatestWitness != "" {
		t.Fatalf("witness cosigned claimed without witness pubkey: %+v", noKeyStatus)
	}
}

func TestIntegritySurfacesUnmatchedDispatches(t *testing.T) {
	w, logPath, pubPath, ckptDir := fixtureLog(t, 4)
	if _, err := w.Append(context.Background(), core.AuditInput{
		Kind:       core.KindCallDispatched,
		DecisionID: "dec_unmatched",
		MCPMethod:  "tools/call",
		Verdict:    &core.Verdict{Outcome: core.Allow},
		Outcome:    core.OutcomeExecuted,
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	checker := newIntegrityChecker(logPath, pubPath, ckptDir, "", "")
	checker.refresh()
	status := checker.snapshot()
	if status.Status == "OK" || status.UnmatchedDispatches != 1 {
		t.Fatalf("unmatched dispatch not surfaced: %+v", status)
	}
	if !containsString(status.Classes, string(audit.FindingUnmatchedDispatch)) {
		t.Fatalf("missing unmatched_dispatch class: %+v", status.Classes)
	}
}

func TestMissingPubkeyIsUnverifiedNotTampered(t *testing.T) {
	_, logPath, _, ckptDir := fixtureLog(t, 4)
	checker := newIntegrityChecker(logPath, filepath.Join(filepath.Dir(logPath), "missing.pub"), ckptDir, "", "")
	checker.refresh()
	status := checker.snapshot()
	if status.Status != "UNVERIFIED" || status.Detail == "" {
		t.Fatalf("missing key status: %+v", status)
	}
	if len(status.Classes) != 0 {
		t.Fatalf("missing key must not be a tamper class: %v", status.Classes)
	}
}

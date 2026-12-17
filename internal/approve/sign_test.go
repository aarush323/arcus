package approve

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/gateway"
)

// TestSignReceiptPassesVerifyReceipt proves the round trip: a receipt produced by
// SignReceipt must pass HTTP.verifyReceipt with the matching public key.
func TestSignReceiptPassesVerifyReceipt(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	req := baseReq(fixedNow)

	rec := gateway.ApprovalReceipt{
		DecisionID:   req.DecisionID,
		Nonce:        req.Nonce,
		AgentID:      req.AgentID,
		Tool:         req.Tool,
		ArgsSHA256:   req.ArgsSHA256,
		PolicyDigest: req.PolicyDigest,
		Approved:     true,
		ApproverID:   "alice+bob",
		ExpiresAt:    req.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}
	signed := SignReceipt(priv, "approver-k1", rec)
	if signed.KeyID != "approver-k1" {
		t.Fatalf("KeyID = %q", signed.KeyID)
	}
	if signed.Signature == "" {
		t.Fatal("Signature empty after SignReceipt")
	}
	// Signing must not alter the signed fields.
	if signed.DecisionID != rec.DecisionID || signed.Tool != rec.Tool || signed.ApproverID != rec.ApproverID {
		t.Fatalf("SignReceipt mutated the receipt: %+v", signed)
	}

	h := NewHTTP("http://unused.invalid")
	h.pubKey = pub
	h.requireSigned = true
	h.now = func() time.Time { return fixedNow }
	ans := gateway.ApprovalAnswer{Approved: true, ApproverID: "alice+bob", Reason: "ok", Receipt: &signed}
	if err := h.verifyReceipt(req, ans); err != nil {
		t.Fatalf("SignReceipt output failed verifyReceipt: %v", err)
	}
}

// TestSignReceiptWrongKeyFails makes sure the same verification rejects a receipt
// signed by a different key.
func TestSignReceiptWrongKeyFails(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	req := baseReq(fixedNow)
	rec := gateway.ApprovalReceipt{
		DecisionID:   req.DecisionID,
		Nonce:        req.Nonce,
		AgentID:      req.AgentID,
		Tool:         req.Tool,
		ArgsSHA256:   req.ArgsSHA256,
		PolicyDigest: req.PolicyDigest,
		Approved:     true,
		ApproverID:   "alice",
		ExpiresAt:    req.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}
	signed := SignReceipt(otherPriv, "approver-k1", rec)
	h := NewHTTP("http://unused.invalid")
	h.pubKey = pub
	h.requireSigned = true
	h.now = func() time.Time { return fixedNow }
	ans := gateway.ApprovalAnswer{Approved: true, ApproverID: "alice", Receipt: &signed}
	if err := h.verifyReceipt(req, ans); err == nil || !strings.Contains(err.Error(), "signature invalid") {
		t.Fatalf("want signature invalid, got %v", err)
	}
}

func TestLoadPrivateKeyFormats(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemPath := filepath.Join(dir, "k.pem")
	if err := os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	b64Path := filepath.Join(dir, "k.b64")
	if err := os.WriteFile(b64Path, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hexPath := filepath.Join(dir, "k.hex")
	if err := os.WriteFile(hexPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	seedPath := filepath.Join(dir, "k.seed")
	if err := os.WriteFile(seedPath, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, path string }{
		{"pkcs8 pem", pemPath},
		{"base64 64B", b64Path},
		{"hex 64B", hexPath},
		{"base64 32B seed", seedPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := LoadPrivateKey(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Equal(priv) {
				t.Fatal("loaded key does not match the original private key")
			}
			gotPub, ok := got.Public().(ed25519.PublicKey)
			if !ok || !gotPub.Equal(pub) {
				t.Fatal("loaded key does not derive the original public key")
			}
		})
	}

	if _, err := LoadPrivateKey(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing key file must fail")
	}
	badPath := filepath.Join(dir, "bad")
	if err := os.WriteFile(badPath, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(badPath); err == nil {
		t.Fatal("garbage key file must fail")
	}
}

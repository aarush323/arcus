package approver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/approve"
	"github.com/aarush323/zscalerthon/internal/gateway"
)

func sampleRequest() Request {
	return Request{
		DecisionID: "dec-0042", AgentID: "finance", Tool: "payment_transfer",
		ArgsSHA256: "abc123", ArgsShape: json.RawMessage(`{"amount":"number"}`),
		ResourceClass: "Restricted", RiskMilli: 900,
		Reason: "high-value transfer", Rules: json.RawMessage(`[]`),
		ExpiresAt: "2026-01-31T12:05:00Z",
	}
}

func TestAlwaysModes(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want bool
	}{
		{ModeApproveAll, true},
		{ModeDenyAll, false},
	} {
		a, err := New(tc.mode, "")
		if err != nil {
			t.Fatal(err)
		}
		got := a.Decide(sampleRequest())
		if got.Approved != tc.want {
			t.Errorf("%s: approved = %v, want %v", tc.mode, got.Approved, tc.want)
		}
		if got.ApproverID != "sim-approver-"+tc.mode {
			t.Errorf("%s: approver_id = %q", tc.mode, got.ApproverID)
		}
	}
	if _, err := New("unknown", ""); err == nil {
		t.Error("unknown mode accepted")
	}
	if _, err := New(ModeScripted, ""); err == nil {
		t.Error("scripted mode accepted without script")
	}
}

func TestScriptedMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "script.json")
	def := false
	script := Script{
		Rules: []Rule{
			{Tool: "payment_transfer", ArgsSHA256: "abc123", Approved: true, Reason: "known payee"},
			{DecisionIDPattern: "^evil-", Approved: false, Reason: "malicious"},
		},
		Decisions: map[string]bool{"file_share": false, "dec-special": true},
		Reasons:   map[string]string{"file_share": "no external shares"},
		Default:   &def,
	}
	if err := WriteScript(path, script); err != nil {
		t.Fatal(err)
	}
	a, err := New(ModeScripted, path)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		req  Request
		want bool
		why  string
	}{
		{sampleRequest(), true, "known payee"},
		{Request{DecisionID: "evil-1", Tool: "email_send", ArgsSHA256: "x"}, false, "malicious"},
		{Request{DecisionID: "d2", Tool: "file_share", ArgsSHA256: "y"}, false, "no external shares"},
		{Request{DecisionID: "dec-special", Tool: "ticket_update", ArgsSHA256: "z"}, true, "scripted decision"},
		{Request{DecisionID: "d3", Tool: "host_isolate", ArgsSHA256: "q"}, false, "no matching script rule"},
		{Request{DecisionID: "", Tool: "email_send"}, false, "invalid request: missing decision_id or tool"},
	}
	for _, c := range cases {
		got := a.Decide(c.req)
		if got.Approved != c.want || got.Reason != c.why {
			t.Errorf("%+v: got %+v, want approved=%v reason=%q", c.req, got, c.want, c.why)
		}
	}
}

func TestHTTPContract(t *testing.T) {
	a, err := New(ModeApproveAll, "")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(a.Handler())
	defer ts.Close()
	b, _ := json.Marshal(sampleRequest())
	resp, err := http.Post(ts.URL+"/approve", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var out Response
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if !out.Approved || out.ApproverID == "" || out.Reason == "" {
		t.Fatalf("bad response: %+v", out)
	}

	bad, err := http.Post(ts.URL+"/approve", "application/json", bytes.NewReader([]byte("{")))
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Body.Close()
	if bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed request status = %d", bad.StatusCode)
	}

	health, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer health.Body.Close()
	if health.StatusCode != http.StatusOK {
		t.Fatalf("healthz status = %d", health.StatusCode)
	}
}

func TestSignedReceiptEndToEnd(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	// Exercise LoadPrivateKey with PKCS8 PEM, base64, and hex.
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemPath := filepath.Join(dir, "key.pem")
	b64Path := filepath.Join(dir, "key.b64")
	hexPath := filepath.Join(dir, "key.hex")
	if err := os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b64Path, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hexPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{pemPath, b64Path, hexPath} {
		loaded, err := LoadPrivateKey(p)
		if err != nil {
			t.Fatalf("LoadPrivateKey(%s): %v", p, err)
		}
		if !bytes.Equal(loaded, priv) {
			t.Fatalf("LoadPrivateKey(%s) mismatch", p)
		}
	}

	pubPath := filepath.Join(dir, "approver.pub")
	if err := WritePublicKeyPEM(pubPath, pub); err != nil {
		t.Fatal(err)
	}

	a, err := New(ModeApproveAll, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetSigningKey("approver-test", priv); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(a.Handler())
	defer ts.Close()

	client, err := approve.NewHTTPWithConfig(approve.HTTPConfig{
		URL:           ts.URL + "/approve",
		PubkeyPath:    pubPath,
		RequireSigned: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := gateway.ApprovalRequest{
		DecisionID:   "dec_e2e_1",
		Nonce:        "00112233445566778899aabbccddeeff",
		AgentID:      "finance",
		Tool:         "payment_transfer",
		ArgsSHA256:   "abcdef0123456789",
		PolicyDigest: "1234567890abcdef",
		ExpiresAt:    time.Now().UTC().Add(20 * time.Second),
	}
	ans, err := client.Approve(context.Background(), req)
	if err != nil {
		t.Fatalf("Approve failed: %v", err)
	}
	if !ans.Approved || ans.Receipt == nil || ans.Receipt.KeyID != "approver-test" {
		t.Fatalf("unexpected answer: %+v", ans)
	}
	// Replay must be rejected.
	if _, err := client.Approve(context.Background(), req); err == nil {
		t.Fatal("replay of signed receipt was accepted")
	}
}

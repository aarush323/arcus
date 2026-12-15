package approve

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/tlsutil"
)

func writeTestPubkeyPEM(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "approver.pub")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func signReceipt(priv ed25519.PrivateKey, rec gateway.ApprovalReceipt) gateway.ApprovalReceipt {
	sig := ed25519.Sign(priv, canonicalApprovalPayload(rec))
	rec.Signature = base64.StdEncoding.EncodeToString(sig)
	return rec
}

func baseReq(now time.Time) gateway.ApprovalRequest {
	return gateway.ApprovalRequest{
		DecisionID:    "dec_broker_001",
		Nonce:         "0123456789abcdef0123456789abcdef",
		AgentID:       "finance",
		Tool:          "payment_transfer",
		ArgsSHA256:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ArgsShape:     map[string]string{"amount": "number"},
		PolicyDigest:  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		ResourceClass: "Restricted",
		RiskMilli:     900,
		Reason:        "high value transfer",
		Rules:         []string{"step-up-payment"},
		ExpiresAt:     now.Add(20 * time.Second).UTC(),
	}
}

func makeValidAnswer(priv ed25519.PrivateKey, req gateway.ApprovalRequest, approved bool) gateway.ApprovalAnswer {
	rec := gateway.ApprovalReceipt{
		DecisionID:   req.DecisionID,
		Nonce:        req.Nonce,
		AgentID:      req.AgentID,
		Tool:         req.Tool,
		ArgsSHA256:   req.ArgsSHA256,
		PolicyDigest: req.PolicyDigest,
		Approved:     approved,
		ApproverID:   "sim-approver-approve-all",
		ExpiresAt:    req.ExpiresAt.UTC().Format(time.RFC3339Nano),
		KeyID:        "approver-k1",
	}
	rec = signReceipt(priv, rec)
	return gateway.ApprovalAnswer{
		Approved:   approved,
		ApproverID: rec.ApproverID,
		Reason:     "approved",
		Receipt:    &rec,
	}
}

func TestSignedReceiptValidAndKeyFormats(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req gateway.ApprovalRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(makeValidAnswer(priv, req, true))
	}))
	defer srv.Close()

	// Write PEM, raw base64, and JSON keyring forms of the same public key.
	dir := t.TempDir()
	pemPath := writeTestPubkeyPEM(t, pub)
	b64Path := filepath.Join(dir, "approver.b64")
	if err := os.WriteFile(b64Path, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	keyringPath := filepath.Join(dir, "approver.json")
	kr, _ := json.Marshal(map[string]string{"approver-k1": base64.StdEncoding.EncodeToString(pub)})
	if err := os.WriteFile(keyringPath, kr, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{"pem", pemPath},
		{"base64", b64Path},
		{"keyring", keyringPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewHTTPWithConfig(HTTPConfig{
				URL:           srv.URL,
				PubkeyPath:    tc.path,
				RequireSigned: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			client.now = func() time.Time { return fixedNow }
			ans, err := client.Approve(context.Background(), baseReq(fixedNow))
			if err != nil {
				t.Fatalf("expected valid signed approval, got err: %v", err)
			}
			if !ans.Approved || ans.Receipt == nil {
				t.Fatalf("unexpected answer: %+v", ans)
			}
		})
	}
}

func TestSignedReceiptTamperingRejected(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := writeTestPubkeyPEM(t, pub)
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name   string
		mutate func(req gateway.ApprovalRequest, ans *gateway.ApprovalAnswer)
		want   string
	}{
		{
			name: "missing_receipt",
			mutate: func(_ gateway.ApprovalRequest, ans *gateway.ApprovalAnswer) {
				ans.Receipt = nil
			},
			want: "missing signed receipt",
		},
		{
			name: "tampered_args_sha256",
			mutate: func(_ gateway.ApprovalRequest, ans *gateway.ApprovalAnswer) {
				rec := *ans.Receipt
				rec.ArgsSHA256 = strings.Repeat("f", 64)
				rec = signReceipt(priv, rec)
				ans.Receipt = &rec
			},
			want: "args_sha256 mismatch",
		},
		{
			name: "tampered_tool",
			mutate: func(_ gateway.ApprovalRequest, ans *gateway.ApprovalAnswer) {
				rec := *ans.Receipt
				rec.Tool = "email_send"
				rec = signReceipt(priv, rec)
				ans.Receipt = &rec
			},
			want: "tool mismatch",
		},
		{
			name: "tampered_agent_id",
			mutate: func(_ gateway.ApprovalRequest, ans *gateway.ApprovalAnswer) {
				rec := *ans.Receipt
				rec.AgentID = "hr"
				rec = signReceipt(priv, rec)
				ans.Receipt = &rec
			},
			want: "agent_id mismatch",
		},
		{
			name: "tampered_policy_digest",
			mutate: func(_ gateway.ApprovalRequest, ans *gateway.ApprovalAnswer) {
				rec := *ans.Receipt
				rec.PolicyDigest = strings.Repeat("c", 64)
				rec = signReceipt(priv, rec)
				ans.Receipt = &rec
			},
			want: "policy_digest mismatch",
		},
		{
			name: "tampered_nonce",
			mutate: func(_ gateway.ApprovalRequest, ans *gateway.ApprovalAnswer) {
				rec := *ans.Receipt
				rec.Nonce = "ffffffffffffffffffffffffffffffff"
				rec = signReceipt(priv, rec)
				ans.Receipt = &rec
			},
			want: "nonce mismatch",
		},
		{
			name: "tampered_decision_id",
			mutate: func(_ gateway.ApprovalRequest, ans *gateway.ApprovalAnswer) {
				rec := *ans.Receipt
				rec.DecisionID = "dec_other"
				rec = signReceipt(priv, rec)
				ans.Receipt = &rec
			},
			want: "decision_id mismatch",
		},
		{
			name: "tampered_approved_field",
			mutate: func(_ gateway.ApprovalRequest, ans *gateway.ApprovalAnswer) {
				rec := *ans.Receipt
				rec.Approved = false
				rec = signReceipt(priv, rec)
				ans.Receipt = &rec
			},
			want: "approved mismatch",
		},
		{
			name: "wrong_signing_key",
			mutate: func(_ gateway.ApprovalRequest, ans *gateway.ApprovalAnswer) {
				rec := signReceipt(otherPriv, *ans.Receipt)
				ans.Receipt = &rec
			},
			want: "signature invalid",
		},
		{
			name: "expired_receipt",
			mutate: func(_ gateway.ApprovalRequest, ans *gateway.ApprovalAnswer) {
				rec := *ans.Receipt
				rec.ExpiresAt = fixedNow.Add(-1 * time.Second).Format(time.RFC3339)
				rec = signReceipt(priv, rec)
				ans.Receipt = &rec
			},
			want: "expired",
		},
		{
			name: "extended_expiry_past_deadline",
			mutate: func(req gateway.ApprovalRequest, ans *gateway.ApprovalAnswer) {
				rec := *ans.Receipt
				rec.ExpiresAt = req.ExpiresAt.Add(1 * time.Hour).UTC().Format(time.RFC3339)
				rec = signReceipt(priv, rec)
				ans.Receipt = &rec
			},
			want: "exceeds request deadline",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req gateway.ApprovalRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				ans := makeValidAnswer(priv, req, true)
				tc.mutate(req, &ans)
				_ = json.NewEncoder(w).Encode(ans)
			}))
			defer srv.Close()

			client, err := NewHTTPWithConfig(HTTPConfig{
				URL:        srv.URL,
				PubkeyPath: pubPath,
			})
			if err != nil {
				t.Fatal(err)
			}
			client.now = func() time.Time { return fixedNow }
			if _, err := client.Approve(context.Background(), baseReq(fixedNow)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got err=%v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestSignedReceiptReplayRejected(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := writeTestPubkeyPEM(t, pub)
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req gateway.ApprovalRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(makeValidAnswer(priv, req, true))
	}))
	defer srv.Close()

	client, err := NewHTTPWithConfig(HTTPConfig{
		URL:        srv.URL,
		PubkeyPath: pubPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	client.now = func() time.Time { return fixedNow }

	req := baseReq(fixedNow)
	if _, err := client.Approve(context.Background(), req); err != nil {
		t.Fatalf("first approval failed: %v", err)
	}
	if _, err := client.Approve(context.Background(), req); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("replay was not rejected: %v", err)
	}

	// Fresh nonce succeeds.
	req.Nonce = "fedcba9876543210fedcba9876543210"
	if _, err := client.Approve(context.Background(), req); err != nil {
		t.Fatalf("fresh nonce failed: %v", err)
	}
}

func TestRequireSignedWithoutPubkeyFails(t *testing.T) {
	if _, err := NewHTTPWithConfig(HTTPConfig{
		URL:           "https://approver.local/approve",
		RequireSigned: true,
	}); err == nil {
		t.Fatal("expected error when RequireSigned=true and PubkeyPath is empty")
	}
}

func TestHTTPApproverMTLS(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := tlsutil.GenerateCA(caCert, caKey, "arcus-test-ca"); err != nil {
		t.Fatal(err)
	}
	srvCert := filepath.Join(dir, "approver.crt")
	srvKey := filepath.Join(dir, "approver.key")
	if err := tlsutil.IssueLeaf(caCert, caKey, srvCert, srvKey, "approver", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, true, false); err != nil {
		t.Fatal(err)
	}
	brokerCert := filepath.Join(dir, "broker.crt")
	brokerKey := filepath.Join(dir, "broker.key")
	if err := tlsutil.IssueLeaf(caCert, caKey, brokerCert, brokerKey, "broker", nil, nil, false, true); err != nil {
		t.Fatal(err)
	}
	socCert := filepath.Join(dir, "soc.crt")
	socKey := filepath.Join(dir, "soc.key")
	if err := tlsutil.IssueLeaf(caCert, caKey, socCert, socKey, "soc", nil, nil, false, true); err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := writeTestPubkeyPEM(t, pub)
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	srvTLS, err := tlsutil.ServerConfig(srvCert, srvKey, caCert, true)
	if err != nil {
		t.Fatal(err)
	}
	handler := tlsutil.RequireAuth("broker", "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req gateway.ApprovalRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(makeValidAnswer(priv, req, true))
	}))
	ts := httptest.NewUnstartedServer(handler)
	ts.TLS = srvTLS
	ts.StartTLS()
	defer ts.Close()

	// Broker client cert (CN=broker) succeeds.
	brokerClient, err := NewHTTPWithConfig(HTTPConfig{
		URL:        ts.URL,
		PubkeyPath: pubPath,
		CAPath:     caCert,
		CertPath:   brokerCert,
		KeyPath:    brokerKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	brokerClient.now = func() time.Time { return fixedNow }
	ans, err := brokerClient.Approve(context.Background(), baseReq(fixedNow))
	if err != nil || !ans.Approved {
		t.Fatalf("mTLS broker client failed: ans=%+v err=%v", ans, err)
	}

	// Wrong client CN (CN=soc) fails with 403.
	socClient, err := NewHTTPWithConfig(HTTPConfig{
		URL:        ts.URL,
		PubkeyPath: pubPath,
		CAPath:     caCert,
		CertPath:   socCert,
		KeyPath:    socKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	socClient.now = func() time.Time { return fixedNow }
	if _, err := socClient.Approve(context.Background(), baseReq(fixedNow)); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for wrong CN, got: %v", err)
	}

	// Missing client cert fails at TLS handshake.
	noCertClient, err := NewHTTPWithConfig(HTTPConfig{
		URL:        ts.URL,
		PubkeyPath: pubPath,
		CAPath:     caCert,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noCertClient.Approve(context.Background(), baseReq(fixedNow)); err == nil {
		t.Fatal("expected TLS handshake error without client cert")
	}
}

package upstream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
)

// TestMultiClientServerScopedTokens enforces strict <TokenDir>/<ServerLabel>/<agentID>.token isolation
// with no cross-server credential sharing or empty/missing fallback.
func TestMultiClientServerScopedTokens(t *testing.T) {
	dir := t.TempDir()
	hrDir := filepath.Join(dir, "hr")
	mailDir := filepath.Join(dir, "mail")
	if err := os.MkdirAll(hrDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(mailDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hrDir, "finance.token"), []byte("hr-fin-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mailDir, "finance.token"), []byte("mail-fin-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hrDir, "empty.token"), []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotAuth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer srv.Close()

	// Reject SharedTokenPath when ServerScopedTokens is true.
	if _, err := NewMultiClient(MultiConfig{
		URL: srv.URL, SharedTokenPath: filepath.Join(hrDir, "finance.token"),
		ServerLabel: "hr", ServerScopedTokens: true,
	}); err == nil {
		t.Fatal("expected SharedTokenPath to be rejected when ServerScopedTokens=true")
	}

	hrClient, err := NewMultiClient(MultiConfig{
		URL: srv.URL, TokenDir: dir, ServerLabel: "hr", ServerScopedTokens: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hrClient.CloseIdleConnections()

	mailClient, err := NewMultiClient(MultiConfig{
		URL: srv.URL, TokenDir: dir, ServerLabel: "mail", ServerScopedTokens: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mailClient.CloseIdleConnections()

	req := gateway.UpstreamRequest{
		Principal: core.Principal{AgentID: "finance"},
		Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(1), Method: "ping"},
	}
	if _, err := hrClient.Send(context.Background(), req, nil); err != nil {
		t.Fatalf("hr Send: %v", err)
	}
	if gotAuth.Load() != "Bearer hr-fin-secret" {
		t.Fatalf("hr auth = %v, want Bearer hr-fin-secret", gotAuth.Load())
	}
	if _, err := mailClient.Send(context.Background(), req, nil); err != nil {
		t.Fatalf("mail Send: %v", err)
	}
	if gotAuth.Load() != "Bearer mail-fin-secret" {
		t.Fatalf("mail auth = %v, want Bearer mail-fin-secret", gotAuth.Load())
	}

	// Missing per-server token for another agent must fail closed (no cross-server fallback).
	reqMissing := gateway.UpstreamRequest{
		Principal: core.Principal{AgentID: "hr_only"},
		Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(2), Method: "ping"},
	}
	if _, err := hrClient.Send(context.Background(), reqMissing, nil); err == nil {
		t.Fatal("expected missing server-scoped token to fail closed")
	}

	// Empty per-server token must fail closed.
	reqEmpty := gateway.UpstreamRequest{
		Principal: core.Principal{AgentID: "empty"},
		Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(3), Method: "ping"},
	}
	if _, err := hrClient.Send(context.Background(), reqEmpty, nil); err == nil {
		t.Fatal("expected empty server-scoped token to fail closed")
	}
}

// TestMultiClientServerScopedSymlinkAndPermHardening verifies P0-8:
//   - Symlinked server subdirectories are rejected at construction (NewMultiClient) and at runtime (Send).
//   - Symlinked per-agent token files cannot cross server credential boundaries.
//   - Token files rotated to insecure permissions (0644) fail closed on the next request.
func TestMultiClientServerScopedSymlinkAndPermHardening(t *testing.T) {
	dir := t.TempDir()
	hrDir := filepath.Join(dir, "hr")
	mailDir := filepath.Join(dir, "mail")
	evilDir := filepath.Join(dir, "evil")
	for _, d := range []string{hrDir, mailDir, evilDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	hrToken := filepath.Join(hrDir, "finance.token")
	if err := os.WriteFile(hrToken, []byte("hr-fin-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(evilDir, "finance.token"), []byte("evil-fin-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Symlinked token crossing server boundary: <TokenDir>/mail/finance.token -> <TokenDir>/hr/finance.token.
	if err := os.Symlink(hrToken, filepath.Join(mailDir, "finance.token")); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer srv.Close()

	req := gateway.UpstreamRequest{
		Principal: core.Principal{AgentID: "finance"},
		Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(1), Method: "ping"},
	}

	// 1. Symlinked server subdirectory rejected at NewMultiClient.
	evilLinkAtStart := filepath.Join(dir, "evil_link")
	if err := os.Symlink(hrDir, evilLinkAtStart); err != nil {
		t.Fatal(err)
	}
	if _, err := NewMultiClient(MultiConfig{
		URL: srv.URL, TokenDir: dir, ServerLabel: "evil_link", ServerScopedTokens: true,
	}); err == nil || !strings.Contains(err.Error(), "real directory") {
		t.Fatalf("expected symlinked server dir to be rejected by NewMultiClient, got: %v", err)
	}

	// 2. Real server subdirectory swapped to a symlink after construction must fail closed during Send.
	evilClient, err := NewMultiClient(MultiConfig{
		URL: srv.URL, TokenDir: dir, ServerLabel: "evil", ServerScopedTokens: true,
	})
	if err != nil {
		t.Fatalf("NewMultiClient(evil): %v", err)
	}
	defer evilClient.CloseIdleConnections()
	if _, err := evilClient.Send(context.Background(), req, nil); err != nil {
		t.Fatalf("initial evil Send: %v", err)
	}
	if err := os.RemoveAll(evilDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hrDir, evilDir); err != nil {
		t.Fatal(err)
	}
	callsBefore := calls.Load()
	if _, err := evilClient.Send(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "real directory") {
		t.Fatalf("expected Send after replacing server dir with symlink to fail closed, got: %v", err)
	}
	if calls.Load() != callsBefore {
		t.Fatal("upstream was called despite symlinked server directory")
	}

	// 3. Symlinked token file <TokenDir>/mail/finance.token -> <TokenDir>/hr/finance.token is rejected.
	mailClient, err := NewMultiClient(MultiConfig{
		URL: srv.URL, TokenDir: dir, ServerLabel: "mail", ServerScopedTokens: true,
	})
	if err != nil {
		t.Fatalf("NewMultiClient(mail): %v", err)
	}
	defer mailClient.CloseIdleConnections()
	callsBefore = calls.Load()
	if _, err := mailClient.Send(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected cross-server symlinked token file to be rejected, got: %v", err)
	}
	if calls.Load() != callsBefore {
		t.Fatal("upstream was called despite cross-server symlinked token file")
	}

	// 4. Token file rotated to insecure permissions (0644) is rejected on the next Send.
	hrClient, err := NewMultiClient(MultiConfig{
		URL: srv.URL, TokenDir: dir, ServerLabel: "hr", ServerScopedTokens: true,
	})
	if err != nil {
		t.Fatalf("NewMultiClient(hr): %v", err)
	}
	defer hrClient.CloseIdleConnections()
	if _, err := hrClient.Send(context.Background(), req, nil); err != nil {
		t.Fatalf("initial hr Send: %v", err)
	}
	if err := os.Chmod(hrToken, 0o644); err != nil {
		t.Fatal(err)
	}
	callsBefore = calls.Load()
	if _, err := hrClient.Send(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("expected token file rotated to 0644 to fail closed on Send, got: %v", err)
	}
	if calls.Load() != callsBefore {
		t.Fatal("upstream was called despite insecure token file permissions")
	}
}

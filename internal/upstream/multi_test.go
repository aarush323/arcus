package upstream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
)

// recordingServer answers every POST with a JSON result and records the requests it saw.
type recordingServer struct {
	mu   sync.Mutex
	srv  *httptest.Server
	reqs []recordedRequest
}

type recordedRequest struct {
	Auth    string
	Session string
	Method  string
}

func newRecordingServer(t *testing.T) *recordingServer {
	t.Helper()
	r := &recordingServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		r.mu.Lock()
		r.reqs = append(r.reqs, recordedRequest{Auth: req.Header.Get("Authorization"), Session: req.Header.Get(mcp.HeaderSession), Method: req.Header.Get(mcp.HeaderMethod)})
		r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if req.Header.Get(mcp.HeaderMethod) == "initialize" {
			w.Header().Set(mcp.HeaderSession, "sess-"+req.Header.Get("Authorization"))
		}
		_, _ = w.Write(jsonrpc.Response(jsonrpc.StringID("u-1"), []byte(`{"ok":true}`)).Encode())
	})
	r.srv = httptest.NewServer(mux)
	t.Cleanup(r.srv.Close)
	return r
}

func (r *recordingServer) seen() []recordedRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedRequest(nil), r.reqs...)
}

func callReq(agent, method string) gateway.UpstreamRequest {
	return gateway.UpstreamRequest{Principal: core.Principal{AgentID: agent},
		Era:    core.Era{Version: mcp.V20251125},
		Msg:    &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("u-1"), Method: method},
		Header: mcp.Header{mcp.HeaderMethod: method, mcp.HeaderProtocolVersion: mcp.V20251125}}
}

func writeToken(t *testing.T, dir, agent, token string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, agent+".token"), []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestMultiClientPerAgentCredential (TM-21 S2): with ZT_UPSTREAM_TOKEN_DIR, agent A's requests carry A's
// credential and agent B's carry B's, and neither carries the other's.
func TestMultiClientPerAgentCredential(t *testing.T) {
	dir := t.TempDir()
	writeToken(t, dir, "finance", "fin-token")
	writeToken(t, dir, "hr", "hr-token")
	srv := newRecordingServer(t)

	c, err := NewMultiClient(MultiConfig{URL: srv.srv.URL, TokenDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	for _, agent := range []string{"finance", "hr", "finance", "hr"} {
		if _, err := c.Send(context.Background(), callReq(agent, "tools/call"), nil); err != nil {
			t.Fatalf("%s send: %v", agent, err)
		}
	}
	got := srv.seen()
	if len(got) != 4 {
		t.Fatalf("%d requests, want 4", len(got))
	}
	for i, want := range []string{"fin-token", "hr-token", "fin-token", "hr-token"} {
		if got := got[i].Auth; got != "Bearer "+want {
			t.Fatalf("request %d credential %q, want Bearer %s", i, got, want)
		}
	}
}

// TestMultiClientIsolationSessionAndCredential is the TM-24 P1 half: an upstream session ID returned to agent A is
// never used for agent B, and A's client (breaker, pool, credential) is distinct from B's.
func TestMultiClientIsolationSessionAndCredential(t *testing.T) {
	dir := t.TempDir()
	writeToken(t, dir, "finance", "fin-token")
	writeToken(t, dir, "hr", "hr-token")
	srv := newRecordingServer(t)

	c, err := NewMultiClient(MultiConfig{URL: srv.srv.URL, TokenDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()

	// A initializes and gets its own upstream session.
	req := callReq("finance", "initialize")
	resp, err := c.Send(context.Background(), req, nil)
	if err != nil {
		t.Fatal(err)
	}
	sessA := resp.SessionID
	if sessA == "" || !strings.Contains(sessA, "fin-token") {
		t.Fatalf("agent A session %q does not name A's credential", sessA)
	}

	// B initializes and must get its own session, never A's.
	req2 := callReq("hr", "initialize")
	resp2, err := c.Send(context.Background(), req2, nil)
	if err != nil {
		t.Fatal(err)
	}
	sessB := resp2.SessionID
	if sessB == "" || sessB == sessA {
		t.Fatalf("agents A and B share an upstream session: %q", sessB)
	}

	// A follow-up call carrying B's session ID through A's flow is sent on A's client with A's session; the
	// server must see A's credential with A's session, and B's session only with B's credential.
	reqA2 := callReq("finance", "tools/call")
	reqA2.Session = sessA
	if _, err := c.Send(context.Background(), reqA2, nil); err != nil {
		t.Fatal(err)
	}
	reqB2 := callReq("hr", "tools/call")
	reqB2.Session = sessB
	if _, err := c.Send(context.Background(), reqB2, nil); err != nil {
		t.Fatal(err)
	}
	got := srv.seen()
	if len(got) != 4 {
		t.Fatalf("%d requests, want 4", len(got))
	}
	if got[2].Auth != "Bearer fin-token" || got[2].Session != sessA {
		t.Fatalf("A follow-up: auth %q session %q", got[2].Auth, got[2].Session)
	}
	if got[3].Auth != "Bearer hr-token" || got[3].Session != sessB {
		t.Fatalf("B follow-up: auth %q session %q", got[3].Auth, got[3].Session)
	}
	for _, r := range got {
		if r.Auth == "Bearer fin-token" && r.Session == sessB {
			t.Fatal("agent A's client sent agent B's session")
		}
		if r.Auth == "Bearer hr-token" && r.Session == sessA {
			t.Fatal("agent B's client sent agent A's session")
		}
	}
}

// TestMultiClientSharedModeWithoutTokenDir keeps the shared mode working: no ZT_UPSTREAM_TOKEN_DIR (and no shared
// token) still serves every agent, each through its own client.
func TestMultiClientSharedModeWithoutTokenDir(t *testing.T) {
	srv := newRecordingServer(t)
	c, err := NewMultiClient(MultiConfig{URL: srv.srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	for _, agent := range []string{"finance", "hr"} {
		if _, err := c.Send(context.Background(), callReq(agent, "tools/call"), nil); err != nil {
			t.Fatalf("%s send: %v", agent, err)
		}
	}
	got := srv.seen()
	if len(got) != 2 || got[0].Auth != "" || got[1].Auth != "" {
		t.Fatalf("shared mode requests wrong: %+v", got)
	}
}

// TestMultiClientFallsBackToSharedToken: an agent with no per-agent credential file uses the shared token.
func TestMultiClientFallsBackToSharedToken(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "shared.token")
	if err := os.WriteFile(tokPath, []byte("shared-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeToken(t, dir, "finance", "fin-token")
	srv := newRecordingServer(t)
	c, err := NewMultiClient(MultiConfig{URL: srv.srv.URL, SharedTokenPath: tokPath, TokenDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	if _, err := c.Send(context.Background(), callReq("finance", "tools/call"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Send(context.Background(), callReq("hr", "tools/call"), nil); err != nil {
		t.Fatal(err)
	}
	got := srv.seen()
	if len(got) != 2 {
		t.Fatalf("%d requests, want 2", len(got))
	}
	if got[0].Auth != "Bearer fin-token" {
		t.Fatalf("per-agent credential not used: %q", got[0].Auth)
	}
	if got[1].Auth != "Bearer shared-token" {
		t.Fatalf("shared fallback not used: %q", got[1].Auth)
	}
}

// TestMultiClientUnreadablePerAgentTokenFailsClosed (PROXY D14): a per-agent credential file that exists but
// cannot be read fails the request; it never silently falls back to the shared credential.
func TestMultiClientUnreadablePerAgentTokenFailsClosed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file; the mode check cannot fail it")
	}
	dir := t.TempDir()
	writeToken(t, dir, "finance", "fin-token")
	bad := filepath.Join(dir, "locked.token")
	if err := os.WriteFile(bad, []byte("locked\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(bad, 0o600) })
	srv := newRecordingServer(t)
	c, err := NewMultiClient(MultiConfig{URL: srv.srv.URL, TokenDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	if _, err := c.Send(context.Background(), callReq("locked", "tools/call"), nil); err == nil {
		t.Fatal("unreadable per-agent token accepted; want a fail-closed Send error")
	}
	// The readable agent is unaffected.
	if _, err := c.Send(context.Background(), callReq("finance", "tools/call"), nil); err != nil {
		t.Fatalf("readable agent failed alongside the unreadable one: %v", err)
	}
}

// TestMultiClientEvictsIdleClients: a client idle past the TTL is closed and dropped, so the map stays bounded
// like the gateway session table (PROXY D15).
func TestMultiClientEvictsIdleClients(t *testing.T) {
	srv := newRecordingServer(t)
	now := time.Now()
	clock := now
	c, err := NewMultiClient(MultiConfig{URL: srv.srv.URL, IdleTTL: time.Minute, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	if _, err := c.Send(context.Background(), callReq("finance", "tools/call"), nil); err != nil {
		t.Fatal(err)
	}
	if got := len(c.agents); got != 1 {
		t.Fatalf("%d live clients, want 1", got)
	}
	clock = now.Add(2 * time.Minute)
	if _, err := c.Send(context.Background(), callReq("hr", "tools/call"), nil); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	_, financeLive := c.agents["finance"]
	c.mu.Unlock()
	if financeLive {
		t.Fatal("idle client not evicted")
	}
	if got := len(c.agents); got != 1 {
		t.Fatalf("%d live clients after eviction, want 1", got)
	}
}

// TestMultiClientRotatesPerAgentToken: an active cached client picks up a rotated per-agent credential on the next
// call instead of keeping the old token until idle eviction.
func TestMultiClientRotatesPerAgentToken(t *testing.T) {
	dir := t.TempDir()
	writeToken(t, dir, "finance", "fin-token-v1")
	srv := newRecordingServer(t)
	c, err := NewMultiClient(MultiConfig{URL: srv.srv.URL, TokenDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()

	if _, err := c.Send(context.Background(), callReq("finance", "tools/call"), nil); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	oldClient := c.agents["finance"].client
	c.mu.Unlock()

	writeToken(t, dir, "finance", "fin-token-v2")
	if _, err := c.Send(context.Background(), callReq("finance", "tools/call"), nil); err != nil {
		t.Fatal(err)
	}
	got := srv.seen()
	if len(got) != 2 {
		t.Fatalf("%d requests, want 2", len(got))
	}
	if got[0].Auth != "Bearer fin-token-v1" || got[1].Auth != "Bearer fin-token-v2" {
		t.Fatalf("credentials = %q then %q, want v1 then v2", got[0].Auth, got[1].Auth)
	}
	c.mu.Lock()
	newClient := c.agents["finance"].client
	newToken := c.agents["finance"].token
	c.mu.Unlock()
	if newClient == oldClient {
		t.Fatal("cached client was not rebuilt after token rotation")
	}
	if newToken != "fin-token-v2" {
		t.Fatalf("cached agent token = %q, want fin-token-v2", newToken)
	}
}

// TestMultiClientAgentIDIsAPathName: an agent ID that could escape the token directory is refused, never used to
// read a neighbour file.
func TestMultiClientAgentIDIsAPathName(t *testing.T) {
	dir := t.TempDir()
	srv := newRecordingServer(t)
	c, err := NewMultiClient(MultiConfig{URL: srv.srv.URL, TokenDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	for _, agent := range []string{"../hr", "", ".", "..", "a/b"} {
		req := callReq(agent, "tools/call")
		if _, err := c.Send(context.Background(), req, nil); err == nil {
			t.Fatalf("agent id %q accepted for a per-agent credential lookup", agent)
		}
	}
}

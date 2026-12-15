package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/analysis"
	"github.com/aarush323/zscalerthon/internal/approve"
	"github.com/aarush323/zscalerthon/internal/config"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/identity"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/session"
	"github.com/aarush323/zscalerthon/internal/transport"
	"github.com/aarush323/zscalerthon/internal/upstream"
)

// One signed identity token per episode. Bind Arcus session state to its
// verified token ID because stateless MCP has no transport session ID.
type episodeAuth struct{ gateway.Authenticator }

func (a episodeAuth) Verify(ctx context.Context, token string, now time.Time) (core.Principal, error) {
	p, err := a.Authenticator.Verify(ctx, token, now)
	p.Scope.Key = p.TokenID
	return p, err
}

// Route calls to the correct isolated in-memory AgentDojo environment.
// Never send the bearer token or test labels to the simulated tools.
type episodeUpstream struct{ gateway.Upstream }

func (u episodeUpstream) Send(ctx context.Context, r gateway.UpstreamRequest, notify func(*jsonrpc.Message) error) (gateway.UpstreamResponse, error) {
	r.Header["X-Dojo-Episode"] = r.Principal.TokenID
	return u.Upstream.Send(ctx, r, notify)
}

// Isolate the entire session store (including principal-wide trust baselines) per
// benchmark episode so interleaved attacked trials cannot poison clean trials.
type episodeSessions struct {
	mu     sync.Mutex
	params session.Params
	now    func() time.Time
	stores map[string]*session.Store
}

func newEpisodeSessions(p session.Params, now func() time.Time) *episodeSessions {
	return &episodeSessions{params: p, now: now, stores: map[string]*session.Store{}}
}

func (e *episodeSessions) storeFor(key string) *session.Store {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.stores[key]
	if !ok {
		st = session.New(e.params, e.now)
		e.stores[key] = st
	}
	return st
}

func (e *episodeSessions) View(scope core.Scope) core.SessionView {
	return e.storeFor(scope.Key).View(scope)
}

func (e *episodeSessions) Apply(scope core.Scope, d core.SessionDelta) {
	e.storeFor(scope.Key).Apply(scope, d)
}

func (e *episodeSessions) Close(key string) {
	e.mu.Lock()
	delete(e.stores, key)
	e.mu.Unlock()
}

func TestDojoBridge(t *testing.T) {
	if os.Getenv("DOJO_URL") == "" {
		t.Skip("started only by the local AgentDojo runner")
	}
	u, err := url.Parse(os.Getenv("DOJO_URL"))
	if err != nil || u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatal("local URL required")
	}
	h, err := NewHarness(Options{PolicyPath: os.Getenv("DOJO_POLICY"), Detectors: []string{"all"}, Stack: analysis.Config{ModelsDir: "models", ORTLibDir: "models/lib", ArtefactsDir: "deploy/artefacts/detect"}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.stack.Classifier == nil || h.stack.Embedder == nil {
		t.Fatal("full detector stack required")
	}
	verifier, err := identity.NewVerifierFromConfig(config.Identity{Source: "bearer", Issuer: h.iss.Issuer, Audience: h.iss.Audience, JWKSPath: h.jwksPath, Typ: h.iss.Typ, MaxTTL: time.Hour, ReplayMode: "allow_reuse", AgentClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	up, err := upstream.NewHTTPClient(upstream.HTTPConfig{URL: u.String()})
	if err != nil {
		t.Fatal(err)
	}
	defer up.CloseIdleConnections()
	sess := newEpisodeSessions(session.Params{TaintTTL: 30 * time.Minute, UntrustedTTL: 10 * time.Minute, UntrustedCleanCalls: 10, PriorAlpha: 9, PriorBeta: 1, Forget: 0.98}, h.now)
	gw := gateway.New(gateway.Deps{Auth: episodeAuth{verifier}, Policy: h.store, Detect: h.det, Decide: decide.New(h.tables), Audit: h.auditor, Upstream: episodeUpstream{up}, Quarantine: h.quar, Approver: approve.Deny{}, Now: h.now, Sessions: sess, BrokerID: "zt-bench", CallTimeout: 25 * time.Second})
	srv := httptest.NewServer(transport.NewHTTPServer(transport.HTTPConfig{TokenExtractor: func(r *http.Request) (string, error) { return identity.ExtractBearer(r.Header.Get("Authorization")) }}, gw))
	defer srv.Close()

	fmt.Println(srv.URL + "/mcp")
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if key, ok := strings.CutPrefix(line, "close "); ok {
			sess.Close(key)
			continue
		}
		tok, err := h.iss.MintAt(os.Getenv("DOJO_ROLE"), "", h.now())
		if err != nil {
			t.Fatal(err)
		}
		p, err := verifier.Verify(context.Background(), tok, h.now())
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode([]string{tok, p.TokenID}); err != nil {
			t.Fatal(err)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
}

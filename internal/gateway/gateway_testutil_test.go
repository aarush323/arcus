package gateway

import (
	"context"
	"encoding/json/jsontext"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// ---- shared fixtures for the gateway tests (unit level: no transport, no real detectors) ----

var testNow = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// testAuth verifies a token against a fixed map of token -> agent ID.
type testAuth struct{ tokens map[string]string }

func (a testAuth) Verify(_ context.Context, token string, _ time.Time) (core.Principal, error) {
	agent, ok := a.tokens[token]
	if !ok {
		return core.Principal{}, ErrIdentity
	}
	return core.Principal{AgentID: agent, TokenID: "jti-" + agent, KeyID: "kid-test"}, nil
}

// testUpstream records every forwarded message and answers from a handler.
type testUpstream struct {
	mu        sync.Mutex
	sent      *jsonrpc.Message
	resp      jsontext.Value
	sessionID string   // Mcp-Session-Id the upstream returns from initialize
	pages     []string // successive tools/list answers, so a paged walk can be exercised
	notified  []*jsonrpc.Message
}

func (u *testUpstream) Send(_ context.Context, req UpstreamRequest, _ func(*jsonrpc.Message) error) (UpstreamResponse, error) {
	u.mu.Lock()
	u.sent = req.Msg
	resp := u.resp
	session := u.sessionID
	if len(u.pages) > 0 {
		resp = jsontext.Value(u.pages[0])
		u.pages = u.pages[1:]
	}
	u.mu.Unlock()
	if resp == nil {
		resp = jsontext.Value(`{"tools":[]}`)
	}
	return UpstreamResponse{Msg: &jsonrpc.Message{Kind: jsonrpc.KindResult, ID: req.Msg.ID, Result: resp}, SessionID: session}, nil
}

func (u *testUpstream) Notify(_ context.Context, _ core.Principal, _ core.Era, _ string, n *jsonrpc.Message) error {
	u.mu.Lock()
	u.notified = append(u.notified, n)
	u.mu.Unlock()
	return nil
}

// notifications returns the user notifications forwarded upstream.
func (u *testUpstream) notifications() []*jsonrpc.Message {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]*jsonrpc.Message(nil), u.notified...)
}

func (u *testUpstream) CloseSession(context.Context, core.Principal, string) error { return nil }

// lastSent returns the last message the gateway forwarded.
func (u *testUpstream) lastSent() *jsonrpc.Message {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.sent
}

// testAuditor records audit inputs in memory.
type testAuditor struct {
	mu    sync.Mutex
	in    []core.AuditInput
	unhel bool
}

func (a *testAuditor) Append(_ context.Context, in core.AuditInput) (core.AuditReceipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.in = append(a.in, in)
	return core.AuditReceipt{Seq: int64(len(a.in))}, nil
}

func (a *testAuditor) Healthy() bool { return !a.unhel }

func (a *testAuditor) all() []core.AuditInput {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]core.AuditInput(nil), a.in...)
}

// kind returns the audit inputs of one kind.
func (a *testAuditor) kind(k core.AuditKind) []core.AuditInput {
	var out []core.AuditInput
	for _, in := range a.all() {
		if in.Kind == k {
			out = append(out, in)
		}
	}
	return out
}

// eventTypes returns every event_type recorded.
func (a *testAuditor) eventTypes() []string {
	var out []string
	for _, in := range a.all() {
		if in.EventType != "" {
			out = append(out, in.EventType)
		}
	}
	return out
}

// testSessions is the cross-call state store.
type testSessions struct {
	mu     sync.Mutex
	scopes map[core.Scope]core.SessionDelta
	views  map[core.Scope]core.SessionView
}

func newTestSessions() *testSessions {
	return &testSessions{scopes: map[core.Scope]core.SessionDelta{}, views: map[core.Scope]core.SessionView{}}
}

func (s *testSessions) View(scope core.Scope) core.SessionView { return s.views[scope] }

func (s *testSessions) Apply(scope core.Scope, d core.SessionDelta) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scopes[scope] = d
}

// testResponder captures the reply.
type testResponder struct {
	msg     *jsonrpc.Message
	status  int
	headers map[string]string
	notifs  []*jsonrpc.Message
}

func (r *testResponder) Notify(_ context.Context, n *jsonrpc.Message) error {
	r.notifs = append(r.notifs, n)
	return nil
}

func (r *testResponder) Reply(msg *jsonrpc.Message, status int, headers map[string]string) error {
	r.msg, r.status, r.headers = msg, status, headers
	return nil
}

// replyError returns the JSON-RPC error code of the reply, or 0 when the reply is not an error.
func (r *testResponder) replyError() int {
	if r.msg == nil || r.msg.Kind != jsonrpc.KindError || r.msg.Error == nil {
		return 0
	}
	return r.msg.Error.Code
}

func testSnapshot(t *testing.T) *policy.Snapshot {
	t.Helper()
	raw, err := os.ReadFile("../../policy/acme.yaml")
	if err != nil {
		t.Fatal(err)
	}
	b, err := policy.DecodeYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := policy.Compile(b, "test", "", testNow)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

// testPolicyStore is a policy store a test can swap, so a signed-bundle reload can be simulated without a file.
type testPolicyStore struct {
	mu   sync.Mutex
	snap *policy.Snapshot
}

func (s *testPolicyStore) Current() *policy.Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snap
}

// swap replaces the active snapshot (a hot reload).
func (s *testPolicyStore) swap(snap *policy.Snapshot) {
	s.mu.Lock()
	s.snap = snap
	s.mu.Unlock()
}

// fixture is a gateway wired with in-memory fakes.
type fixture struct {
	gw      *Gateway
	auth    testAuth
	up      *testUpstream
	audit   *testAuditor
	pins    *PinSet
	now     time.Time
	clockMu sync.Mutex
}

func newFixture(t *testing.T, tokens map[string]string) *fixture {
	t.Helper()
	f := &fixture{auth: testAuth{tokens: tokens}, up: &testUpstream{}, audit: &testAuditor{}, now: testNow}
	nowFn := func() time.Time { f.clockMu.Lock(); defer f.clockMu.Unlock(); return f.now }
	det, err := detect.New(detect.Options{Detectors: []string{"none"}})
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{
		d: Deps{Auth: f.auth, Policy: &testPolicyStore{snap: testSnapshot(t)}, Audit: f.audit, Upstream: f.up, Sessions: newTestSessions(),
			Detect: det, Decide: decide.New(decide.DefaultTables()), Now: nowFn, BrokerID: "test", CallTimeout: 5 * time.Second,
			Log: slog.New(slog.DiscardHandler), Metrics: nopObserver{}},
		pins: newPinSet("acme"), schemas: newSchemaCache(), limits: newLimiter(16, 4), flagged: NewFlaggedSet(),
		sessions: newSessionTable(nowFn, 0, 0, 0), notifyRate: newNotifyBudget(nowFn),
	}
	f.gw, f.pins = g, g.pins
	return f
}

// advance moves the fixture's clock.
func (f *fixture) advance(d time.Duration) {
	f.clockMu.Lock()
	f.now = f.now.Add(d)
	f.clockMu.Unlock()
}

// handle sends one message and returns the responder.
func (f *fixture) handle(in Inbound) *testResponder {
	out := &testResponder{}
	f.gw.Handle(context.Background(), in, out)
	return out
}

// request builds a stateful-era request for token with optional session ID and params.
func (f *fixture) request(token, session, method string, params string) *testResponder {
	in := Inbound{Msg: &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(1), Method: method}, Token: token,
		HTTP: true, SessionID: session}
	if params != "" {
		in.Msg.Params = marshalJSONRaw(params)
	}
	// The stateful era checks only the version header (PROXY D3); the transport supplies it.
	in.Header = map[string]string{"Mcp-Protocol-Version": "2025-11-25"}
	return f.handle(in)
}

// upstreamAnswers sets the result the fake upstream returns for the next request.
func (f *fixture) upstreamAnswers(result string) {
	f.up.mu.Lock()
	f.up.resp = jsontext.Value(result)
	f.up.mu.Unlock()
}

// handshake runs initialize and returns the Mcp-Session-Id the broker issued (its session key), or "" on refusal.
func (f *fixture) handshake(t *testing.T, token, clientID string) string {
	t.Helper()
	out := f.initialize(token, clientID)
	if out.replyError() != 0 {
		return ""
	}
	return out.headers["Mcp-Session-Id"]
}

// initialize runs one stateful handshake and returns the responder; the upstream answers with its own session ID.
func (f *fixture) initialize(token, session string) *testResponder {
	f.upstreamAnswers(`{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"acme","version":"1"}}`)
	f.up.mu.Lock()
	f.up.sessionID = "up-" + session
	f.up.mu.Unlock()
	return f.request(token, session, "initialize", `{"protocolVersion":"2025-11-25","capabilities":{}}`)
}

func marshalJSONRaw(s string) jsontext.Value { return jsontext.Value(s) }

// hasEvent reports whether the auditor recorded an event_type.
func (f *fixture) hasEvent(event string) bool {
	for _, e := range f.audit.eventTypes() {
		if e == event {
			return true
		}
	}
	return false
}

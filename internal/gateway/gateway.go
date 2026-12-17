package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// PolicyStore gives the current immutable policy snapshot (captured once per request, PROXY D8 stage 3).
type PolicyStore interface{ Current() *policy.Snapshot }

// Sessions is the cross-call state store (DETECT §8).
type Sessions interface {
	View(scope core.Scope) core.SessionView
	Apply(scope core.Scope, d core.SessionDelta)
}

// Auditor appends durable audit records (AUDIT D5, PROXY D13).
type Auditor interface {
	Append(ctx context.Context, in core.AuditInput) (core.AuditReceipt, error)
	Healthy() bool
}

// Quarantine stores originals of sanitised or withheld results (PROXY D8b).
type Quarantine interface {
	Put(ctx context.Context, original []byte) (sha256 string, err error)
}

// ApprovalRequest is what the approver sees (PROXY D11): never raw arguments.
type ApprovalRequest struct {
	DecisionID    string            `json:"decision_id"`
	Nonce         string            `json:"nonce,omitempty"`
	AgentID       string            `json:"agent_id"`
	Tool          string            `json:"tool"`
	ArgsSHA256    string            `json:"args_sha256"`
	ArgsShape     map[string]string `json:"args_shape"`
	PolicyDigest  string            `json:"policy_digest,omitempty"`
	ResourceClass string            `json:"resource_class"`
	RiskMilli     int               `json:"risk_milli"`
	Reason        string            `json:"reason"`
	Rules         []string          `json:"rules"`
	ExpiresAt     time.Time         `json:"expires_at"`
}

// ApprovalReceipt is a cryptographically signed, single-use receipt binding an
// approval decision to the exact request, policy digest, and expiry (ARC-02).
type ApprovalReceipt struct {
	DecisionID   string `json:"decision_id"`
	Nonce        string `json:"nonce"`
	AgentID      string `json:"agent_id"`
	Tool         string `json:"tool"`
	ArgsSHA256   string `json:"args_sha256"`
	PolicyDigest string `json:"policy_digest"`
	Approved     bool   `json:"approved"`
	ApproverID   string `json:"approver_id"`
	ExpiresAt    string `json:"expires_at"`
	KeyID        string `json:"key_id,omitempty"`
	Signature    string `json:"signature"`
}

// ApprovalAnswer is the approver's decision.
type ApprovalAnswer struct {
	Approved   bool             `json:"approved"`
	ApproverID string           `json:"approver_id"`
	Reason     string           `json:"reason"`
	Receipt    *ApprovalReceipt `json:"receipt,omitempty"`
}

// Approver decides STEP-UP requests (PROXY D11).
type Approver interface {
	Kind() string
	Approve(ctx context.Context, req ApprovalRequest) (ApprovalAnswer, error)
}

// Deps are everything the gateway needs; cmd/broker wires the concrete types.
type Deps struct {
	Auth        Authenticator
	Policy      PolicyStore
	Detect      *detect.Engine
	Decide      *decide.Engine
	Sessions    Sessions
	Audit       Auditor
	Upstream    Upstream
	Approver    Approver
	Quarantine  Quarantine
	Now         func() time.Time
	Log         *slog.Logger
	BrokerID    string
	CallTimeout time.Duration
	Artefacts   map[string]string // model and table digests recorded in every audit record
	Purify      bool              // sentence-level purification of quarantined fields (TRACKER F5; ZT_PURIFY)
	Tracer      trace.Tracer      // nil: tracing off, no spans are created (PROXY D17)
	Metrics     Observer          // nil: no metrics
	// IncludeRedactedArgs fills short DLP-redacted argument previews into audit records (THREAT_MODEL TM-36 S1;
	// ZT_AUDIT_INCLUDE_REDACTED_ARGS). Off by default: audit records then carry args_sha256 and args_shape only.
	IncludeRedactedArgs bool
	// MaxInflight and MaxInflightPerAgent cap upstream-bound requests in flight (THREAT_MODEL TM-31); 0 means 256 and 32.
	MaxInflight, MaxInflightPerAgent int
	// MaxSessions, MaxSessionsPerPrincipal and SessionIdleTTL bound the downstream session map (THREAT_MODEL
	// TM-33, PROXY D15); 0 means 1024, 16 and 30 minutes.
	MaxSessions, MaxSessionsPerPrincipal int
	SessionIdleTTL                       time.Duration
	// ApproverTimeout is how long the broker waits for a person at a step-up (ZT_APPROVER_TIMEOUT); 0 means 20s.
	ApproverTimeout time.Duration
	// UpstreamLabel is the broker's name for the tool server, used as the `server` of a signed `pins:` entry and in
	// the audit records (THREAT_MODEL TM-25 cross-server pins). Default "upstream".
	UpstreamLabel string
	// MultiMCP enables strict multi-upstream zero-trust mode: server-bound signed pins are mandatory (no TOFU
	// or empty-server wildcards), unscoped non-tool methods are denied, security state is agent-wide across
	// routes for cross-MCP taint correlation, and audit tool records include Server attribution.
	MultiMCP bool
	// SharedLimits, SharedFlagged, and SharedSessions allow multiple route gateways in one broker process
	// to enforce a single broker-wide concurrency cap, poisoned-destination registry, and session budget.
	SharedLimits   *Limiter
	SharedFlagged  *FlaggedSet
	SharedSessions *SessionQuota
	// Era returns the protocol era the broker uses for its own upstream lifecycle calls (the startup pin fetch);
	// nil means the newest stateful version.
	Era func() core.Era
}

const maxIssuedCursors = 1024

// Gateway runs the pipeline. Safe for concurrent use.
type Gateway struct {
	d             Deps
	pins          *PinSet
	pinsComplete  atomic.Bool // true once a full tools/list walk has succeeded cleanly
	pinMu         sync.Mutex
	pinLoading    chan struct{} // closed after lazy discovery, including all pages
	schemas       *schemaCache  // compiled input/output schemas of pinned tools (THREAT_MODEL TM-18, TM-05)
	limits        *limiter      // tool calls in flight, globally and per agent (THREAT_MODEL TM-31)
	flagged       *flaggedSet   // destinations named in poisoned tool definitions and server instructions (all scopes)
	localFlagged  flaggedSet    // fallback when Gateway is constructed without New() in unit tests
	sessions      *sessionTable // downstream session key -> sessionInfo, capped and idle-expiring (stateful era)
	notifyRate    *notifyBudget // upstream notifications per session, 20/s (THREAT_MODEL TM-10 S1)
	cursorMu      sync.Mutex
	issuedCursors map[string]struct{}
	cursorOrder   []string
	counter       atomic.Uint64
	inflight      sync.Map // upstream request id string -> context.CancelFunc
	byClient      sync.Map // stream/session + client id -> upstream id string (for notifications/cancelled)
	tracing       bool     // Deps.Tracer is set
}

type sessionInfo struct {
	principal core.Principal
	era       core.Era
	upstream  string    // upstream Mcp-Session-Id
	lastSeen  time.Time // last use, for the idle TTL (PROXY D15)
}

// New builds a gateway.
func New(d Deps) *Gateway {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
	if d.CallTimeout == 0 {
		d.CallTimeout = 28 * time.Second
	}
	if d.Metrics == nil {
		d.Metrics = nopObserver{}
	}
	if d.UpstreamLabel == "" {
		d.UpstreamLabel = "upstream"
	}
	limits := d.SharedLimits
	if limits == nil {
		limits = newLimiter(d.MaxInflight, d.MaxInflightPerAgent)
	}
	g := &Gateway{d: d, pins: newPinSet(d.UpstreamLabel), schemas: newSchemaCache(), limits: limits,
		flagged:       d.SharedFlagged,
		sessions:      newSessionTableWithQuota(d.Now, d.MaxSessions, d.MaxSessionsPerPrincipal, d.SessionIdleTTL, d.SharedSessions),
		notifyRate:    newNotifyBudget(d.Now),
		issuedCursors: make(map[string]struct{}),
		tracing:       d.Tracer != nil}
	if g.flagged == nil {
		g.flagged = &g.localFlagged
	}
	return g
}

func (g *Gateway) flaggedDests() *flaggedSet {
	if g.flagged != nil {
		return g.flagged
	}
	return &g.localFlagged
}

func cursorKey(rc *reqCtx, cursor string) string {
	return rc.principal.AgentID + "\x00" + streamKey(rc.in) + "\x00" + cursor
}

// recordCursor tracks an upstream-issued list pagination cursor bound to (agentID, streamKey, cursor)
// in a bounded FIFO set (P0-7).
func (g *Gateway) recordCursor(rc *reqCtx, c string) {
	if c == "" || len(c) > 256 {
		return
	}
	key := cursorKey(rc, c)
	g.cursorMu.Lock()
	defer g.cursorMu.Unlock()
	if g.issuedCursors == nil {
		g.issuedCursors = make(map[string]struct{})
	}
	if _, ok := g.issuedCursors[key]; ok {
		return
	}
	if len(g.cursorOrder) >= maxIssuedCursors {
		oldest := g.cursorOrder[0]
		delete(g.issuedCursors, oldest)
		copy(g.cursorOrder, g.cursorOrder[1:])
		g.cursorOrder[len(g.cursorOrder)-1] = key
	} else {
		g.cursorOrder = append(g.cursorOrder, key)
	}
	g.issuedCursors[key] = struct{}{}
}

// hasCursor reports whether c is a currently tracked upstream-issued list cursor for rc's principal and stream (P0-7).
func (g *Gateway) hasCursor(rc *reqCtx, c string) bool {
	if c == "" || len(c) > 256 {
		return false
	}
	key := cursorKey(rc, c)
	g.cursorMu.Lock()
	defer g.cursorMu.Unlock()
	_, ok := g.issuedCursors[key]
	return ok
}

// Ready reports whether the gateway can serve (PROXY D17): the signed policy is loaded, the audit writer is healthy
// and the initial pin fetch has succeeded, so no agent is served a definition that was never scanned (TM-08).
func (g *Gateway) Ready() bool {
	if g.d.Policy.Current() == nil || (g.d.Audit != nil && !g.d.Audit.Healthy()) {
		return false
	}
	if g.d.MultiMCP {
		return g.pinsComplete.Load() && !g.pins.Empty()
	}
	return !g.requirePins() || !g.pins.Empty()
}

// pinSignal evaluates tool pin authorization, enforcing server-bound signed pins in MultiMCP mode.
func (g *Gateway) pinSignal(t *PinnedTool, snap *policy.Snapshot) (core.SignalID, string) {
	return t.signalFor(snap, g.d.MultiMCP)
}

// pinUsable reports whether t may be listed and called under snap.
func (g *Gateway) pinUsable(t *PinnedTool, snap *policy.Snapshot) bool {
	id, _ := g.pinSignal(t, snap)
	return id == ""
}

// securityScope returns the session-store scope for cross-call security state (taint, untrusted flag, trust).
// In MultiMCP mode security state is agent-wide across routes so confidential data read from one MCP server
// immediately taints outbound calls to every other MCP server, while MCP protocol sessions stay route-local.
func (g *Gateway) securityScope(p core.Principal) core.Scope {
	if g.d.MultiMCP {
		return core.Scope{AgentID: p.AgentID}
	}
	return p.Scope
}

// trustScore is the scope's trust score as the session store holds it now. Audit records take TrustAfter from it
// after their session update, so a record reports the score it produced rather than a zero default.
func (g *Gateway) trustScore(scope core.Scope) float64 {
	return g.d.Sessions.View(scope).Trust.Score()
}

// requirePins reports whether the signed bundle binds definitions to approved hashes: `require_signed_pins` or any
// `pins:` entry. In that mode the broker does not turn ready until the definitions are pinned (PROXY D10, D17).
func (g *Gateway) requirePins() bool {
	snap := g.d.Policy.Current()
	return snap != nil && (snap.Global.RequireSignedPins || len(snap.Pins.Tools) > 0 || snap.Pins.Instructions != "")
}

// nextID returns a broker-unique upstream request ID (PROXY D6).
func (g *Gateway) nextID() jsonrpc.ID {
	return jsonrpc.StringID(g.d.BrokerID + "-" + strconv.FormatUint(g.counter.Add(1), 10))
}

func (g *Gateway) newUniqueID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s_%s_%x_%d", prefix, g.d.BrokerID, time.Now().UnixNano(), g.counter.Add(1))
	}
	return fmt.Sprintf("%s_%s_%s", prefix, g.d.BrokerID, hex.EncodeToString(b[:]))
}

func (g *Gateway) newDecisionID() string {
	return g.newUniqueID("dec")
}

func (g *Gateway) newOperationID() string {
	return g.newUniqueID("op")
}

func newApprovalNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// reqCtx carries everything known about one inbound request as it moves through the stages.
type reqCtx struct {
	in        Inbound
	msg       *jsonrpc.Message
	principal core.Principal
	era       core.Era
	session   *sessionInfo
	snap      *policy.Snapshot
	agent     *policy.AgentSpec
	decision  string
	opID      string // broker-generated idempotency key for non-read tool calls
	start     time.Time
	stages    core.StageTimings
	progress  *progressRewrite // progress-token mapping of this call (TM-10 S1, TM-24 P1)
	span      trace.Span       // the tools/call span; noSpan when not traced
	traced    bool             // span is a broker span (tracing on, tools/call)
	traceID   string           // for the audit record: the trace this request belongs to, "" if none
	spanID    string           // for the audit record: the broker's span, "" if none
	toolLabel string           // bounded tool name for metrics and spans: catalogued name or "_unknown"
}

// Handle is the entry point for transports (Handler).
func (g *Gateway) Handle(ctx context.Context, in Inbound, out Responder) {
	if in.Msg == nil { // HTTP DELETE /mcp: stateful session teardown (PROXY D3)
		g.deleteSession(ctx, in, out)
		return
	}
	rc := &reqCtx{in: in, msg: in.Msg, start: in.ReceivedAt, span: noSpan}
	if rc.start.IsZero() {
		rc.start = time.Now() // real time: call deadlines are derived from it (an injected clock must never set one)
	}
	ctx = parentContext(ctx, in)
	defer func() {
		if r := recover(); r != nil {
			g.d.Log.Error("panic in pipeline", "panic", fmt.Sprint(r))
			_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "internal_error"})
			if rc.msg.Kind == jsonrpc.KindRequest {
				_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeInternalError, "internal error")), 500, nil)
			}
		}
	}()
	if g.d.Audit != nil && !g.d.Audit.Healthy() {
		_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeInternalError, "broker not ready")), 503, map[string]string{"Retry-After": "1"})
		return
	}
	switch rc.msg.Kind {
	case jsonrpc.KindNotification:
		g.notification(ctx, rc, out)
	case jsonrpc.KindRequest:
		g.request(ctx, rc, out)
	default:
		// Client→server responses only answer server-initiated requests, which the broker never relays (it strips
		// the capabilities that would cause them, PROXY D5). Accept and drop.
		_ = out.Reply(nil, 202, nil)
	}
}

func (g *Gateway) request(ctx context.Context, rc *reqCtx, out Responder) {
	ctx = g.startCallSpan(ctx, rc)
	defer rc.span.End()
	t0 := g.d.Now()
	_, sp := g.stage(ctx, rc, "identity")
	ok := g.identify(ctx, rc, out)
	sp.End()
	if !ok {
		return
	}
	rc.stages.Identity = since(g.d.Now(), t0)
	t1 := g.d.Now()
	_, sp = g.stage(ctx, rc, "protocol")
	ok = g.protocol(ctx, rc, out)
	sp.End()
	if !ok {
		return
	}
	rc.stages.Protocol = since(g.d.Now(), t1)
	rc.snap = g.d.Policy.Current()
	rc.agent, _ = rc.snap.Agent(rc.principal.AgentID)
	rc.decision = g.newDecisionID()

	ctx, cancel := context.WithDeadline(ctx, rc.start.Add(g.d.CallTimeout))
	defer cancel()
	treatment := mcp.TreatmentOf(rc.msg.Method, rc.era.Stateless)
	// Discovery and non-tool reads can be as expensive as a tool call. Share
	// the same budget, leaving local ping and cancellation available at capacity.
	switch treatment {
	case mcp.FullPipeline, mcp.ListFiltered, mcp.Lifecycle, mcp.NonToolRead, mcp.Completion:
		if rc.agent != nil {
			release, ok := g.limits.acquire(rc.principal.AgentID)
			if !ok {
				g.busyError(ctx, rc, out, "too many requests in flight; retry shortly")
				return
			}
			defer release()
		}
	}
	switch treatment {
	case mcp.FullPipeline:
		g.toolsCall(ctx, rc, out)
	case mcp.ListFiltered:
		if g.d.MultiMCP && rc.msg.Method != "tools/list" {
			g.methodDenied(ctx, rc, out)
			return
		}
		g.list(ctx, rc, out)
	case mcp.Lifecycle:
		g.lifecycle(ctx, rc, out)
	case mcp.NonToolRead:
		if g.d.MultiMCP {
			g.methodDenied(ctx, rc, out)
			return
		}
		g.nonToolRead(ctx, rc, out)
	case mcp.Completion:
		if g.d.MultiMCP {
			g.methodDenied(ctx, rc, out)
			return
		}
		g.completion(ctx, rc, out)
	case mcp.Ping:
		_ = out.Reply(jsonrpc.Response(rc.msg.ID, []byte(`{}`)), 200, nil)
	default:
		g.methodDenied(ctx, rc, out)
	}
}

func (g *Gateway) methodDenied(ctx context.Context, rc *reqCtx, out Responder) {
	if !g.d.MultiMCP {
		if pt, ok := rc.snap.Passthrough[rc.msg.Method]; ok {
			g.passthrough(ctx, rc, out, pt)
			return
		}
	}
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "method_denied", MCPMethod: rc.msg.Method})
	status := 200
	if rc.in.HTTP && rc.era.Stateless {
		status = 404
	}
	_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeMethodNotFound, "method not found")), status, nil)
}

func since(now, t time.Time) int64 { return now.Sub(t).Microseconds() }

// deleteSession ends a stateful session the caller owns (PROXY D3, D6); 405 in the stateless era.
func (g *Gateway) deleteSession(ctx context.Context, in Inbound, out Responder) {
	si, ok := g.lookupSession(streamKey(in))
	if !ok || in.SessionID == "" {
		_ = out.Reply(nil, 405, nil)
		return
	}
	p, err := g.d.Auth.Verify(ctx, in.Token, g.d.Now())
	if err != nil || strings.HasPrefix(p.AgentID, "_broker_") || p.AgentID != si.principal.AgentID {
		_ = out.Reply(nil, 403, nil)
		return
	}
	release, ok := g.limits.acquire(p.AgentID)
	if !ok {
		_ = out.Reply(nil, 429, map[string]string{"Retry-After": "1"})
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, g.d.CallTimeout)
	defer cancel()
	_ = g.d.Upstream.CloseSession(ctx, si.principal, si.upstream)
	g.sessions.delete(streamKey(in))
	_ = out.Reply(nil, 200, nil)
}

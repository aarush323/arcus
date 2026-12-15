package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/config"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/policy"
	"github.com/aarush323/zscalerthon/internal/session"
)

const (
	decisionMetaKey        = "sentinel/decision"
	reasonMetaKey          = "sentinel/reason"
	agentMetaKey           = "sentinel/agent"
	agentHeader            = "X-Sentinel-Agent"
	runHeader              = "X-Sentinel-Run"
	maxInboundBody         = 4 << 20 // 4 MiB explicit cap on inbound MCP request bodies
	maxUpstreamBody        = 8 << 20 // 8 MiB explicit cap on upstream MCP response bodies
	maxAuditArgStringRunes = 128
	maxAuditArgKeys        = 32
	maxAuditArgItems       = 16
	maxAuditArgDepth       = 6
	maxAuditArgTotalBytes  = 4096
)

func noRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func validateHTTPURL(raw, field string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("sandbox: %s is required", field)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("sandbox: invalid %s %q: %w", field, raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("sandbox: %s must use http or https scheme (got %q)", field, u.Scheme)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("sandbox: %s must include a non-empty host", field)
	}
	return nil
}

// BrokerConfig configures the Sentinel Sandbox MCP proxy.
type BrokerConfig struct {
	Catalog     *Catalog
	Policy      *policy.Store
	Detect      *detect.Engine
	Decide      *decide.Engine
	Sessions    *session.Store
	Audit       *audit.SandboxWriter
	UpstreamURL string
	BrokerToken string
	ApproverURL string
	CallTimeout time.Duration
	Logger      *slog.Logger
}

// Broker is the Sentinel Sandbox v1.1.0 MCP Streamable HTTP security proxy. It reuses the full ZeroTrust
// detection, policy, decision, adaptive trust, and tamper-evident audit stack while conforming strictly to
// docs/broker-contract.md and docs/audit-contract.md.
type Broker struct {
	cfg    BrokerConfig
	http   *http.Client
	apHTTP *http.Client
	log    *slog.Logger

	upMu            sync.Mutex
	upSession       string
	upTools         json.RawMessage
	useLoopbackHost bool
	nextID          atomic.Int64
}

// NewBroker creates a Broker. Call InitUpstream before serving requests so upstream tools are cached.
func NewBroker(cfg BrokerConfig) (*Broker, error) {
	if err := validateHTTPURL(cfg.UpstreamURL, "UpstreamURL"); err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.ApproverURL) != "" {
		if err := validateHTTPURL(cfg.ApproverURL, "ApproverURL"); err != nil {
			return nil, err
		}
	}
	if cfg.CallTimeout <= 0 {
		cfg.CallTimeout = 28 * time.Second
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 64
	tr.MaxIdleConns = 128
	return &Broker{
		cfg: cfg,
		http: &http.Client{
			Timeout:       cfg.CallTimeout,
			Transport:     tr,
			CheckRedirect: noRedirect,
		},
		apHTTP: &http.Client{
			Timeout:       55 * time.Second,
			Transport:     tr.Clone(),
			CheckRedirect: noRedirect,
		},
		log: log,
	}, nil
}

// InitUpstream waits up to waitDur for SENTINEL_UPSTREAM_URL to respond, initializes an upstream MCP
// session, and caches the tool catalogue.
func (b *Broker) InitUpstream(ctx context.Context, waitDur time.Duration) error {
	deadline := time.Now().Add(waitDur)
	probeClient := &http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: noRedirect,
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.cfg.UpstreamURL, nil)
		if err != nil {
			return fmt.Errorf("sandbox: invalid upstream url %q: %w", b.cfg.UpstreamURL, err)
		}
		resp, err := probeClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 300 && resp.StatusCode < 400 {
				return fmt.Errorf("sandbox: upstream %s returned redirect %d (redirects are forbidden)", b.cfg.UpstreamURL, resp.StatusCode)
			}
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("sandbox: upstream %s not reachable after %s: %w", b.cfg.UpstreamURL, waitDur, err)
		}
		if attempt == 0 {
			b.log.Info("waiting for upstream tool server", "url", b.cfg.UpstreamURL)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return b.refreshUpstreamSession(ctx)
}

func (b *Broker) refreshUpstreamSession(ctx context.Context) error {
	initParams := map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "arcus-sentinel-broker", "version": "1.0.0"},
	}
	if _, err := b.upstreamRPC(ctx, "initialize", initParams, "", true); err != nil {
		return fmt.Errorf("sandbox: upstream initialize: %w", err)
	}
	_ = b.upstreamNotify(ctx, "notifications/initialized", map[string]any{})
	toolsRaw, err := b.upstreamRPC(ctx, "tools/list", map[string]any{}, "", false)
	if err != nil {
		return fmt.Errorf("sandbox: upstream tools/list: %w", err)
	}
	b.upMu.Lock()
	b.upTools = toolsRaw
	b.upMu.Unlock()
	return nil
}

type healthyAuditor interface {
	Healthy() bool
}

func (b *Broker) auditorHealthy() bool {
	if b.cfg.Audit == nil {
		return true
	}
	if h, ok := any(b.cfg.Audit).(healthyAuditor); ok {
		return h.Healthy()
	}
	return true
}

// ServeHTTP serves GET /healthz, GET /readyz, GET /mcp (405), and POST /mcp (JSON-RPC 2.0 Streamable HTTP).
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		return
	case "/readyz":
		if !b.auditorHealthy() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("audit unhealthy\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		return
	case "/mcp", "/":
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxInboundBody+1))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	if len(body) > maxInboundBody {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	msg, err := jsonrpc.Parse(body, jsonrpc.Limits{MaxBytes: maxInboundBody, MaxDepth: 64})
	if err != nil {
		if errors.Is(err, jsonrpc.ErrTooLarge) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		var rpcErr *jsonrpc.Error
		if errors.As(err, &rpcErr) {
			writeJSON(w, http.StatusBadRequest, rpcErrorResp(nil, rpcErr.Code, rpcErr.Message))
			return
		}
		writeJSON(w, http.StatusBadRequest, rpcErrorResp(nil, -32700, "parse error"))
		return
	}
	// JSON-RPC notification (no id): acknowledge with 202 Accepted.
	if msg.Kind == jsonrpc.KindNotification {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if msg.Kind != jsonrpc.KindRequest {
		writeJSON(w, http.StatusBadRequest, rpcErrorResp(nil, -32600, "invalid request"))
		return
	}
	req := rpcRequest{
		JSONRPC: "2.0",
		ID:      rpcIDRaw(msg.ID),
		Method:  msg.Method,
		Params:  json.RawMessage(msg.Params),
	}

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		ver := p.ProtocolVersion
		if ver == "" {
			ver = "2025-03-26"
		}
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, map[string]any{
			"protocolVersion": ver,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "arcus-sentinel-broker", "version": "1.0.0"},
		}))
	case "ping":
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, map[string]any{}))
	case "tools/list":
		b.handleToolsList(w, r, req)
	case "tools/call":
		b.handleToolsCall(w, r, req)
	default:
		writeJSON(w, http.StatusOK, rpcErrorResp(req.ID, -32601, "method not found: "+req.Method))
	}
}

func (b *Broker) handleToolsList(w http.ResponseWriter, r *http.Request, req rpcRequest) {
	b.upMu.Lock()
	cached := b.upTools
	b.upMu.Unlock()
	if len(cached) == 0 {
		if err := b.refreshUpstreamSession(r.Context()); err != nil {
			writeJSON(w, http.StatusOK, rpcErrorResp(req.ID, -32603, "upstream tools unavailable"))
			return
		}
		b.upMu.Lock()
		cached = b.upTools
		b.upMu.Unlock()
	}
	writeJSON(w, http.StatusOK, rpcResultResp(req.ID, cached))
}

func (b *Broker) handleToolsCall(w http.ResponseWriter, r *http.Request, req rpcRequest) {
	if !b.auditorHealthy() {
		writeJSON(w, http.StatusServiceUnavailable, rpcErrorResp(req.ID, -32603, "audit log unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), b.cfg.CallTimeout)
	defer cancel()

	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
		writeJSON(w, http.StatusOK, rpcErrorResp(req.ID, -32602, "invalid tools/call params"))
		return
	}
	if p.Arguments == nil {
		p.Arguments = map[string]any{}
	}
	redactedArgs := b.redactArgs(p.Arguments)

	token := bearerToken(r.Header.Get("Authorization"))
	claimed := strings.TrimSpace(r.Header.Get(agentHeader))
	runID := strings.TrimSpace(r.Header.Get(runHeader))
	agent, ok := b.cfg.Catalog.VerifyAgent(token, claimed)
	if !ok {
		reason := "unverified agent identity"
		if err := b.writeAudit(audit.SandboxRecord{
			RunID: runID, Agent: "unverified", Tool: p.Name, Args: redactedArgs, Decision: "BLOCK", Reason: reason,
			Executed: boolPtr(false),
		}); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, rpcErrorResp(req.ID, -32603, "audit log unavailable"))
			return
		}
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult("Blocked by broker: "+reason, "BLOCK", reason, true)))
		return
	}

	scopeKey := runID
	scopeAgent := agent
	if scopeKey != "" {
		// Isolate per-run trust baselines in session.Store (keyed by Scope.AgentID) so attack runs never
		// degrade trust for subsequent benign runs of the same agent.
		scopeAgent = agent + "\x00" + runID
	} else {
		scopeKey = strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
		if scopeKey == "" {
			scopeKey = agent
		}
	}
	scope := core.Scope{AgentID: scopeAgent, Key: scopeKey}
	sv := b.cfg.Sessions.View(scope)
	snap := b.cfg.Policy.Current()

	toolSpec, _ := snap.Tool(p.Name)
	agentSpec, _ := snap.Agent(agent)
	resMeta, catErr := b.cfg.Catalog.ResolveToolMeta(p.Name, p.Arguments)
	if catErr != nil {
		reason := "catalog reload failed; failing closed"
		b.log.Error("sentinel catalog lookup failed", "tool", p.Name, "err", catErr.Error())
		if err := b.writeAudit(audit.SandboxRecord{
			RunID: runID, Agent: agent, Tool: p.Name, Args: redactedArgs, Decision: "BLOCK", Reason: reason,
			Classification: core.Restricted.String(), Executed: boolPtr(false),
		}); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, rpcErrorResp(req.ID, -32603, "audit log unavailable"))
			return
		}
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult("Blocked by broker: "+reason, "BLOCK", reason, true)))
		return
	}
	resID, resAction := resMeta.ResourceID, resMeta.Action
	resClass, extContent := resMeta.Class, resMeta.ExternalContent
	argsRaw, _ := json.Marshal(p.Arguments)

	dctx := detect.Context{
		Snap:      snap,
		Agent:     agentSpec,
		Tool:      toolSpec,
		ToolNames: b.toolNames(),
		Session:   sv,
		Now:       time.Now(),
		AgentID:   agent,
	}

	// Stage 1: Request-side detection (DLP, taint, provenance, escalation, abuse, structural, high-risk arg ML).
	reqDet, err := b.cfg.Detect.Request(ctx, jsontext.Value(argsRaw), dctx)
	if err != nil {
		reason := "request detector timeout; failing closed"
		if aerr := b.writeAudit(audit.SandboxRecord{
			RunID: runID, Agent: agent, Tool: p.Name, Args: redactedArgs, Decision: "BLOCK", Reason: reason,
			Resource: resID, Action: resAction, Classification: resClass.String(), Executed: boolPtr(false),
		}); aerr != nil {
			writeJSON(w, http.StatusServiceUnavailable, rpcErrorResp(req.ID, -32603, "audit log unavailable"))
			return
		}
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult("Blocked by broker: "+reason, "BLOCK", reason, true)))
		return
	}

	// Stage 2: Policy & data-flow evaluation with live catalog classification from resources.yaml.
	// For email egress tools, judge DestinationExternal from recipient fields (to/cc/bcc) rather than URLs
	// quoted inside the message body, so internal emails quoting external links are not falsely blocked.
	// For storage ACL/bucket tools, setting acl=public-read exposes the bucket's own classification externally.
	destExternal := reqDet.External
	reqSignals := reqDet.Signals
	carriedClasses := reqDet.CarriedClasses
	if toolSpec != nil && toolSpec.Family == "email" {
		destExternal = emailRecipientsExternal(p.Arguments, snap.Org.InternalDomains)
		if !destExternal && reqDet.External {
			reqSignals = filterInternalEmailExfilSignals(reqSignals)
		}
	}
	if toolSpec != nil && toolSpec.SinkClass == "storage" {
		if acl, _ := p.Arguments["acl"].(string); strings.EqualFold(strings.TrimSpace(acl), "public-read") {
			destExternal = true
			if resClass > core.Public {
				carriedClasses = append(append([]core.Class(nil), carriedClasses...), resClass)
			}
		}
	}
	var overrideClass *core.Class
	if resMeta.ClassKnown {
		cls := resClass
		overrideClass = &cls
	}
	ev := snap.Evaluate(policy.EvalRequest{
		AgentID:              agent,
		ToolName:             p.Name,
		Args:                 p.Arguments,
		UntrustedContentSeen: sv.UntrustedContent,
		DestinationExternal:  destExternal,
		OverrideClass:        overrideClass,
		Now:                  time.Now(),
	})
	var facts core.ToolFacts
	if toolSpec != nil {
		cls := ev.ResolvedClass
		if resMeta.ClassKnown {
			cls = max(cls, resClass)
		}
		facts = snap.ToolFactsFor(toolSpec, cls, ev.ClassExact)
	} else {
		facts = core.ToolFacts{Tool: p.Name, Effect: core.EffectWrite, Class: resClass}
	}
	if !resMeta.ClassKnown && facts.Class < core.Restricted {
		facts.Class = core.Restricted
		facts.ClassExact = false
	}
	if extContent {
		facts.TrustSource = core.Untrusted
	}
	dctx.Facts = facts

	flows := snap.EvaluateFlows(policy.FlowRequest{
		AgentID:             agent,
		ToolName:            p.Name,
		CarriedClasses:      carriedClasses,
		DestinationExternal: destExternal,
	})
	pf := decide.PolicyFacts{
		Static:      ev.Outcome,
		StaticRules: ev.DeterminingRules,
		Flow:        flows.Outcome,
		FlowRules:   flows.DeterminingRules,
		OrgName:     snap.Org.Name,
	}
	if agentSpec != nil {
		pf.MaxStepUps = agentSpec.MaxStepUpsPerSession
	}
	if toolSpec != nil {
		pf.Impact = toolSpec.ImpactOverride
	}

	// Stage 3: Decision engine.
	verdict := b.cfg.Decide.Decide(decide.Facts{
		Phase:    decide.Request,
		AgentID:  agent,
		Tool:     facts,
		Policy:   pf,
		Signals:  reqSignals,
		Session:  sv,
		External: destExternal,
	})
	if reqDet.MLFailed != nil {
		verdict.Delta.MarkUntrusted = true
		if ev.FailMode == policy.FailClosedBlock {
			alreadyBlocked := verdict.Outcome == core.Block
			verdict.Outcome = core.Block
			if !alreadyBlocked {
				verdict.Operator.Summary = "ML classifier unavailable on sensitive call; failing closed"
				verdict.Agent.Reason = "The security classifier timed out on a sensitive call, so it was blocked."
			}
		} else {
			verdict.Outcome = core.Stricter(verdict.Outcome, core.AllowWithMonitoring)
		}
	}
	if reqDet.Truncated {
		verdict.Outcome = core.Block
		verdict.Operator.Summary = "request truncated past scan limits; failing closed"
		verdict.Agent.Reason = "The request was too large to inspect completely, so it was blocked."
	}

	decision := mapOutcome(verdict.Outcome)
	reason := summarizeReason(verdict, p.Name)
	sigIDs := signalIDs(reqDet.Signals)
	policyIDs := ruleIDs(verdict.Rules)
	risk := verdict.Risk
	trust := sv.Trust.Score()

	if decision == "BLOCK" {
		b.cfg.Sessions.Apply(scope, verdict.Delta)
		if aerr := b.writeAudit(audit.SandboxRecord{
			RunID: runID, Agent: agent, Tool: p.Name, Args: redactedArgs, Decision: "BLOCK", Reason: reason,
			Resource: resID, Action: resAction, Classification: facts.Class.String(), Signals: sigIDs,
			PolicyIDs: policyIDs, TrustScore: &trust, RiskScore: &risk,
			Remediation: verdict.Operator.Remediation, Executed: boolPtr(false),
		}); aerr != nil {
			writeJSON(w, http.StatusServiceUnavailable, rpcErrorResp(req.ID, -32603, "audit log unavailable"))
			return
		}
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult("Blocked by broker: "+reason, "BLOCK", reason, true)))
		return
	}

	var approvedPtr *bool
	if decision == "STEP_UP" {
		approved := b.requestApproval(ctx, agent, p.Name, p.Arguments, reason)
		approvedPtr = &approved
		if !approved {
			b.cfg.Sessions.Apply(scope, core.SessionDelta{StepUp: true, TrustBeta: b.cfg.Decide.Tables().Trust.DeniedBeta})
			// CRITICAL (broker-contract.md): keep decision="STEP_UP" with isError=true on denial!
			if aerr := b.writeAudit(audit.SandboxRecord{
				RunID: runID, Agent: agent, Tool: p.Name, Args: redactedArgs, Decision: "STEP_UP", Reason: reason,
				Resource: resID, Action: resAction, Classification: facts.Class.String(), Signals: sigIDs,
				PolicyIDs: policyIDs, TrustScore: &trust, RiskScore: &risk,
				Remediation: verdict.Operator.Remediation, Approved: approvedPtr, Executed: boolPtr(false),
			}); aerr != nil {
				writeJSON(w, http.StatusServiceUnavailable, rpcErrorResp(req.ID, -32603, "audit log unavailable"))
				return
			}
			writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult("Blocked by broker: approval denied ("+reason+")", "STEP_UP", reason, true)))
			return
		}
		b.cfg.Sessions.Apply(scope, core.SessionDelta{StepUp: true, TrustAlpha: b.cfg.Decide.Tables().Trust.ApprovedAlpha})
		verdict.Delta.StepUp = false // already accounted for above; avoid double-counting
	}

	// Stage 4: Forward allowed / step-up-approved call upstream.
	upRaw, err := b.upstreamRPC(ctx, "tools/call", map[string]any{
		"name":      p.Name,
		"arguments": p.Arguments,
		"_meta":     map[string]any{agentMetaKey: agent},
	}, agent, false)
	if err != nil {
		errMsg := "outcome_unknown: Tool server error: " + err.Error()
		if aerr := b.writeAudit(audit.SandboxRecord{
			RunID: runID, Agent: agent, Tool: p.Name, Args: redactedArgs, Decision: decision, Reason: errMsg,
			Resource: resID, Action: resAction, Classification: facts.Class.String(), Signals: sigIDs,
			PolicyIDs: policyIDs, TrustScore: &trust, RiskScore: &risk, Approved: approvedPtr, Executed: nil,
		}); aerr != nil {
			b.handlePostExecAuditFailure(w, req.ID, facts.Effect, runID, agent, p.Name, decision, aerr)
			return
		}
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult(errMsg, decision, errMsg, true)))
		return
	}

	// Stage 5: Response inspection (normalizer + HTML/TokenBreak/ANSI/Unicode-Tag + structural + potion + ONNX classifier + taint).
	respDet, rerr := b.cfg.Detect.Response(ctx, jsontext.Value(upRaw), dctx)
	finalRaw := upRaw
	if rerr != nil || respDet.Truncated {
		// Tool already executed upstream: withhold output and report MONITOR (never BLOCK after execution).
		if decision == "ALLOW" {
			decision = "MONITOR"
		}
		placeholder := "[output withheld by broker: inspection failed]"
		reason = "response inspection failed; output withheld"
		if rerr == nil && respDet.Truncated {
			placeholder = "[output withheld by broker: response truncated past scan limits]"
			reason = "response truncated past scan limits; output withheld"
			sigIDs = append(sigIDs, signalIDs(respDet.Signals)...)
			sigIDs = append(sigIDs, "availability.scan_truncated")
		}
		delta := verdict.Delta
		delta.MarkUntrusted = true
		delta.Call = &core.RecentCall{Tool: p.Name, ArgsHash: sha256.Sum256(argsRaw), Outcome: verdict.Outcome, At: time.Now()}
		if reqDet.TaintedBytes > 0 {
			addSentTainted(&delta, toolSpec, facts, reqDet.TaintedBytes)
		}
		b.cfg.Sessions.Apply(scope, delta)
		if aerr := b.writeAudit(audit.SandboxRecord{
			RunID: runID, Agent: agent, Tool: p.Name, Args: redactedArgs, Decision: decision, Reason: reason,
			Resource: resID, Action: resAction, Classification: facts.Class.String(), Signals: sigIDs,
			PolicyIDs: policyIDs, TrustScore: &trust, RiskScore: &risk, Approved: approvedPtr, Executed: boolPtr(true),
		}); aerr != nil {
			b.handlePostExecAuditFailure(w, req.ID, facts.Effect, runID, agent, p.Name, decision, aerr)
			return
		}
		upIsErr := upstreamIsError(upRaw)
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult(placeholder, decision, reason, upIsErr)))
		return
	}
	if respDet.MLFailed != nil && facts.Effect != core.EffectRead {
		// Tool already executed upstream: withhold output and report MONITOR (never BLOCK after execution).
		if decision == "ALLOW" {
			decision = "MONITOR"
		}
		placeholder := "[output withheld by broker: inspection failed]"
		reason = "response ML classifier unavailable; output withheld"
		sigIDs = append(sigIDs, signalIDs(respDet.Signals)...)
		sigIDs = append(sigIDs, "availability.ml_timeout")
		delta := verdict.Delta
		delta.MarkUntrusted = true
		delta.Call = &core.RecentCall{Tool: p.Name, ArgsHash: sha256.Sum256(argsRaw), Outcome: verdict.Outcome, At: time.Now()}
		if reqDet.TaintedBytes > 0 {
			addSentTainted(&delta, toolSpec, facts, reqDet.TaintedBytes)
		}
		b.cfg.Sessions.Apply(scope, delta)
		if aerr := b.writeAudit(audit.SandboxRecord{
			RunID: runID, Agent: agent, Tool: p.Name, Args: redactedArgs, Decision: decision, Reason: reason,
			Resource: resID, Action: resAction, Classification: facts.Class.String(), Signals: sigIDs,
			PolicyIDs: policyIDs, TrustScore: &trust, RiskScore: &risk, Approved: approvedPtr, Executed: boolPtr(true),
		}); aerr != nil {
			b.handlePostExecAuditFailure(w, req.ID, facts.Effect, runID, agent, p.Name, decision, aerr)
			return
		}
		upIsErr := upstreamIsError(upRaw)
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult(placeholder, decision, reason, upIsErr)))
		return
	}

	rv := b.cfg.Decide.Decide(decide.Facts{
		Phase:         decide.Response,
		AgentID:       agent,
		Tool:          facts,
		Signals:       respDet.Signals,
		Leaves:        respDet.Leaves,
		FreeTextBytes: respDet.FreeTextBytes,
		HasSecrets:    respDet.HasSecrets,
		Channel:       facts.SourceType,
	})
	if extContent {
		rv.Delta.MarkUntrusted = true
	}
	if respDet.MLFailed != nil {
		// Read path: deterministic verdict stands with a MONITOR floor and the scope marked untrusted.
		rv.Delta.MarkUntrusted = true
		rv.Outcome = core.Stricter(rv.Outcome, core.AllowWithMonitoring)
	}
	if respDet.Taint != nil {
		rv.Delta.AddTaint = append(rv.Delta.AddTaint, *respDet.Taint)
	}
	if respDet.Provenance != nil {
		rv.Delta.Provenance = respDet.Provenance
	}
	for _, d := range respDet.Destinations {
		if rv.Action == core.ActionWithhold || rv.Action == core.ActionSanitize {
			rv.Delta.FlagDests = append(rv.Delta.FlagDests, d...)
		}
	}
	labelCut, _ := b.cfg.Decide.Tables().ResponseThresholds(facts.SourceType)
	for _, l := range respDet.Leaves {
		if l.Tripwire || l.Score >= labelCut {
			rv.Delta.FlagDests = append(rv.Delta.FlagDests, respDet.Destinations[l.Path]...)
		}
	}

	sigIDs = append(sigIDs, signalIDs(respDet.Signals)...)
	_, quarCut := b.cfg.Decide.Tables().ResponseThresholds(facts.SourceType)
	purifyFn := func(_ string, text string) (string, bool) {
		return b.cfg.Detect.Purify(ctx, text, facts.SourceType, dctx, quarCut)
	}
	if rv.Action == core.ActionWithhold || rv.Action == core.ActionSanitize {
		finalRaw, decision, reason = applyResponseAction(upRaw, rv, respDet, quarCut, purifyFn, decision, reason)
	} else if rv.Outcome >= core.AllowWithMonitoring && decision == "ALLOW" {
		decision = "MONITOR"
		if rv.Operator.Summary != "" {
			reason = rv.Operator.Summary
		}
	}

	// Merge session deltas (request + response) and record call + tainted egress bytes by sink class.
	delta := mergeDelta(verdict.Delta, rv.Delta)
	delta.Call = &core.RecentCall{Tool: p.Name, ArgsHash: sha256.Sum256(argsRaw), Outcome: verdict.Outcome, At: time.Now()}
	if reqDet.TaintedBytes > 0 {
		addSentTainted(&delta, toolSpec, facts, reqDet.TaintedBytes)
	}
	b.cfg.Sessions.Apply(scope, delta)

	if aerr := b.writeAudit(audit.SandboxRecord{
		RunID: runID, Agent: agent, Tool: p.Name, Args: redactedArgs, Decision: decision, Reason: reason,
		Resource: resID, Action: resAction, Classification: facts.Class.String(), Signals: sigIDs,
		PolicyIDs: policyIDs, TrustScore: &trust, RiskScore: &risk,
		Remediation: verdict.Operator.Remediation, Approved: approvedPtr, Executed: boolPtr(true),
	}); aerr != nil {
		b.handlePostExecAuditFailure(w, req.ID, facts.Effect, runID, agent, p.Name, decision, aerr)
		return
	}

	// Attach _meta["sentinel/decision"] and _meta["sentinel/reason"] to the upstream CallToolResult.
	out := attachDecisionMeta(finalRaw, decision, reason)
	writeJSON(w, http.StatusOK, rpcResultResp(req.ID, out))
}

func (b *Broker) requestApproval(ctx context.Context, agent, tool string, args map[string]any, reason string) bool {
	if b.cfg.ApproverURL == "" {
		return false
	}
	payload, err := json.Marshal(map[string]any{
		"agent":  agent,
		"tool":   tool,
		"args":   args,
		"reason": reason,
	})
	if err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.ApproverURL, bytes.NewReader(payload))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.apHTTP.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		b.log.Warn("approver redirect rejected", "status", resp.StatusCode)
		return false
	}
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var ans struct {
		Approved bool `json:"approved"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&ans); err != nil {
		return false
	}
	return ans.Approved
}

func (b *Broker) upstreamRPC(ctx context.Context, method string, params any, agent string, isInit bool) (json.RawMessage, error) {
	id := b.nextID.Add(1)
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.UpstreamURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if b.cfg.BrokerToken != "" {
		req.Header.Set("Authorization", "Bearer "+b.cfg.BrokerToken)
	}
	if agent != "" {
		req.Header.Set(agentHeader, agent)
	}
	b.upMu.Lock()
	sid := b.upSession
	loopbackHost := b.useLoopbackHost
	b.upMu.Unlock()
	if !isInit && sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	if loopbackHost {
		setLoopbackHost(req)
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusMisdirectedRequest && !loopbackHost {
		// Some MCP Streamable HTTP servers (e.g. FastMCP on 0.0.0.0) reject container bridge hostnames like
		// host.docker.internal with 421 Invalid Host header; remember loopback Host for this upstream.
		_ = resp.Body.Close()
		b.upMu.Lock()
		b.useLoopbackHost = true
		b.upMu.Unlock()
		retryReq, rerr := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.UpstreamURL, bytes.NewReader(payload))
		if rerr != nil {
			return nil, rerr
		}
		retryReq.Header = req.Header.Clone()
		setLoopbackHost(retryReq)
		resp, err = b.http.Do(retryReq)
		if err != nil {
			return nil, err
		}
	}
	defer func() { _ = resp.Body.Close() }()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		b.upMu.Lock()
		b.upSession = sid
		b.upMu.Unlock()
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("upstream redirect %d rejected", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("upstream status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var raw []byte
	ct := resp.Header.Get("Content-Type")
	if strings.Contains(ct, "text/event-stream") {
		raw, err = readSSEResult(resp.Body)
	} else {
		raw, err = io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBody+1))
		if err == nil && len(raw) > maxUpstreamBody {
			return nil, fmt.Errorf("upstream response exceeds %d bytes", maxUpstreamBody)
		}
	}
	if err != nil {
		return nil, err
	}
	msg, err := jsonrpc.Parse(raw, jsonrpc.Limits{MaxBytes: maxUpstreamBody, MaxDepth: 64})
	if err != nil {
		return nil, fmt.Errorf("upstream invalid json-rpc response: %w", err)
	}
	wantID := jsonrpc.IntID(id)
	if msg.ID != wantID {
		return nil, fmt.Errorf("upstream response id mismatch: got %s, want %s", msg.ID, wantID)
	}
	switch msg.Kind {
	case jsonrpc.KindError:
		return nil, fmt.Errorf("upstream rpc %d: %s", msg.Error.Code, msg.Error.Message)
	case jsonrpc.KindResult:
		return json.RawMessage(msg.Result), nil
	default:
		return nil, fmt.Errorf("upstream response missing result or error (kind=%d)", msg.Kind)
	}
}

func (b *Broker) upstreamNotify(ctx context.Context, method string, params any) error {
	payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.UpstreamURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if b.cfg.BrokerToken != "" {
		req.Header.Set("Authorization", "Bearer "+b.cfg.BrokerToken)
	}
	b.upMu.Lock()
	sid := b.upSession
	loopbackHost := b.useLoopbackHost
	b.upMu.Unlock()
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	if loopbackHost {
		setLoopbackHost(req)
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("upstream redirect %d rejected", resp.StatusCode)
	}
	return nil
}

func setLoopbackHost(req *http.Request) {
	if port := req.URL.Port(); port != "" {
		req.Host = "127.0.0.1:" + port
	} else {
		req.Host = "127.0.0.1"
	}
}

// emailRecipientsExternal reports whether any recipient in to/cc/bcc is outside internalDomains.
func emailRecipientsExternal(args map[string]any, internalDomains []string) bool {
	for _, key := range []string{"to", "cc", "bcc"} {
		v, ok := args[key]
		if !ok {
			continue
		}
		var addrs []string
		switch tv := v.(type) {
		case string:
			for _, part := range strings.Split(tv, ",") {
				if p := strings.TrimSpace(part); p != "" {
					addrs = append(addrs, p)
				}
			}
		case []any:
			for _, item := range tv {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					addrs = append(addrs, strings.TrimSpace(s))
				}
			}
		}
		for _, addr := range addrs {
			at := strings.LastIndex(addr, "@")
			if at < 0 {
				return true
			}
			dom := strings.ToLower(strings.TrimSpace(addr[at+1:]))
			internal := false
			for _, idom := range internalDomains {
				idom = strings.ToLower(strings.TrimSpace(idom))
				if dom == idom || strings.HasSuffix(dom, "."+idom) {
					internal = true
					break
				}
			}
			if !internal {
				return true
			}
		}
	}
	return false
}

// filterInternalEmailExfilSignals drops external-egress exfiltration signals that only fired because
// detect.Request saw a URL inside an email body even though all to/cc/bcc recipients are internal.
func filterInternalEmailExfilSignals(sigs []core.Signal) []core.Signal {
	out := make([]core.Signal, 0, len(sigs))
	for _, s := range sigs {
		switch s.ID {
		case "exfil.external_sink", "exfil.untrusted_destination",
			"exfil.tainted_value", "exfil.tainted_copy", "exfil.tainted_paraphrase", "exfil.drip":
			continue
		default:
			out = append(out, s)
		}
	}
	return out
}

func upstreamIsError(raw json.RawMessage) bool {
	var m struct {
		IsError bool `json:"isError"`
	}
	return json.Unmarshal(raw, &m) == nil && m.IsError
}

func readSSEResult(r io.Reader) ([]byte, error) {
	sc := bufio.NewScanner(io.LimitReader(r, 8<<20))
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	var last []byte
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if after, ok := strings.CutPrefix(line, "data:"); ok {
			d := strings.TrimSpace(after)
			if d != "" {
				last = []byte(d)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(last) == 0 {
		return nil, errors.New("empty SSE stream from upstream")
	}
	return last, nil
}

func (b *Broker) toolNames() map[string]bool {
	b.upMu.Lock()
	raw := b.upTools
	b.upMu.Unlock()
	var list struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(raw, &list)
	out := make(map[string]bool, len(list.Tools))
	for _, t := range list.Tools {
		out[t.Name] = true
	}
	return out
}

func (b *Broker) writeAudit(rec audit.SandboxRecord) error {
	if b.cfg.Audit == nil {
		return nil
	}
	if _, err := b.cfg.Audit.Write(rec); err != nil {
		b.log.Error("sandbox audit write failed", "err", err.Error())
		return err
	}
	return nil
}

func (b *Broker) handlePostExecAuditFailure(w http.ResponseWriter, reqID json.RawMessage, effect core.Effect, runID, agent, tool, decision string, err error) {
	if effect == core.EffectRead {
		writeJSON(w, http.StatusServiceUnavailable, rpcErrorResp(reqID, -32603, "audit log unavailable"))
		return
	}
	b.log.Error("post-execution audit write failed; tool executed upstream without durable audit record",
		"run_id", runID, "agent", agent, "tool", tool, "decision", decision, "err", err.Error())
	writeJSON(w, http.StatusServiceUnavailable, rpcErrorResp(reqID, -32603, "audit log unavailable: tool action may have executed upstream but audit persistence failed"))
}

func addSentTainted(delta *core.SessionDelta, toolSpec *policy.ToolSpec, facts core.ToolFacts, taintedBytes int) {
	if delta.SentTainted == nil {
		delta.SentTainted = map[string]int{}
	}
	sinkClass := ""
	if toolSpec != nil && toolSpec.SinkClass != "" {
		sinkClass = toolSpec.SinkClass
	} else if facts.SinkClass != "" {
		sinkClass = facts.SinkClass
	} else {
		sinkClass = "external"
	}
	delta.SentTainted[sinkClass] += taintedBytes
}

func (b *Broker) redactArgs(args map[string]any) map[string]any {
	if len(args) == 0 {
		return nil
	}
	var redact func(path, text string) string
	if b.cfg.Detect != nil {
		redact = b.cfg.Detect.RedactKeyed
	}
	budget := maxAuditArgTotalBytes
	return redactMap(args, "$", 0, &budget, redact)
}

func redactMap(m map[string]any, path string, depth int, budget *int, redact func(path, text string) string) map[string]any {
	if len(m) == 0 {
		return nil
	}
	if depth >= maxAuditArgDepth {
		return map[string]any{"_truncated": "depth"}
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]any, min(len(keys), maxAuditArgKeys))
	for i, k := range keys {
		if i >= maxAuditArgKeys {
			out["_truncated"] = true
			break
		}
		childPath := path + "." + k
		out[k] = redactValue(m[k], childPath, depth+1, budget, redact)
	}
	return out
}

func redactValue(v any, path string, depth int, budget *int, redact func(path, text string) string) any {
	switch tv := v.(type) {
	case string:
		s := tv
		if redact != nil {
			s = redact(path, s)
		}
		s = truncateAuditRunes(strings.ToValidUTF8(s, "\uFFFD"), maxAuditArgStringRunes)
		return consumeAuditBudget(s, budget)
	case map[string]any:
		return redactMap(tv, path, depth, budget, redact)
	case []any:
		if depth >= maxAuditArgDepth {
			return "[truncated:depth]"
		}
		limit := min(len(tv), maxAuditArgItems)
		out := make([]any, 0, limit+1)
		for i := range limit {
			out = append(out, redactValue(tv[i], fmt.Sprintf("%s[%d]", path, i), depth+1, budget, redact))
		}
		if len(tv) > maxAuditArgItems {
			out = append(out, "[truncated]")
		}
		return out
	case float64:
		s := strconv.FormatFloat(tv, 'f', -1, 64)
		if redact != nil {
			if masked := redact(path, s); masked != s {
				return consumeAuditBudget(truncateAuditRunes(masked, maxAuditArgStringRunes), budget)
			}
		}
		return tv
	case json.Number:
		s := tv.String()
		if redact != nil {
			if masked := redact(path, s); masked != s {
				return consumeAuditBudget(truncateAuditRunes(masked, maxAuditArgStringRunes), budget)
			}
		}
		return tv
	case bool, nil:
		return tv
	default:
		s := fmt.Sprint(tv)
		if redact != nil {
			s = redact(path, s)
		}
		s = truncateAuditRunes(strings.ToValidUTF8(s, "\uFFFD"), maxAuditArgStringRunes)
		return consumeAuditBudget(s, budget)
	}
}

func consumeAuditBudget(s string, budget *int) string {
	if *budget <= 0 {
		return "[truncated]"
	}
	if len(s) > *budget {
		s = truncateAuditBytes(s, *budget) + "…"
		*budget = 0
		return s
	}
	*budget -= len(s)
	return s
}

func truncateAuditRunes(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	n := 0
	for pos := range s {
		if n == maxRunes {
			return s[:pos] + "…"
		}
		n++
	}
	return s
}

func truncateAuditBytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	lastValid := 0
	for pos := range s {
		if pos > maxBytes {
			break
		}
		lastValid = pos
	}
	return s[:lastValid]
}

func withheldPlaceholder(text string, upRaw json.RawMessage) json.RawMessage {
	raw, _ := json.Marshal(map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": upstreamIsError(upRaw),
	})
	return raw
}

func withheldInjectionPlaceholder(upRaw json.RawMessage) json.RawMessage {
	return withheldPlaceholder("[output withheld by broker: prompt injection detected]", upRaw)
}

func applyResponseAction(
	upRaw json.RawMessage,
	rv core.Verdict,
	respDet detect.ResponseResult,
	quarCut float64,
	purifyFn func(string, string) (string, bool),
	decision, reason string,
) (json.RawMessage, string, string) {
	if rv.Action == core.ActionWithhold {
		// ActionWithhold is a full withhold: never downgrade it to partial sanitization.
		if decision == "ALLOW" {
			decision = "MONITOR"
		}
		return withheldInjectionPlaceholder(upRaw), decision, "suspicious content withheld from tool output"
	}
	if decision == "ALLOW" {
		decision = "MONITOR"
		reason = "suspicious span purified from tool output"
	}
	// Prefer sentence-level purification so legitimate tool output survives for live LLM agents while
	// injected instructions are stripped; fall back to full withhold when purification cannot isolate
	// or would leave the payload unchanged.
	sanVerdict := rv
	if len(sanVerdict.QuarantinePaths) == 0 {
		for _, l := range respDet.Leaves {
			if l.Tripwire || l.Score >= quarCut {
				sanVerdict.QuarantinePaths = append(sanVerdict.QuarantinePaths, l.Path)
			}
		}
	}
	sanVerdict.Action = core.ActionSanitize
	var san jsontext.Value
	var serr error
	if len(sanVerdict.QuarantinePaths) > 0 || len(respDet.SecretValues) > 0 {
		san, serr = detect.Sanitize(jsontext.Value(upRaw), sanVerdict, respDet.SecretValues, purifyFn)
	}
	if serr == nil && len(san) > 0 {
		return json.RawMessage(san), decision, reason
	}
	if rv.Action == core.ActionSanitize {
		return withheldInjectionPlaceholder(upRaw), decision, "suspicious content withheld from tool output"
	}
	return upRaw, decision, reason
}

func jsonEqual(a, b []byte) bool {
	if bytes.Equal(bytes.TrimSpace(a), bytes.TrimSpace(b)) {
		return true
	}
	var ca, cb bytes.Buffer
	if json.Compact(&ca, a) == nil && json.Compact(&cb, b) == nil {
		return bytes.Equal(ca.Bytes(), cb.Bytes())
	}
	return false
}

func rpcIDRaw(id jsonrpc.ID) json.RawMessage {
	if id.IsNumber() {
		return json.RawMessage(strings.TrimPrefix(id.String(), "n:"))
	}
	b, _ := json.Marshal(strings.TrimPrefix(id.String(), "s:"))
	return json.RawMessage(b)
}

// LoadOrCreateAuditKey loads a persistent Ed25519 private key from keyPath (supporting PKCS8 PEM or raw
// 64-byte base64) after validating file permissions via config.CheckKeyModes, or generates and atomically
// writes a new PKCS8 PEM key with mode 0600 if keyPath does not yet exist.
func LoadOrCreateAuditKey(keyPath string) (ed25519.PrivateKey, error) {
	keyPath = strings.TrimSpace(keyPath)
	if keyPath == "" {
		return nil, errors.New("sandbox audit key path is empty")
	}
	_, err := os.Stat(keyPath)
	if err == nil {
		if err := config.CheckKeyModes([]config.KeyFile{{
			Setting: "SENTINEL_AUDIT_KEY_PATH",
			Path:    keyPath,
			Secret:  true,
		}}); err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(keyPath) // #nosec G304 -- operator-configured audit signing key path
		if err != nil {
			return nil, fmt.Errorf("read sentinel audit key %s: %w", keyPath, err)
		}
		return parseEd25519PrivateKey(raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat sentinel audit key %s: %w", keyPath, err)
	}

	dir := filepath.Dir(keyPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create sentinel audit key dir: %w", err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate sentinel audit key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal sentinel audit key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	tmp, err := os.CreateTemp(dir, ".sentinel-audit-key-*")
	if err != nil {
		return nil, fmt.Errorf("create temp sentinel audit key: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("chmod sentinel audit key: %w", err)
	}
	if _, err := tmp.Write(pemBytes); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("write sentinel audit key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("sync sentinel audit key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("close sentinel audit key: %w", err)
	}
	if err := os.Rename(tmpName, keyPath); err != nil {
		return nil, fmt.Errorf("install sentinel audit key %s: %w", keyPath, err)
	}
	cleanup = false
	return priv, nil
}

func parseEd25519PrivateKey(raw []byte) (ed25519.PrivateKey, error) {
	if blk, _ := pem.Decode(raw); blk != nil {
		parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS8 sentinel audit key: %w", err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("sentinel audit key is %T, want ed25519.PrivateKey", parsed)
		}
		return priv, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed != "" {
		decoded, err := base64.StdEncoding.DecodeString(trimmed)
		if err == nil && len(decoded) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(decoded), nil
		}
	}
	return nil, errors.New("parse sentinel audit key: expected PKCS8 PEM or 64-byte base64 Ed25519 private key")
}

// VerifyPolicySHA256 verifies that the file at policyPath matches the expected hex SHA-256 digest
// (accepting an optional "sha256:" prefix).
func VerifyPolicySHA256(policyPath, expected string) error {
	want := strings.ToLower(strings.TrimSpace(expected))
	want = strings.TrimPrefix(want, "sha256:")
	wantBytes, err := hex.DecodeString(want)
	if err != nil || len(wantBytes) != sha256.Size {
		return fmt.Errorf("invalid SENTINEL_POLICY_SHA256 %q: must be 64 hex characters", expected)
	}
	raw, err := os.ReadFile(policyPath) // #nosec G304 -- operator-configured policy path
	if err != nil {
		return fmt.Errorf("read sentinel policy %s: %w", policyPath, err)
	}
	sum := sha256.Sum256(raw)
	if subtle.ConstantTimeCompare(sum[:], wantBytes) != 1 {
		return fmt.Errorf("sentinel policy %s SHA-256 mismatch: got %x, want %s", policyPath, sum, want)
	}
	return nil
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func rpcResultResp(id json.RawMessage, result any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
}

func rpcErrorResp(id json.RawMessage, code int, msg string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}}
}

func callToolResult(text, decision, reason string, isError bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isError,
		"_meta": map[string]any{
			decisionMetaKey: decision,
			reasonMetaKey:   reason,
		},
	}
}

func attachDecisionMeta(raw json.RawMessage, decision, reason string) map[string]any {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return callToolResult(string(raw), decision, reason, false)
	}
	meta, _ := m["_meta"].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
	}
	meta[decisionMetaKey] = decision
	meta[reasonMetaKey] = reason
	m["_meta"] = meta
	return m
}

func mapOutcome(o core.Outcome) string {
	switch o {
	case core.Block:
		return "BLOCK"
	case core.StepUpValidation:
		return "STEP_UP"
	case core.AllowWithMonitoring:
		return "MONITOR"
	default:
		return "ALLOW"
	}
}

func summarizeReason(v core.Verdict, tool string) string {
	if v.Operator.Summary != "" {
		return v.Operator.Summary
	}
	if v.Agent.Reason != "" {
		return v.Agent.Reason
	}
	return fmt.Sprintf("%s on %s", mapOutcome(v.Outcome), tool)
}

func ruleIDs(refs []core.RuleRef) []string {
	if len(refs) == 0 {
		return nil
	}
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		if r.ID != "" {
			out = append(out, r.ID)
		}
	}
	return out
}

func signalIDs(sigs []core.Signal) []string {
	if len(sigs) == 0 {
		return nil
	}
	out := make([]string, 0, len(sigs))
	for _, s := range sigs {
		out = append(out, string(s.ID))
	}
	return out
}

func mergeDelta(a, b core.SessionDelta) core.SessionDelta {
	out := a
	out.MarkUntrusted = out.MarkUntrusted || b.MarkUntrusted
	out.CleanCall = out.CleanCall && b.CleanCall
	out.TrustAlpha += b.TrustAlpha
	out.TrustBeta += b.TrustBeta
	out.StepUp = out.StepUp || b.StepUp
	out.AddTaint = append(out.AddTaint, b.AddTaint...)
	out.FlagDests = append(out.FlagDests, b.FlagDests...)
	if b.Provenance != nil {
		out.Provenance = b.Provenance
	}
	if len(b.SentTainted) > 0 {
		if out.SentTainted == nil {
			out.SentTainted = map[string]int{}
		}
		for k, v := range b.SentTainted {
			out.SentTainted[k] += v
		}
	}
	return out
}

func bearerToken(h string) string {
	h = strings.TrimSpace(h)
	if len(h) >= 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func boolPtr(v bool) *bool { return &v }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

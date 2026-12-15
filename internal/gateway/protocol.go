package gateway

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"strings"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
)

// identify verifies the token (PROXY D7, stage 2). On failure it replies and returns false.
func (g *Gateway) identify(ctx context.Context, rc *reqCtx, out Responder) bool {
	p, err := g.d.Auth.Verify(ctx, rc.in.Token, g.d.Now())
	if err == nil && strings.HasPrefix(p.AgentID, "_broker_") {
		err = errors.New("reserved internal identity")
	}
	if err != nil {
		reason := strings.TrimPrefix(err.Error(), ErrIdentity.Error()+": ")
		_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "identity_rejected", MCPMethod: rc.msg.Method,
			Verdict: &core.Verdict{Outcome: core.Block, Operator: core.OperatorExplanation{Summary: "identity rejected: " + reason}}})
		e := jsonrpc.NewError(jsonrpc.CodeIdentityRejected, "identity rejected")
		_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, e), 401, map[string]string{"WWW-Authenticate": `Bearer error="invalid_token"`})
		return false
	}
	rc.principal = p
	return true
}

// streamKey identifies where a stateful session lives: the HTTP Mcp-Session-Id, or the stdio stream.
func streamKey(in Inbound) string {
	if in.SessionID != "" {
		return "http:" + in.SessionID
	}
	if in.Stream != "" {
		return "stdio:" + in.Stream
	}
	return ""
}

// protocol resolves the era, binds the session to the principal and checks header↔body consistency
// (PROXY D4, D6, stage 3). Reserved _meta keys are stripped from params first (D2).
func (g *Gateway) protocol(ctx context.Context, rc *reqCtx, out Responder) bool {
	if rc.msg.Params != nil {
		clean, _, err := jsonrpc.StripReservedMeta(rc.msg.Params, jsonrpc.ReservedMetaPrefix)
		if err != nil {
			return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidParams, "malformed params", 400)
		}
		rc.msg.Params = clean
	}
	meta, err := mcp.ReadMeta(rc.msg.Params)
	if err != nil {
		return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidParams, "malformed _meta", 400)
	}
	if hasTaskParam(rc.msg.Params) {
		// The broker strips the tasks capability both ways, so no client may ask for a task (PROXY D5,
		// THREAT_MODEL TM-28): a params.task is refused here and never reaches an upstream that was told the
		// client has no tasks.
		_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "task_param_rejected"})
		return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidParams, "the tasks extension is not supported", 400)
	}
	key := streamKey(rc.in)
	switch {
	case rc.msg.Method == "initialize":
		if err := checkSessionID(rc.in.SessionID); err != nil {
			return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidParams, err.Error(), 400)
		}
		if _, ok := g.lookupSession(key); ok {
			// A second initialize that carries a live session ID is not a new handshake (PROXY D15).
			return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidRequest, "session is already initialized", 400)
		}
		v, err := initializeVersion(rc.msg.Params)
		if err != nil {
			return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidParams, err.Error(), 400)
		}
		era, err := mcp.EraOf(v)
		if err != nil || era.Stateless {
			return g.protocolError(ctx, rc, out, jsonrpc.CodeUnsupportedProto, "unsupported protocol version", 400)
		}
		rc.era = era
	case key != "":
		si, ok := g.lookupSession(key)
		if !ok {
			if rc.in.SessionID != "" {
				return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidRequest, "unknown session", 404)
			}
			// stdio without a prior initialize: only the stateless era is possible.
			return g.stateless(ctx, rc, out, meta)
		}
		if si.principal.AgentID != rc.principal.AgentID {
			_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "session_principal_mismatch"})
			return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidRequest, "session belongs to another agent", 403)
		}
		rc.era, rc.session = si.era, si
		if rc.principal.Scope.Key == "" {
			rc.principal.Scope.Key = key
		}
	default:
		return g.stateless(ctx, rc, out, meta)
	}
	if rc.in.HTTP {
		if err := mcp.CheckStandardHeaders(rc.in.Header, rc.era, rc.msg, meta); err != nil {
			return g.protocolError(ctx, rc, out, jsonrpc.CodeHeaderMismatch, "header does not match body", 400)
		}
	}
	return true
}

func (g *Gateway) stateless(ctx context.Context, rc *reqCtx, out Responder, meta mcp.RequestMeta) bool {
	if err := meta.RequireStateless(); err != nil {
		return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidParams, "missing _meta protocolVersion or clientCapabilities", 400)
	}
	era, err := mcp.EraOf(meta.ProtocolVersion)
	if err != nil || !era.Stateless {
		return g.protocolError(ctx, rc, out, jsonrpc.CodeUnsupportedProto, "unsupported protocol version", 400)
	}
	rc.era = era
	if rc.in.HTTP {
		if err := mcp.CheckStandardHeaders(rc.in.Header, rc.era, rc.msg, meta); err != nil {
			return g.protocolError(ctx, rc, out, jsonrpc.CodeHeaderMismatch, "header does not match body", 400)
		}
	}
	return true
}

func (g *Gateway) protocolError(ctx context.Context, rc *reqCtx, out Responder, code int, msg string, status int) bool {
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "protocol_error", MCPMethod: rc.msg.Method,
		Verdict: &core.Verdict{Outcome: core.Block, Operator: core.OperatorExplanation{Summary: msg}}})
	if !rc.in.HTTP {
		status = 200
	}
	_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(code, msg)), status, nil)
	return false
}

// busyError refuses a request that hit a capacity cap (-33004) with the retryable marker and Retry-After, so a
// conforming client retries instead of treating the cap as a refusal of the call (PROXY D15, THREAT_MODEL TM-31).
func (g *Gateway) busyError(ctx context.Context, rc *reqCtx, out Responder, msg string) bool {
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "capacity_refused", MCPMethod: rc.msg.Method,
		Verdict: &core.Verdict{Outcome: core.Block, Operator: core.OperatorExplanation{Summary: msg}}})
	status := 200
	headers := map[string]string(nil)
	if rc.in.HTTP {
		status = 429
		headers = map[string]string{"Retry-After": "1"}
	}
	_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.RetryableError(jsonrpc.CodeServerBusy, msg, time.Second)), status, headers)
	return false
}

// hasTaskParam reports whether params carries a `task` member (the MCP tasks extension, PROXY D5). The broker
// never offers tasks, so a request with one is a bypass attempt, not something to relay.
func hasTaskParam(params jsontext.Value) bool {
	if len(params) == 0 || params.Kind() != '{' {
		return false
	}
	var p map[string]jsontext.Value
	if unmarshal(params, &p) != nil {
		return false
	}
	v, ok := p["task"]
	return ok && string(v) != "null"
}

func (g *Gateway) lookupSession(key string) (*sessionInfo, bool) {
	return g.sessions.get(key)
}

var errNoVersion = errors.New("initialize params need a protocolVersion string")

// errBadSessionID is returned for an Mcp-Session-Id that is not visible ASCII or is longer than the cap.
var errBadSessionID = errors.New("Mcp-Session-Id must be visible ASCII of at most 256 bytes")

// checkSessionID bounds a client-supplied Mcp-Session-Id (PROXY D15): visible ASCII only, at most 256 bytes.
func checkSessionID(id string) error {
	if id == "" {
		return nil
	}
	if len(id) > 256 {
		return errBadSessionID
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; c < 0x21 || c > 0x7e {
			return errBadSessionID
		}
	}
	return nil
}

func initializeVersion(params []byte) (string, error) {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := unmarshal(params, &p); err != nil || p.ProtocolVersion == "" {
		return "", errNoVersion
	}
	return p.ProtocolVersion, nil
}

// clientRequestKey scopes a client request id to its stream/session and verified principal, so one principal can
// never cancel another principal's in-flight request (ARC-05).
func clientRequestKey(in Inbound, agentID, id string) string {
	return streamKey(in) + "|" + agentID + "|" + id
}

// notification handles client notifications (PROXY D5, D6). Notifications are authenticated and bound to the
// verified principal before they act on a session or cancel an in-flight request (ARC-05).
func (g *Gateway) notification(ctx context.Context, rc *reqCtx, out Responder) {
	if !g.identify(ctx, rc, out) {
		return
	}
	key := streamKey(rc.in)
	reject := func() {
		_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "notification_rejected",
			Verdict: &core.Verdict{Outcome: core.Block, Operator: core.OperatorExplanation{Summary: "notification is not bound to this principal"}}})
		_ = out.Reply(nil, 403, nil)
	}
	switch rc.msg.Method {
	case "notifications/cancelled":
		if key != "" {
			si, ok := g.lookupSession(key)
			if !ok || si.principal.AgentID != rc.principal.AgentID {
				reject()
				return
			}
		}
		g.cancel(rc)
		_ = out.Reply(nil, 202, nil)
	case "notifications/initialized":
		si, ok := g.lookupSession(key)
		if key == "" || !ok || si.principal.AgentID != rc.principal.AgentID {
			reject()
			return
		}
		release, ok := g.limits.acquire(si.principal.AgentID)
		if !ok {
			_ = out.Reply(nil, 429, map[string]string{"Retry-After": "1"})
			return
		}
		defer release()
		nctx, cancel := context.WithTimeout(ctx, g.d.CallTimeout)
		defer cancel()
		// notifications/initialized carries no business parameters; drop caller-supplied params so it
		// cannot act as an unscanned cross-route data channel.
		cleanNotify := withParams(rc.msg, nil)
		_ = g.d.Upstream.Notify(nctx, si.principal, si.era, si.upstream, cleanNotify)
		_ = out.Reply(nil, 202, nil)
	default:
		_ = out.Reply(nil, 400, nil)
	}
}

// cancel maps a client cancellation to the upstream request (PROXY D6).
func (g *Gateway) cancel(rc *reqCtx) {
	var p struct {
		RequestID any `json:"requestId"`
	}
	if err := unmarshal(rc.msg.Params, &p); err != nil {
		return
	}
	key := clientRequestKey(rc.in, rc.principal.AgentID, anyID(p.RequestID))
	if up, ok := g.byClient.Load(key); ok {
		if c, ok := g.inflight.Load(up); ok {
			c.(func())()
		}
	}
}

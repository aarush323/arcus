package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strconv"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect/fields"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
)

func unmarshal(b []byte, v any) error {
	if len(b) == 0 {
		return fmt.Errorf("empty")
	}
	return json.Unmarshal(b, v, json.RejectUnknownMembers(false))
}

func marshal(v any) jsontext.Value {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return jsontext.Value(`null`)
	}
	return b
}

// anyID renders a JSON-RPC id decoded as any into the ID.String() form.
func anyID(v any) string {
	switch x := v.(type) {
	case string:
		return jsonrpc.StringID(x).String()
	case float64:
		return jsonrpc.IntID(int64(x)).String()
	}
	return ""
}

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// argsShape describes arguments without their values (AUDIT D1): leaf path -> "<kind:len=N>".
func argsShape(args jsontext.Value) map[string]string {
	ex, err := fields.Extract(args, fields.Options{})
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, l := range ex.Leaves {
		kind := "string"
		switch l.Kind {
		case fields.Number:
			kind = "number"
		case fields.Bool:
			kind = "bool"
		case fields.AnomalousKey:
			continue
		}
		out[l.Path] = "<" + kind + ":len=" + strconv.Itoa(len(l.Text)) + ">"
	}
	return out
}

// withParams returns a copy of m with new params.
func withParams(m *jsonrpc.Message, p jsontext.Value) *jsonrpc.Message {
	c := *m
	c.Params = p
	return &c
}

// rewriteMeta applies fn to params._meta (created if absent) and returns new params.
func rewriteMeta(params jsontext.Value, fn func(meta map[string]jsontext.Value)) jsontext.Value {
	var p map[string]jsontext.Value
	if params == nil || unmarshal(params, &p) != nil {
		p = map[string]jsontext.Value{}
	}
	meta := map[string]jsontext.Value{}
	if raw, ok := p["_meta"]; ok {
		_ = unmarshal(raw, &meta)
	}
	fn(meta)
	if len(meta) > 0 {
		p["_meta"] = marshal(meta)
	} else {
		delete(p, "_meta")
	}
	return marshal(p)
}

// stripClientCaps removes forbidden capabilities from a request's 2026 _meta clientCapabilities (PROXY D5).
func stripClientCaps(params jsontext.Value) jsontext.Value {
	return rewriteMeta(params, func(meta map[string]jsontext.Value) {
		if caps, ok := meta[mcp.MetaClientCapabilities]; ok {
			if c, err := mcp.StripCapabilities(caps); err == nil {
				meta[mcp.MetaClientCapabilities] = c
			}
		}
	})
}

// upstreamHeaders synthesises the standard MCP headers for a forwarded request (PROXY D3).
func upstreamHeaders(era core.Era, m *jsonrpc.Message) mcp.Header {
	h := mcp.Header{mcp.HeaderMethod: m.Method}
	if mcp.HasVersionHeader(era) {
		h[mcp.HeaderProtocolVersion] = era.Version
	}
	if name, needed, err := mcp.NameOf(m.Method, m.Params); needed && err == nil {
		h[mcp.HeaderName] = mcp.EncodeHeaderValue(name)
	}
	return h
}

// forward sends a request upstream with a broker-unique ID, tracks it for cancellation, and returns the final
// response with the client's original ID restored (PROXY D6).
func (g *Gateway) forward(ctx context.Context, rc *reqCtx, m *jsonrpc.Message, onNotify func(*jsonrpc.Message) error) (UpstreamResponse, error) {
	up := g.nextID()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	upKey := up.String()
	clientKey := clientRequestKey(rc.in, rc.principal.AgentID, rc.msg.ID.String())
	g.inflight.Store(upKey, func() { cancel() })
	g.byClient.Store(clientKey, upKey)
	defer g.inflight.Delete(upKey)
	defer g.byClient.Delete(clientKey)

	fwd := *m
	fwd.ID = up
	session := ""
	if rc.session != nil {
		session = rc.session.upstream
	}
	tp := traceParent(ctx)
	fwd.Params = g.withMetaTraceParent(fwd.Params, tp)
	if rc.opID != "" {
		fwd.Params = withMetaOperationID(fwd.Params, rc.opID)
	}
	resp, err := g.d.Upstream.Send(ctx, UpstreamRequest{Principal: rc.principal, Era: rc.era, Session: session, Msg: &fwd, Header: upstreamHeaders(rc.era, &fwd),
		TraceParent: tp, OperationID: rc.opID}, onNotify)
	if err != nil {
		return resp, err
	}
	if resp.Msg == nil || resp.Msg.ID != up {
		_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "unsolicited_upstream_response"})
		return resp, ErrUpstreamProtocol
	}
	resp.Msg.ID = rc.msg.ID
	return resp, nil
}

// responseChannel is the channel the response thresholds are looked up by: the tool's source_type, or "other".
func responseChannel(src core.Channel) core.Channel {
	if src == "" {
		return core.ChannelOther
	}
	return src
}

const metaOperationID = jsonrpc.ReservedMetaPrefix + "operation_id"

// withMetaOperationID injects params._meta["io.zerotrust/operation_id"] for non-read calls.
func withMetaOperationID(params jsontext.Value, opID string) jsontext.Value {
	if opID == "" {
		return params
	}
	return rewriteMeta(params, func(meta map[string]jsontext.Value) {
		meta[metaOperationID] = marshal(opID)
	})
}

// sanitizeUpstreamError strips raw upstream error messages and error.data before replying to agents
// so internal stack traces, secrets, or uninspected prompt-injection text cannot leak through JSON-RPC errors (ARC-12).
func sanitizeUpstreamError(id jsonrpc.ID, orig *jsonrpc.Error) *jsonrpc.Message {
	code := jsonrpc.CodeInternalError
	if orig != nil && orig.Code != 0 {
		code = orig.Code
	}
	return jsonrpc.ErrorResponse(id, jsonrpc.NewError(code, "upstream tool returned an error"))
}

// refusal builds the PROXY D9 tools/call refusal: an isError result the model can read and a program can parse.
func refusal(era core.Era, v core.Verdict, decisionID string) jsontext.Value {
	body := marshal(map[string]string{
		"status": "blocked", "verdict": v.Outcome.String(), "code": v.Agent.Code,
		"reason": v.Agent.Reason, "hint": v.Agent.Hint, "audit_id": decisionID,
	})
	if v.Outcome == core.StepUpValidation {
		body = marshal(map[string]string{
			"status": "approval_required", "verdict": v.Outcome.String(), "code": v.Agent.Code,
			"reason": v.Agent.Reason, "hint": v.Agent.Hint, "audit_id": decisionID,
		})
	}
	res := map[string]any{
		"content": []any{map[string]any{"type": "text", "text": string(body)}},
		"isError": true,
		"_meta":   map[string]any{jsonrpc.ReservedMetaPrefix + "verdict": verdictMeta(v, decisionID)},
	}
	if era.Stateless {
		res["resultType"] = "complete"
	}
	return marshal(res)
}

// outcomeUnknown builds a post-dispatch MCP isError response for a non-read call whose final execution outcome
// could not be confirmed (e.g. upstream timeout/error or completion audit failure).
func outcomeUnknown(era core.Era, code, reason, decisionID, opID string, v core.Verdict) jsontext.Value {
	body := marshal(map[string]any{
		"status":       "outcome_unknown",
		"outcome":      "unknown",
		"code":         code,
		"reason":       reason,
		"hint":         "Do not retry blindly; the action may have already executed. Reconcile using decision_id/operation_id.",
		"decision_id":  decisionID,
		"operation_id": opID,
		"do_not_retry": true,
	})
	vm := verdictMeta(v, decisionID)
	vm["outcome"] = "unknown"
	vm["operation_id"] = opID
	res := map[string]any{
		"content": []any{map[string]any{"type": "text", "text": string(body)}},
		"isError": true,
		"_meta":   map[string]any{jsonrpc.ReservedMetaPrefix + "verdict": vm},
	}
	if era.Stateless {
		res["resultType"] = "complete"
	}
	return marshal(res)
}

// executedWithheld builds a post-execution MCP isError response for a non-read call that already executed
// upstream, but whose response output was withheld by the security broker.
func executedWithheld(era core.Era, v core.Verdict, decisionID, opID string) jsontext.Value {
	body := marshal(map[string]any{
		"status":       "executed_output_withheld",
		"outcome":      "executed_withheld",
		"code":         v.Agent.Code,
		"reason":       v.Agent.Reason,
		"hint":         "The action already executed upstream, but its output was withheld. Do not retry the write.",
		"decision_id":  decisionID,
		"operation_id": opID,
		"do_not_retry": true,
	})
	vm := verdictMeta(v, decisionID)
	vm["outcome"] = "executed_withheld"
	vm["operation_id"] = opID
	res := map[string]any{
		"content": []any{map[string]any{"type": "text", "text": string(body)}},
		"isError": true,
		"_meta":   map[string]any{jsonrpc.ReservedMetaPrefix + "verdict": vm},
	}
	if era.Stateless {
		res["resultType"] = "complete"
	}
	return marshal(res)
}

func verdictMeta(v core.Verdict, decisionID string) map[string]any {
	var sigs, rules []string
	for _, c := range v.Contributions {
		sigs = append(sigs, string(c.Signal))
	}
	for _, r := range v.Rules {
		rules = append(rules, r.ID)
	}
	return map[string]any{"decision": v.Outcome.String(), "decision_id": decisionID, "signals": sigs, "policy_rules": rules,
		"remediation": v.Operator.Remediation}
}

// audit fills the common fields and appends a record; it never uses a cancellable context (PROXY D13).
func (g *Gateway) audit(ctx context.Context, rc *reqCtx, in core.AuditInput) error {
	in.DecisionID = rc.decision
	in.TraceID, in.SpanID = rc.traceID, rc.spanID
	in.At = g.d.Now()
	in.Principal = rc.principal
	if g.d.MultiMCP && g.d.UpstreamLabel != "" {
		if in.Server == "" {
			in.Server = g.d.UpstreamLabel
		}
		if in.Tool != nil && in.Tool.Server == "" {
			in.Tool.Server = g.d.UpstreamLabel
		}
	}
	if in.MCPMethod == "" && rc.msg != nil {
		in.MCPMethod = rc.msg.Method
	}
	if rc.snap != nil {
		in.PolicyVersion, in.PolicyDigest = rc.snap.BundleVersion, rc.snap.BundleDigest
	}
	in.ArtefactDigests = g.d.Artefacts
	in.LatencyUS = since(g.d.Now(), rc.start)
	in.Stages = rc.stages
	if in.Verdict != nil && len(in.Signals) == 0 {
		in.Signals = nil
	}
	if g.d.Audit == nil {
		g.observe(rc, in, g.d.Now().Sub(rc.start))
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditBudget)
	defer cancel()
	_, sp := g.stage(ctx, rc, "audit")
	t0 := g.d.Now()
	receipt, err := g.d.Audit.Append(ctx, in)
	end := g.d.Now()
	g.d.Metrics.Stage("audit", end.Sub(t0))
	if err != nil {
		g.d.Log.Error("audit append failed", "err", err.Error())
		g.d.Metrics.AuditAppendFailed()
	}
	if rc.traced {
		sp.SetAttributes(attribute.String(attrAuditKind, string(in.Kind)))
		if err != nil {
			sp.SetStatus(codes.Error, "audit append failed")
		} else {
			sp.SetAttributes(attribute.Int64(attrAuditSeq, receipt.Seq))
			rc.span.SetAttributes(attribute.Int64(attrAuditSeq, receipt.Seq))
		}
	}
	sp.End()
	g.observe(rc, in, end.Sub(rc.start))
	return err
}

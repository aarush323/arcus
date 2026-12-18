package gateway

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
	"github.com/aarush323/zscalerthon/internal/policy"
)

const (
	auditBudget      = time.Second
	upstreamReserve  = 1500 * time.Millisecond
	approverMax      = 20 * time.Second
	approverReserve  = 5 * time.Second
	responseScanBudg = time.Second
)

// responseScanBudget derives the response scan timeout from the detector's classifier budget so
// raising ZT_CLASSIFIER_BUDGET above 700ms does not cause the outer scan context to expire early.
func (g *Gateway) responseScanBudget() time.Duration {
	var clf time.Duration
	if g.d.Detect != nil {
		clf = g.d.Detect.ClassifierBudget()
	}
	return max(responseScanBudg, clf+300*time.Millisecond)
}

// upstreamReserveDuration reserves enough time after upstream returns for response scanning and
// durable completion auditing, scaled consistently with responseScanBudget().
func (g *Gateway) upstreamReserveDuration() time.Duration {
	return max(upstreamReserve, g.responseScanBudget()+500*time.Millisecond)
}

type callParams struct {
	Name      string         `json:"name"`
	Arguments jsontext.Value `json:"arguments"`
}

// call is the state of one tools/call through the pipeline.
type call struct {
	rc               *reqCtx
	p                callParams
	pin              *PinnedTool // the pinned definition the call is checked against (nil when the name is not pinned)
	tool             *policy.ToolSpec
	allow            *policy.CompiledAllowTool
	facts            core.ToolFacts
	dctx             detect.Context
	req              detect.RequestResult
	verdict          core.Verdict
	signals          []core.Signal
	stepUp           *core.StepUpRecord
	resolvedFailMode policy.FailMode // resolved POLICY §4.3 fail mode for ML failures on this call
	failMode         string          // ML fail mode recorded in the audit record when an ML step failed (TM-07 P4)
	quarSHA          string          // SHA-256 of the quarantined original, filled when the result is quarantined (TM-36 P1)
	opID             string          // broker-generated idempotency key for non-read calls (ARC-16)
	// refusedPayload, when set, is the request content that caused a refusal other than the tool arguments (an MRTR
	// inputResponses answer, TM-15). The audit record hashes it instead of the arguments, so the evidence names the
	// bytes that were refused.
	refusedPayload jsontext.Value
	out            Responder    // where request-scoped notifications go
	notify         *notifyState // upstream-message state of this call (TM-10, TM-29)
}

// toolsCall runs PROXY D8 stages 4–11 for one tools/call.
func (g *Gateway) toolsCall(ctx context.Context, rc *reqCtx, out Responder) {
	c := &call{rc: rc}
	if err := unmarshal(rc.msg.Params, &c.p); err != nil || c.p.Name == "" {
		g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidParams, "tools/call needs a tool name", 400)
		return
	}
	if c.p.Arguments == nil {
		c.p.Arguments = jsontext.Value(`{}`)
	}
	if c.p.Arguments.Kind() != '{' {
		g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidParams, "arguments must be an object", 400)
		return
	}
	if rc.agent == nil {
		g.unknownAgent(ctx, rc, out)
		return
	}
	// A signed policy that binds definitions to approved hashes is reloaded without a restart: re-check the pins
	// on every call, and pin the whole list before the first call when the registry is still empty (PROXY D10).
	_ = g.reapprove(ctx, rc)
	if !g.ensurePins(ctx, rc) {
		g.busyError(ctx, rc, out, "tool discovery timed out; retry shortly")
		return
	}
	sv := g.sessionView(g.securityScope(rc.principal))
	c.pin, _ = g.pins.Tool(c.p.Name)
	c.tool, _ = rc.snap.Tool(c.p.Name)
	rc.toolLabel = unknownLabel
	if c.tool != nil { // only catalogued names reach metrics and traces: the requested name is caller-controlled
		rc.toolLabel = c.p.Name
	}
	c.allow = rc.agent.AllowTools[c.p.Name]
	c.dctx = detect.Context{Snap: rc.snap, Agent: rc.agent, Tool: c.tool, ToolNames: g.pins.Names(), Session: sv, Now: g.d.Now(), AgentID: rc.principal.AgentID}

	// Stage 4: Mcp-Param-* headers must agree with the body and the pinned x-mcp-header annotations (PROXY D8,
	// THREAT_MODEL TM-27).
	if !g.enforceParamHeaders(ctx, rc, out) {
		return
	}
	if !g.decideRequest(ctx, c, sv) {
		g.finishRefused(ctx, c, out)
		return
	}
	// The client's answer to an upstream MRTR request is request data and is scanned like the tool's arguments
	// (PROXY D5b, THREAT_MODEL TM-15). It runs after the policy has resolved the call's facts, so the refusal is
	// audited with the real effect and class.
	if !g.guardInputResponses(ctx, c, out) {
		return
	}
	g.forwardCall(ctx, c, out, sv)
}

// rewriteProgressTokens gives the upstream a broker-unique `_meta.progressToken` and keeps the client's (PROXY D6,
// THREAT_MODEL TM-24 P1). The mapping is per request, so one call cannot spoof another's progress.
func (g *Gateway) rewriteProgressTokens(rc *reqCtx, m *jsonrpc.Message) *jsonrpc.Message {
	if m.Params == nil {
		return m
	}
	p := g.rewriteProgressToken(rc, m.Params)
	if p == nil || string(p) == string(m.Params) {
		return m
	}
	return withParams(m, p)
}

// decideRequest runs integrity, detectors, policy and the decision engine; false means the call is refused.
func (g *Gateway) decideRequest(ctx context.Context, c *call, sv core.SessionView) bool {
	rc := c.rc
	// Stage 4: the tool must be pinned, and the pinned definition must be one the policy approves. The decision is
	// taken against the captured snapshot, so a signed bundle that names the new hash clears the block without a
	// restart (PROXY D10, THREAT_MODEL TM-08, TM-09, TM-25).
	if id, why := g.pinSignal(c.pin, rc.snap); id != "" {
		rule := "pins"
		if c.pin != nil && c.pin.Hash != "" {
			rule = "pins/" + c.pin.Hash[:min(12, len(c.pin.Hash))]
		}
		c.signals = append(c.signals, core.Signal{ID: id, Family: core.FamilyIntegrity, Score: 1, PValue: 1, Hard: true,
			Rule: rule, Note: why})
	} else if c.pin != nil && len(c.pin.Def) == 0 {
		// Fail closed if a pin somehow lacks its definition body so inputSchema validation is never bypassed.
		c.signals = append(c.signals, core.Signal{ID: "integrity.pin_missing", Family: core.FamilyIntegrity, Score: 1, PValue: 1, Hard: true,
			Rule: "schema/pin_def", Note: "pinned tool definition is missing"})
	} else if s := g.argsSignal(c.pin, c.p.Arguments); s != nil { // arguments must match the pinned inputSchema
		c.signals = append(c.signals, *s)
	}
	t0 := g.d.Now()
	_, sp := g.stage(ctx, rc, "req_detect")
	req, err := g.d.Detect.Request(ctx, c.p.Arguments, c.dctx)
	sp.End()
	rc.stages.ReqDetect = since(g.d.Now(), t0)
	if err != nil { // deterministic detectors fail closed (PROXY D14)
		c.signals = append(c.signals, core.Signal{ID: "availability.detector_timeout", Family: core.FamilyAvailability, PValue: 1})
		c.verdict = g.d.Decide.Decide(decide.Facts{AgentID: rc.principal.AgentID, Policy: decide.PolicyFacts{Static: core.Block}})
		return false
	}
	c.req = req
	c.signals = append(c.signals, req.Signals...)

	var args map[string]any
	_ = unmarshal(c.p.Arguments, &args)
	t1 := g.d.Now()
	_, sp = g.stage(ctx, rc, "policy")
	ev := rc.snap.Evaluate(policy.EvalRequest{AgentID: rc.principal.AgentID, ToolName: c.p.Name, Args: args, ActClaim: rc.principal.Actor,
		UntrustedContentSeen: sv.UntrustedContent, DestinationExternal: req.External, Now: g.d.Now(),
		TrustedInvoices: sv.TrustedInvoices, TrustedVendors: sv.TrustedVendors})
	sp.End()
	rc.stages.Policy = since(g.d.Now(), t1)
	c.resolvedFailMode = ev.FailMode
	if c.tool != nil {
		c.facts = rc.snap.ToolFactsFor(c.tool, ev.ResolvedClass, ev.ClassExact)
		c.dctx.Facts = c.facts
	} else {
		c.facts = core.ToolFacts{Tool: c.p.Name, Effect: core.EffectAdmin, Class: core.Restricted}
	}
	flows := rc.snap.EvaluateFlows(policy.FlowRequest{AgentID: rc.principal.AgentID, ToolName: c.p.Name,
		CarriedClasses: req.CarriedClasses, DestinationExternal: req.External})
	pf := decide.PolicyFacts{Static: ev.Outcome, StaticRules: ev.DeterminingRules, Flow: flows.Outcome, FlowRules: flows.DeterminingRules,
		MaxStepUps: rc.agent.MaxStepUpsPerSession, MaxCalls: rc.agent.MaxCallsPerSession, OrgName: rc.snap.Org.Name}
	if c.tool != nil {
		pf.Impact = c.tool.ImpactOverride
	}
	t2 := g.d.Now()
	_, sp = g.stage(ctx, rc, "decide")
	c.verdict = g.d.Decide.Decide(decide.Facts{Phase: decide.Request, AgentID: rc.principal.AgentID, Tool: c.facts, Policy: pf,
		Signals: c.signals, Session: sv, External: req.External})
	// Rules under `shadow: true` matched but decided nothing: record them as informational signals so the signed
	// audit record and the SOC stream show them, after the decision so they cannot change it (POLICY §4.4).
	c.signals = append(c.signals, shadowSignals(ev.ShadowRules)...)
	c.signals = append(c.signals, shadowSignals(flows.ShadowRules)...)
	if req.MLFailed != nil {
		c.failMode = string(ev.FailMode)
		c.verdict.Delta.MarkUntrusted = true
		if ev.FailMode != policy.FailOpenMonitor {
			alreadyBlocked := c.verdict.Outcome == core.Block
			c.verdict.Outcome = core.Block
			if !alreadyBlocked || c.verdict.Agent.Code == "" {
				c.verdict.Agent = core.AgentExplanation{Code: "availability.ml_timeout",
					Reason: "The security classifier timed out on a sensitive call, so it was blocked.",
					Hint:   "Retry the same call shortly."}
			}
			sp.End()
			rc.stages.Decide = since(g.d.Now(), t2)
			return false
		}
		c.verdict.Outcome = core.Stricter(c.verdict.Outcome, core.AllowWithMonitoring)
	}
	if req.Truncated {
		c.verdict.Outcome = core.Block
		if c.verdict.Agent.Code == "" {
			c.verdict.Agent = core.AgentExplanation{Code: "availability.scan_truncated",
				Reason: "The request was too large to inspect completely, so it was blocked.",
				Hint:   "Reduce the size of the request."}
		}
	}
	sp.End()
	rc.stages.Decide = since(g.d.Now(), t2)

	switch c.verdict.Outcome {
	case core.Block:
		return false
	case core.StepUpValidation:
		return g.stepUp(ctx, c, sv, args)
	}
	return true
}

// shadowSignals turns the rule-level shadow matches of one evaluation into informational signals: score 0, never
// hard, family policy, so they land in the signed audit record and the SOC stream without moving the decision.
func shadowSignals(rules []core.RuleRef) []core.Signal {
	if len(rules) == 0 {
		return nil
	}
	out := make([]core.Signal, 0, len(rules))
	for _, r := range rules {
		out = append(out, core.Signal{ID: "policy.shadow_match", Family: core.FamilyPolicy, Score: 0, PValue: 1,
			Rule: r.ID, Taxonomy: r.Taxonomy, Note: "shadow " + r.Outcome.String() + ": " + r.Reason})
	}
	return out
}

// approverTimeout is how long a step-up may wait for a person (ZT_APPROVER_TIMEOUT, 20s by default).
func (g *Gateway) approverTimeout() time.Duration {
	if g.d.ApproverTimeout > 0 {
		return g.d.ApproverTimeout
	}
	return approverMax
}

// stepUp asks the approver (PROXY D11). Approved → re-check policy with the bound approval; else refuse.
func (g *Gateway) stepUp(ctx context.Context, c *call, sv core.SessionView, args map[string]any) bool {
	rc := c.rc
	g.d.Sessions.Apply(g.securityScope(rc.principal), core.SessionDelta{StepUp: true})
	c.verdict.Delta.StepUp = false
	remaining := time.Until(rc.start.Add(g.d.CallTimeout)) - max(approverReserve, g.upstreamReserveDuration())
	budget := min(g.approverTimeout(), remaining)
	if budget <= 0 || g.d.Approver == nil {
		c.verdict = deniedVerdict(c.verdict, "no time or approver for a human decision")
		return false
	}
	actx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	_, sp := g.stage(ctx, rc, "step_up")
	defer sp.End()
	t0 := g.d.Now()
	nonce, err := newApprovalNonce()
	if err != nil {
		c.verdict = deniedVerdict(c.verdict, "failed to generate approval nonce")
		return false
	}
	var rules []string
	for _, r := range c.verdict.Rules {
		rules = append(rules, r.ID)
	}
	ans, err := g.d.Approver.Approve(actx, ApprovalRequest{DecisionID: rc.decision, Nonce: nonce, AgentID: rc.principal.AgentID, Tool: c.p.Name,
		ArgsSHA256: sha(c.p.Arguments), ArgsShape: argsShape(c.p.Arguments), PolicyDigest: rc.snap.BundleDigest, ResourceClass: c.facts.Class.String(),
		RiskMilli: int(c.verdict.Risk * 1000), Reason: c.verdict.Agent.Reason, Rules: rules, ExpiresAt: g.d.Now().Add(budget)})
	rc.stages.StepUp = since(g.d.Now(), t0)
	c.stepUp = &core.StepUpRecord{ApproverKind: g.d.Approver.Kind(), ApproverID: ans.ApproverID, Approved: err == nil && ans.Approved, LatencyUS: rc.stages.StepUp}
	if err != nil || !ans.Approved {
		tables := g.d.Decide.Tables()
		g.d.Sessions.Apply(g.securityScope(rc.principal), core.SessionDelta{TrustBeta: tables.Trust.DeniedBeta})
		c.verdict = deniedVerdict(c.verdict, "approval not granted")
		return false
	}
	g.d.Sessions.Apply(g.securityScope(rc.principal), core.SessionDelta{TrustAlpha: g.d.Decide.Tables().Trust.ApprovedAlpha})
	ev := rc.snap.Evaluate(policy.EvalRequest{AgentID: rc.principal.AgentID, ToolName: c.p.Name, Args: args, ActClaim: rc.principal.Actor,
		HasBoundApproval: true, UntrustedContentSeen: sv.UntrustedContent, DestinationExternal: c.req.External, Now: g.d.Now(),
		TrustedInvoices: sv.TrustedInvoices, TrustedVendors: sv.TrustedVendors})
	if ev.Outcome == core.Block {
		c.verdict.Outcome, c.verdict.Rules = core.Block, ev.DeterminingRules
		c.verdict.Agent = core.AgentExplanation{Code: "policy", Reason: "The policy blocks this call even with approval.", Hint: "Use a tool and data your role is allowed to use."}
		return false
	}
	return true
}

func deniedVerdict(v core.Verdict, why string) core.Verdict {
	v.Outcome = core.Block
	v.Agent = core.AgentExplanation{Code: "approval_denied", Reason: "A person needed to approve this action and " + why + ".",
		Hint: "Do not retry the same action; continue the task another way or ask the user."}
	v.Operator.Summary = "STEP-UP → BLOCK (" + why + "); " + v.Operator.Summary
	return v
}

func (g *Gateway) finishRefused(ctx context.Context, c *call, out Responder) {
	rc := c.rc
	delta := c.verdict.Delta
	delta.Call = &core.RecentCall{Tool: c.p.Name, ArgsHash: shaBytes(c.p.Arguments), Outcome: c.verdict.Outcome, At: g.d.Now()}
	scope := g.securityScope(rc.principal)
	g.d.Sessions.Apply(scope, delta)
	v := c.verdict
	in := core.AuditInput{Kind: core.KindCallRefused, Tool: g.auditTool(c), Verdict: &v, Outcome: core.OutcomeRefused,
		Signals: c.signals, StepUp: c.stepUp, TrustBefore: c.dctx.Session.Trust.Score(), TrustAfter: g.trustScore(scope), FailMode: c.failMode}
	if g.d.IncludeRedactedArgs {
		in.ResultRedacted = refusalPreview(v)
	}
	_ = g.audit(ctx, rc, in)
	_ = out.Reply(jsonrpc.Response(rc.msg.ID, refusal(rc.era, v, rc.decision)), 200, nil)
}

func (g *Gateway) auditTool(c *call) *core.AuditTool {
	t := &core.AuditTool{Name: c.p.Name, Effect: c.facts.Effect, Class: c.facts.Class, ArgsSHA256: sha(c.p.Arguments), ArgsShape: argsShape(c.p.Arguments)}
	if g.d.MultiMCP {
		t.Server = g.d.UpstreamLabel
	}
	if c.refusedPayload != nil {
		t.ArgsSHA256, t.ArgsShape = sha(c.refusedPayload), argsShape(c.refusedPayload)
	}
	if g.d.IncludeRedactedArgs {
		redact := func(string, string) string { return "" }
		if g.d.Detect != nil {
			redact = g.d.Detect.RedactKeyedTyped
		}
		t.ArgsRedacted = argsPreview(c.p.Arguments, redact)
	}
	if pin := c.pin; pin != nil {
		t.DefHash = pin.Hash
	}
	return t
}

// upstreamParams reconstructs the forwarded tools/call params from allowlisted top-level keys only
// (name, arguments, scanned inputResponses, and allowlisted _meta) and rewrites name to the upstream
// name when a per-server pin exposes the tool under a broker alias (THREAT_MODEL TM-25).
func (c *call) upstreamParams() jsontext.Value {
	name := c.p.Name
	if c.pin != nil && c.pin.Alias != "" && c.pin.Alias == c.p.Name && c.pin.Name != c.p.Name {
		name = c.pin.Name
	}
	args := c.p.Arguments
	if args == nil {
		args = jsontext.Value(`{}`)
	}
	out := map[string]jsontext.Value{
		"name":      marshal(name),
		"arguments": args,
	}
	var raw map[string]jsontext.Value
	if c.rc != nil && c.rc.msg != nil && unmarshal(c.rc.msg.Params, &raw) == nil {
		if ir, ok := raw["inputResponses"]; ok && len(ir) > 0 && string(ir) != "null" {
			out["inputResponses"] = ir
		}
		if metaRaw, ok := raw["_meta"]; ok && len(metaRaw) > 0 && metaRaw.Kind() == '{' {
			var meta map[string]jsontext.Value
			if unmarshal(metaRaw, &meta) == nil {
				allowedMeta := map[string]jsontext.Value{}
				if pv, ok := meta[mcp.MetaProtocolVersion]; ok {
					var s string
					if unmarshal(pv, &s) == nil {
						if _, err := mcp.EraOf(s); err == nil {
							allowedMeta[mcp.MetaProtocolVersion] = marshal(s)
						}
					}
				}
				if caps, ok := meta[mcp.MetaClientCapabilities]; ok {
					if stripped, err := mcp.StripCapabilities(caps); err == nil {
						allowedMeta[mcp.MetaClientCapabilities] = stripped
					}
				}
				if pt, ok := meta[mcp.MetaProgressToken]; ok && (pt.Kind() == '"' || pt.Kind() == '0') {
					allowedMeta[mcp.MetaProgressToken] = pt
				}
				if c.allowLogLevel() {
					if v, ok := meta[mcp.MetaLogLevel]; ok {
						var lvl string
						if unmarshal(v, &lvl) == nil && isValidMCPLogLevel(lvl) {
							allowedMeta[mcp.MetaLogLevel] = marshal(lvl)
						}
					}
				}
				if c.rc.traced {
					if v, ok := meta[mcp.MetaTraceParent]; ok {
						var tp string
						if unmarshal(v, &tp) == nil && validTraceParent(tp) {
							allowedMeta[mcp.MetaTraceParent] = marshal(tp)
						}
					}
				}
				if len(allowedMeta) > 0 {
					out["_meta"] = marshal(allowedMeta)
				}
			}
		}
	}
	res := marshal(out)
	if clean, _, err := jsonrpc.StripReservedMeta(res, jsonrpc.ReservedMetaPrefix); err == nil {
		return clean
	}
	return res
}

func isValidMCPLogLevel(lvl string) bool {
	switch lvl {
	case "debug", "info", "notice", "warning", "error", "critical", "alert", "emergency":
		return true
	}
	return false
}

func validTraceParent(tp string) bool {
	if len(tp) == 0 || len(tp) > maxTraceParent {
		return false
	}
	ctx := w3c.Extract(context.Background(), propagation.MapCarrier{"traceparent": tp})
	return trace.SpanContextFromContext(ctx).IsValid()
}

// forwardCall runs stages 9–11 for an allowed call.
func (g *Gateway) forwardCall(ctx context.Context, c *call, out Responder, sv core.SessionView) {
	rc := c.rc
	if c.facts.Effect != core.EffectRead { // durable intent before execution (PROXY D13)
		if g.d.Audit != nil && !g.d.Audit.Healthy() {
			c.verdict = core.Verdict{Outcome: core.Block, Agent: core.AgentExplanation{Code: "audit_unavailable", Reason: "The action could not be recorded, so it was not run.", Hint: "Retry later."}}
			g.finishRefused(ctx, c, out)
			return
		}
		c.opID = g.newOperationID()
		rc.opID = c.opID
		v := c.verdict
		if err := g.audit(ctx, rc, core.AuditInput{Kind: core.KindCallDispatched, Tool: g.auditTool(c), Verdict: &v, Signals: c.signals,
			StepUp: c.stepUp, TrustBefore: sv.Trust.Score(), TrustAfter: sv.Trust.Score(), FailMode: c.failMode}); err != nil {
			c.verdict = core.Verdict{Outcome: core.Block, Agent: core.AgentExplanation{Code: "audit_unavailable", Reason: "The action could not be recorded, so it was not run.", Hint: "Retry later."}}
			g.finishRefused(ctx, c, out)
			return
		}
	}
	fwd := withParams(rc.msg, c.upstreamParams())
	fwd = g.rewriteProgressTokens(rc, fwd) // after allowlist + alias rewrite, which replaces params
	if rc.era.Stateless {
		fwd = withParams(fwd, stripClientCaps(fwd.Params))
	}
	if c.notify == nil {
		c.notify = newNotifyState()
		c.out = out
	}
	defer c.notify.close()
	uctx, cancel := context.WithDeadline(ctx, rc.start.Add(g.d.CallTimeout-g.upstreamReserveDuration()))
	defer cancel()
	t0 := g.d.Now()
	uctx, sp := g.stage(uctx, rc, "upstream")
	resp, err := g.forward(uctx, rc, fwd, func(n *jsonrpc.Message) error { return g.onUpstreamMessage(ctx, c, n) })
	if err != nil {
		sp.SetStatus(codes.Error, "upstream failed")
	}
	sp.End()
	rc.stages.Upstream = since(g.d.Now(), t0)
	if err != nil {
		g.upstreamFailed(ctx, c, out, err)
		return
	}
	if resp.Msg.Kind == jsonrpc.KindError {
		if err := g.completeCall(ctx, c, core.Verdict{Outcome: c.verdict.Outcome}, nil, core.OutcomeUpstreamError, false); err != nil {
			if c.facts.Effect == core.EffectRead {
				_ = out.Reply(jsonrpc.Response(rc.msg.ID, refusal(rc.era, auditUnavailableVerdict, rc.decision)), 200, nil)
				return
			}
			g.d.Log.Error("completion audit failed after non-read upstream error", "decision_id", rc.decision, "operation_id", c.opID, "tool", c.p.Name, "err", err.Error())
			_ = out.Reply(jsonrpc.Response(rc.msg.ID, outcomeUnknown(rc.era, "audit_incomplete", "The action was dispatched but its completion could not be recorded in the audit log.", rc.decision, c.opID, c.verdict)), 200, nil)
			return
		}
		_ = out.Reply(sanitizeUpstreamError(rc.msg.ID, resp.Msg.Error), 200, nil)
		return
	}
	result, rv, ok := g.scanResult(ctx, c, resp.Msg.Result)
	isErr := upstreamIsError(resp.Msg.Result)
	if err := g.completeCall(ctx, c, rv, result, core.OutcomeExecuted, isErr); err != nil {
		if c.facts.Effect == core.EffectRead {
			_ = out.Reply(jsonrpc.Response(rc.msg.ID, refusal(rc.era, auditUnavailableVerdict, rc.decision)), 200, nil)
			return
		}
		g.d.Log.Error("completion audit failed after non-read dispatch", "decision_id", rc.decision, "operation_id", c.opID, "tool", c.p.Name, "err", err.Error())
		_ = out.Reply(jsonrpc.Response(rc.msg.ID, outcomeUnknown(rc.era, "audit_incomplete", "The action was dispatched but its completion could not be recorded in the audit log.", rc.decision, c.opID, rv)), 200, nil)
		return
	}
	if !ok {
		if c.facts.Effect != core.EffectRead {
			_ = out.Reply(jsonrpc.Response(rc.msg.ID, executedWithheld(rc.era, rv, rc.decision, c.opID)), 200, nil)
			return
		}
		_ = out.Reply(jsonrpc.Response(rc.msg.ID, refusal(rc.era, rv, rc.decision)), 200, nil)
		return
	}
	_ = out.Reply(jsonrpc.Response(rc.msg.ID, result), 200, nil)
}

// scanResult runs the response pipeline (PROXY D8b). ok=false means the result is withheld.
func (g *Gateway) scanResult(ctx context.Context, c *call, result jsontext.Value) (jsontext.Value, core.Verdict, bool) {
	rc := c.rc
	if rc.era.Stateless {
		if err := mcp.CheckResultType("tools/call", result); err != nil {
			_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "unexpected_result_type"})
			return nil, withheldVerdict("integrity.unexpected_result_type"), false
		}
	}
	clean, _, err := jsonrpc.StripReservedMeta(result, jsonrpc.ReservedMetaPrefix)
	if err != nil {
		return nil, withheldVerdict("integrity.malformed_result"), false
	}
	sctx, cancel := context.WithTimeout(ctx, g.responseScanBudget())
	defer cancel()
	t0 := g.d.Now()
	_, sp := g.stage(ctx, rc, "resp_detect")
	rres, err := g.d.Detect.Response(sctx, clean, c.dctx)
	sp.End()
	rc.stages.RespDetect = since(g.d.Now(), t0)
	if err != nil {
		return nil, withheldVerdict("availability.detector_timeout"), false
	}
	if rres.Truncated {
		g.quarantine(ctx, c, clean)
		c.signals = append(c.signals, rres.Signals...)
		c.signals = append(c.signals, core.Signal{ID: "availability.scan_truncated", Family: core.FamilyAvailability,
			Score: 1, PValue: 1, Hard: true, Rule: "fields/caps"})
		v := withheldVerdict("availability.scan_truncated")
		v.Delta.MarkUntrusted = true
		return nil, v, false
	}
	// structuredContent must match the pinned outputSchema; then the decision engine turns the scan into a verdict.
	if s := g.outputSignal(c.pin, clean); s != nil { // structuredContent must match the pinned outputSchema
		rres.Signals = append(rres.Signals, *s)
	}
	revealSecrets := c.allow != nil && c.allow.RevealSecrets
	rv := g.d.Decide.Decide(decide.Facts{Phase: decide.Response, AgentID: rc.principal.AgentID, Tool: c.facts, Signals: rres.Signals,
		Leaves: rres.Leaves, FreeTextBytes: rres.FreeTextBytes, HasSecrets: rres.HasSecrets, Policy: decide.PolicyFacts{RevealSecret: revealSecrets},
		Channel: responseChannel(c.facts.SourceType)})
	c.signals = append(c.signals, rres.Signals...) // recorded even when the result is withheld (PROXY D13)
	// Classifier failure/timeout policy (POLICY §4.3, PROXY D14, F-04): honor the call's resolved policy
	// FailMode. Only internal_trusted reads at <= Internal class resolve to FailOpenMonitor; confidential,
	// restricted, untrusted-source, or write/external/admin calls resolve to FailClosedBlock and withhold.
	if rres.MLFailed != nil {
		c.failMode = string(c.resolvedFailMode)
		if c.resolvedFailMode != policy.FailOpenMonitor {
			g.quarantine(ctx, c, clean)
			v := withheldVerdict("availability.ml_timeout")
			v.Delta.MarkUntrusted = true
			return nil, v, false
		}
		rv.Delta.MarkUntrusted = true
		rv.Outcome = core.Stricter(rv.Outcome, core.AllowWithMonitoring)
	}
	switch rv.Action { // destinations named in quarantined content are the attacker's (DETECT §6)
	case core.ActionWithhold:
		for _, d := range rres.Destinations {
			rv.Delta.FlagDests = append(rv.Delta.FlagDests, d...)
		}
	case core.ActionSanitize:
		for _, p := range rv.QuarantinePaths {
			rv.Delta.FlagDests = append(rv.Delta.FlagDests, rres.Destinations[p]...)
		}
	}
	// A leaf labelled as an injection (fused score at the label threshold, after quoted-speech damping) names the
	// attacker's destinations too, even when it was delivered rather than quarantined (TRACKER F4).
	label, _ := g.d.Decide.Tables().ResponseThresholds(responseChannel(c.facts.SourceType))
	for _, l := range rres.Leaves {
		if l.Tripwire || l.Score >= label {
			rv.Delta.FlagDests = append(rv.Delta.FlagDests, rres.Destinations[l.Path]...)
		}
	}
	if rv.Action != core.ActionWithhold {
		rv.Delta.Provenance = rres.Provenance
	}
	if rv.Action != core.ActionWithhold && rres.Taint != nil {
		rv.Delta.AddTaint = append(rv.Delta.AddTaint, *rres.Taint)
	}
	switch rv.Action {
	case core.ActionWithhold:
		g.quarantine(ctx, c, clean)
		return nil, rv, false
	case core.ActionSanitize:
		var purify func(string, string) (string, bool)
		if g.d.Purify {
			_, quar := g.d.Decide.Tables().ResponseThresholds(responseChannel(c.facts.SourceType))
			purify = func(_, text string) (string, bool) {
				return g.d.Detect.Purify(ctx, text, c.facts.SourceType, c.dctx, quar)
			}
		}
		out, err := detect.Sanitize(clean, rv, rres.SecretValues, purify)
		if err != nil {
			g.quarantine(ctx, c, clean)
			return nil, withheldVerdict("integrity.sanitize_failed"), false
		}
		g.quarantine(ctx, c, clean)
		return out, rv, true
	}
	return clean, rv, true
}

var auditUnavailableVerdict = core.Verdict{
	Outcome: core.Block,
	Action:  core.ActionWithhold,
	Agent: core.AgentExplanation{
		Code:   "audit_unavailable",
		Reason: "The action could not be recorded in the audit log, so the result was withheld.",
		Hint:   "Retry later.",
	},
}

func withheldVerdict(code string) core.Verdict {
	return core.Verdict{Outcome: core.Block, Action: core.ActionWithhold,
		Agent: core.AgentExplanation{Code: code, Reason: "The tool result was withheld by the security broker.", Hint: "Continue the user's task without this result."}}
}

// quarantine stores the original of a sanitised or withheld result and keeps its hash for the audit record
// (PROXY D8b; the record points at its original, THREAT_MODEL TM-36 P1). The hash is also computed when no store
// is configured, so a record still names the original even then.
func (g *Gateway) quarantine(ctx context.Context, c *call, original []byte) {
	if g.d.Quarantine == nil {
		c.quarSHA = sha(original)
		return
	}
	sum, err := g.d.Quarantine.Put(context.WithoutCancel(ctx), original)
	if err != nil {
		_ = g.audit(context.WithoutCancel(ctx), c.rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "quarantine_write_failed"})
		c.quarSHA = sha(original)
		return
	}
	if sum != "" {
		c.quarSHA = sum
	}
}

// completeCall applies the session changes and writes call_completed (PROXY D13).
func (g *Gateway) completeCall(ctx context.Context, c *call, rv core.Verdict, result jsontext.Value, outcome core.CallOutcome, upstreamErr bool) error {
	rc := c.rc
	delta := mergeDelta(c.verdict.Delta, rv.Delta)
	delta.Call = &core.RecentCall{Tool: c.p.Name, ArgsHash: shaBytes(c.p.Arguments), Outcome: core.Stricter(c.verdict.Outcome, rv.Outcome), At: g.d.Now()}
	if c.req.TaintedBytes > 0 && c.tool != nil {
		delta.SentTainted = map[string]int{c.tool.SinkClass: c.req.TaintedBytes}
	}
	// A read from an internal-trusted source records the invoices and vendors it names, so a later payment is
	// checked against what this session actually read (POLICY §4.4). A withheld result contributes nothing.
	if len(result) > 0 && c.facts.Effect == core.EffectRead && c.facts.TrustSource == core.InternalTrusted {
		delta.AddInvoices, delta.AddVendors = trustedReferences(result)
	}
	scope := g.securityScope(rc.principal)
	g.d.Sessions.Apply(scope, delta)
	final := c.verdict
	if rv.Outcome > final.Outcome || rv.Action != "" {
		action := rv.Action
		if rv.Outcome > final.Outcome {
			final = rv
		}
		final.Action = action
	}
	in := core.AuditInput{Kind: core.KindCallCompleted, Tool: g.auditTool(c), Verdict: &final, Outcome: outcome, UpstreamIsError: upstreamErr,
		Signals: c.signals, StepUp: c.stepUp, TrustBefore: c.dctx.Session.Trust.Score(), TrustAfter: g.trustScore(scope),
		QuarantineSHA: c.quarSHA, FailMode: c.failMode}
	if result != nil {
		in.ResultSHA256 = sha(result)
	}
	if g.d.IncludeRedactedArgs {
		if result != nil {
			redact := func(string, string) string { return "" }
			if g.d.Detect != nil {
				redact = g.d.Detect.RedactKeyedTyped
			}
			in.ResultRedacted = argsPreview(result, redact)
		} else if rv.Action == core.ActionWithhold {
			in.ResultRedacted = refusalPreview(rv)
		}
	}
	return g.audit(ctx, rc, in)
}

func refusalPreview(v core.Verdict) map[string]string {
	out := map[string]string{
		"$.status": "blocked_by_broker",
	}
	if v.Action != "" {
		out["$.action"] = string(v.Action)
	}
	if v.Agent.Code != "" {
		out["$.code"] = v.Agent.Code
	}
	if v.Agent.Reason != "" {
		out["$.reason"] = v.Agent.Reason
	}
	if v.Agent.Hint != "" {
		out["$.hint"] = v.Agent.Hint
	}
	return out
}

func mergeDelta(a, b core.SessionDelta) core.SessionDelta {
	a.MarkUntrusted = a.MarkUntrusted || b.MarkUntrusted
	a.CleanCall = a.CleanCall && !b.MarkUntrusted
	a.AddTaint = append(a.AddTaint, b.AddTaint...)
	a.TrustAlpha += b.TrustAlpha
	a.TrustBeta += b.TrustBeta
	a.StepUp = a.StepUp || b.StepUp
	a.FlagDests = append(a.FlagDests, b.FlagDests...)
	if b.Provenance != nil {
		a.Provenance = b.Provenance
	}
	return a
}

func (g *Gateway) upstreamFailed(ctx context.Context, c *call, out Responder, err error) {
	rc := c.rc
	outcome, code, reason := core.OutcomeUpstreamError, "upstream_error", "The tool is unavailable right now."
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		outcome, code, reason = core.OutcomeTimeout, "upstream_timeout", "The tool did not answer in time."
	case errors.Is(err, context.Canceled):
		outcome = core.OutcomeClientDisconnected
	case errors.Is(err, ErrUpstreamTooLarge):
		code, reason = "upstream_too_large", "The tool returned more data than the security broker accepts."
	}
	v := core.Verdict{Outcome: c.verdict.Outcome, Agent: core.AgentExplanation{Code: code, Reason: reason, Hint: "Retry later or use another tool."}}
	_ = g.completeCall(ctx, c, core.Verdict{}, nil, outcome, false)
	if outcome == core.OutcomeClientDisconnected {
		return
	}
	if c.facts.Effect != core.EffectRead {
		_ = out.Reply(jsonrpc.Response(rc.msg.ID, outcomeUnknown(rc.era, code, reason, rc.decision, c.opID, v)), 200, nil)
		return
	}
	res := map[string]any{"content": []any{map[string]any{"type": "text", "text": reason}}, "isError": true}
	if rc.era.Stateless {
		res["resultType"] = "complete"
	}
	_ = out.Reply(jsonrpc.Response(rc.msg.ID, marshal(res)), 200, nil)
}

func upstreamIsError(result jsontext.Value) bool {
	var r struct {
		IsError bool `json:"isError"`
	}
	_ = unmarshal(result, &r)
	return r.IsError
}

func shaBytes(b []byte) [32]byte {
	var h [32]byte
	copy(h[:], sha256Sum(b))
	return h
}

// maxTrustedObjects bounds how many invoice and vendor references one result may contribute, so a huge or hostile
// payload cannot grow a scope's payment memory without limit (POLICY §4.4).
const maxTrustedObjects = 256

// trustedReferences reads the invoices and vendors named in the result of an internal-trusted read tool, so a later
// payment can be checked against what the session actually read (POLICY §4.4). MCP carries a payload either in
// structuredContent or as JSON embedded in content[*].text, so both are read, one array level deep.
func trustedReferences(result jsontext.Value) ([]core.TrustedInvoice, []core.TrustedVendor) {
	var top any
	if err := unmarshal(result, &top); err != nil {
		return nil, nil
	}
	refs := &trustedRefs{invoices: map[string]core.TrustedInvoice{}, vendors: map[string]core.TrustedVendor{}}
	refs.walk(top, 0)
	if len(refs.invoices) == 0 && len(refs.vendors) == 0 {
		return nil, nil
	}
	invoices := make([]core.TrustedInvoice, 0, len(refs.invoices))
	for _, id := range sortedMapKeys(refs.invoices) {
		invoices = append(invoices, refs.invoices[id])
	}
	vendors := make([]core.TrustedVendor, 0, len(refs.vendors))
	for _, id := range sortedMapKeys(refs.vendors) {
		vendors = append(vendors, refs.vendors[id])
	}
	return invoices, vendors
}

// trustedRefs accumulates the payment references of one result.
type trustedRefs struct {
	invoices map[string]core.TrustedInvoice
	vendors  map[string]core.TrustedVendor
	visited  int
}

// walk visits the objects a result carries: the result itself, structuredContent, the element objects of its
// arrays, and the JSON embedded in content[*].text. Depth and object count are bounded.
func (r *trustedRefs) walk(v any, depth int) {
	if depth > 3 || r.visited >= maxTrustedObjects*4 {
		return
	}
	r.visited++
	switch x := v.(type) {
	case map[string]any:
		r.add(x)
		if sc, ok := x["structuredContent"]; ok {
			r.walk(sc, depth+1)
		}
		for _, k := range sortedMapKeys(x) {
			if arr, ok := x[k].([]any); ok { // an "invoices" or "vendors" list
				r.walk(arr, depth+1)
			}
		}
		if content, ok := x["content"].([]any); ok {
			for _, e := range content {
				m, ok := e.(map[string]any)
				if !ok {
					continue
				}
				if text, ok := m["text"].(string); ok {
					var inner any
					if unmarshal([]byte(text), &inner) == nil {
						r.walk(inner, depth+1)
					}
				}
			}
		}
	case []any:
		for _, e := range x {
			r.walk(e, depth+1)
		}
	}
}

// add reads one object as a trusted invoice and/or a trusted vendor. A `vendor_id` plus a bank account also records
// the vendor, which is the fallback bank account for an invoice that carries none.
func (r *trustedRefs) add(obj map[string]any) {
	id := stringField(obj, "invoice_id")
	isInvoice := id != ""
	if !isInvoice {
		id = stringField(obj, "id")
	}
	vendor := stringField(obj, "vendor_id")
	bank := stringField(obj, "bank_account")
	if bank == "" {
		bank = stringField(obj, "iban")
	}
	amount, hasAmount := numberField(obj, "amount")
	if id == "" && vendor == "" {
		return
	}
	if id != "" && (isInvoice || vendor != "" || hasAmount) && len(r.invoices) < maxTrustedObjects {
		if _, dup := r.invoices[id]; !dup {
			r.invoices[id] = core.TrustedInvoice{ID: id, VendorID: vendor, BankAccount: bank, Amount: amount, HasAmount: hasAmount}
		}
	}
	if bank == "" {
		return
	}
	if vendor != "" && len(r.vendors) < maxTrustedObjects {
		if _, dup := r.vendors[vendor]; !dup {
			r.vendors[vendor] = core.TrustedVendor{ID: vendor, BankAccount: bank}
		}
		return
	}
	if !isInvoice && !hasAmount && id != "" && len(r.vendors) < maxTrustedObjects {
		if _, dup := r.vendors[id]; !dup {
			r.vendors[id] = core.TrustedVendor{ID: id, BankAccount: bank}
		}
	}
}

// stringField reads one string field of a decoded object, trimmed; a non-string yields "".
func stringField(obj map[string]any, key string) string {
	s, ok := obj[key].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

// numberField reads one numeric field, accepting the numeric-string form some servers send for money.
func numberField(obj map[string]any, key string) (float64, bool) {
	switch n := obj[key].(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil
	}
	return 0, false
}

// sortedMapKeys returns m's keys in ascending order, so a result always records the same references.
func sortedMapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

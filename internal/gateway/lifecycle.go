package gateway

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"strings"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// lifecycle relays initialize (stateful) and server/discover (stateless) with capabilities stripped in both
// directions and server instructions scanned (PROXY D5, D8c).
func (g *Gateway) lifecycle(ctx context.Context, rc *reqCtx, out Responder) {
	if rc.agent == nil {
		g.unknownAgent(ctx, rc, out)
		return
	}
	var fwd *jsonrpc.Message
	if rc.msg.Method == "initialize" {
		allowed, clientInfo := allowlistInitializeParams(rc.msg.Params)
		if clientInfo != nil {
			facts := core.ToolFacts{Tool: "initialize", Effect: core.EffectExternal, Class: core.Internal, SinkClass: "external_untrusted"}
			v, sigs, ok := g.scanRequestPayload(ctx, rc, facts, clientInfo)
			if !ok || v.Outcome == core.Block {
				_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "initialize_blocked",
					Verdict: &v, Signals: sigs})
				g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidParams, "initialize clientInfo rejected by security policy", 400)
				return
			}
		}
		fwd = withParams(rc.msg, allowed)
	} else {
		fwd = withParams(rc.msg, allowlistDiscoverParams(rc.msg.Params))
	}
	resp, err := g.forward(ctx, rc, fwd, nil)
	if err != nil {
		_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeInternalError, "upstream unavailable")), 502, nil)
		return
	}
	if resp.Msg.Kind != jsonrpc.KindResult {
		_ = out.Reply(sanitizeUpstreamError(rc.msg.ID, resp.Msg.Error), 200, nil)
		return
	}
	var res map[string]jsontext.Value
	if unmarshal(resp.Msg.Result, &res) != nil {
		_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeInternalError, "malformed upstream result")), 502, nil)
		return
	}
	if caps, ok := res["capabilities"]; ok {
		if c, err := mcp.StripCapabilities(caps); err == nil {
			res["capabilities"] = c
		}
	}
	if raw, ok := res["instructions"]; ok {
		var instr string
		if unmarshal(raw, &instr) == nil && instr != "" {
			if g.d.MultiMCP {
				// Multi-MCP mode has no server-bound signed instruction pins yet: suppress instructions rather
				// than allowing TOFU across untrusted upstream routes.
				res["instructions"] = jsontext.Value(`""`)
				_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "instructions_withheld",
					Signals: []core.Signal{{ID: "integrity.instructions_unpinned_multimcp", Family: core.FamilyIntegrity, Score: 1, PValue: 1, Hard: true,
						Rule: "pins/instructions", Note: "server instructions suppressed in multi-MCP mode"}}})
			} else {
				dc := detect.Context{Snap: rc.snap, Agent: rc.agent, ToolNames: g.pins.Names(), Now: g.d.Now(), AgentID: rc.principal.AgentID}
				v := g.d.Detect.ToolDefinition(ctx, []string{instr}, "", dc)
				withhold := v.Poisoned || v.MLFailed
				if v.Poisoned {
					g.flaggedDests().add(v.Dests)
					_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "instructions_withheld"})
				}
				if v.MLFailed {
					_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "instructions_scan_failed",
						Signals: []core.Signal{{ID: "availability.detector_timeout", Family: core.FamilyAvailability, Score: 1, PValue: 1, Hard: true,
							Rule: "pins/instructions", Note: "server instructions classifier scan failed"}}})
				} else {
					// The text is pinned on first sight ONLY when inspection completed; a later change is drift,
					// not a silent rescan, unless a signed `pins.instructions` names the new text (PROXY D10, TM-09).
					switch g.pins.PinInstructions(instr, rc.snap) {
					case instrPinned:
						_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "instructions_pinned",
							Signals: []core.Signal{{ID: "integrity.instructions_pinned", Family: core.FamilyIntegrity, Score: 0, PValue: 1,
								Rule: "pins/instructions", Note: "instructions hash " + g.pins.InstructionsHash()}}})
					case instrDrifted:
						withhold = true
						_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "instructions_changed",
							Signals: []core.Signal{{ID: "integrity.instructions_changed", Family: core.FamilyIntegrity, Score: 1, PValue: 1, Hard: true,
								Rule: "pins/instructions", Note: "server instructions changed after they were pinned",
								Taxonomy: []string{"OWASP-LLM01", "OWASP-ASI04"}}}})
					case instrRepinned:
						_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "instructions_repinned"})
					}
				}
				if withhold {
					res["instructions"] = jsontext.Value(`""`)
				}
			}
		}
	}
	headers := map[string]string{}
	if rc.msg.Method == "initialize" {
		var negotiated string
		_ = unmarshal(res["protocolVersion"], &negotiated)
		era, err := mcp.EraOf(negotiated)
		if err != nil || era.Stateless {
			_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeUnsupportedProto, "upstream negotiated an unsupported version")), 502, nil)
			return
		}
		key := ""
		switch {
		case resp.SessionID != "":
			key = "http:" + resp.SessionID
			headers[mcp.HeaderSession] = resp.SessionID
		case rc.in.Stream != "":
			key = "stdio:" + rc.in.Stream
		}
		if key != "" {
			si := &sessionInfo{principal: rc.principal, era: era, upstream: resp.SessionID}
			if err := g.sessions.put(key, si); err != nil {
				// The map is capped and idle-expiring (PROXY D15): refuse the handshake rather than grow it, and
				// end the upstream session the broker just opened so it is not left orphaned.
				if resp.SessionID != "" {
					_ = g.d.Upstream.CloseSession(ctx, rc.principal, resp.SessionID)
				}
				_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "session_refused"})
				if errors.Is(err, errSessionTableFull) || errors.Is(err, errSessionCapAgent) {
					// A full table is temporary: the client may retry once an idle session is evicted.
					g.busyError(ctx, rc, out, err.Error())
				} else {
					g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidRequest, err.Error(), 400)
				}
				return
			}
		}
	}
	clean, _, _ := jsonrpc.StripReservedMeta(marshal(res), jsonrpc.ReservedMetaPrefix)
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: rc.msg.Method})
	_ = out.Reply(jsonrpc.Response(rc.msg.ID, clean), 200, headers)
}

// rewriteTopCaps strips forbidden capabilities from params[key] (initialize uses a top-level capabilities object).
func rewriteTopCaps(params jsontext.Value, key string) jsontext.Value {
	var p map[string]jsontext.Value
	if unmarshal(params, &p) != nil {
		return params
	}
	if caps, ok := p[key]; ok {
		if c, err := mcp.StripCapabilities(caps); err == nil {
			p[key] = c
		}
	}
	return marshal(p)
}

// nonToolRead handles resources/read and prompts/get (PROXY D8c): policy on the URI or prompt name, then the
// result is scanned and taint-labelled like a tool result.
func (g *Gateway) nonToolRead(ctx context.Context, rc *reqCtx, out Responder) {
	if rc.agent == nil {
		g.unknownAgent(ctx, rc, out)
		return
	}
	var p struct {
		URI  string `json:"uri"`
		Name string `json:"name"`
	}
	_ = unmarshal(rc.msg.Params, &p)
	allowed := false
	class := core.Internal
	name := p.Name
	if rc.msg.Method == "resources/read" {
		name = p.URI
		allowed = uriAllowed(p.URI, rc.agent.AllowResources)
		class = resourceClass(rc.snap, p.URI)
	} else {
		for _, n := range rc.agent.AllowPrompts {
			allowed = allowed || n == p.Name
		}
	}
	if !allowed {
		g.refuseNonTool(ctx, rc, out, "This "+rc.msg.Method+" target is not allowed for your role.")
		return
	}
	c := &call{rc: rc, p: callParams{Name: name, Arguments: jsontext.Value(`{}`)},
		facts:            core.ToolFacts{Tool: name, Effect: core.EffectRead, Class: class, SourceType: core.ChannelFile, TrustSource: core.Untrusted},
		resolvedFailMode: policy.FailClosedBlock}
	c.dctx = detect.Context{Snap: rc.snap, Agent: rc.agent, Facts: c.facts, ToolNames: g.pins.Names(), Session: g.sessionView(g.securityScope(rc.principal)), Now: g.d.Now(), AgentID: rc.principal.AgentID}
	c.verdict = core.Verdict{Outcome: core.Allow}
	// The arguments, completion values and MRTR answers of a non-tool request are request data and get the same
	// DLP + taint + injection scan as tool arguments (PROXY D8c, THREAT_MODEL TM-15).
	if !g.guardNonToolContent(ctx, rc, out, c.facts, nonToolPayload(rc.msg.Method, rc.msg.Params)) {
		return
	}
	if !g.guardInputResponses(ctx, c, out) {
		return
	}
	fwd := g.rewriteProgressTokens(rc, rc.msg)
	if c.notify == nil {
		c.notify, c.out = newNotifyState(), out
	}
	defer c.notify.close()
	resp, err := g.forward(ctx, rc, fwd, func(n *jsonrpc.Message) error { return g.onUpstreamMessage(ctx, c, n) })
	if err != nil {
		g.upstreamFailed(ctx, c, out, err)
		return
	}
	if resp.Msg.Kind != jsonrpc.KindResult {
		_ = g.completeCall(ctx, c, core.Verdict{}, nil, core.OutcomeUpstreamError, true)
		_ = out.Reply(sanitizeUpstreamError(rc.msg.ID, resp.Msg.Error), 200, nil)
		return
	}
	result, rv, ok := g.scanResult(ctx, c, resp.Msg.Result)
	if err := g.completeCall(ctx, c, rv, result, core.OutcomeExecuted, false); err != nil {
		g.refuseVerdict(ctx, rc, out, auditUnavailableVerdict)
		return
	}
	if !ok {
		g.refuseVerdict(ctx, rc, out, rv)
		return
	}
	_ = out.Reply(jsonrpc.Response(rc.msg.ID, result), 200, nil)
}

func resourceClass(snap *policy.Snapshot, uri string) core.Class {
	canon, ok := canonicalResourceURI(uri)
	if !ok || snap == nil {
		return core.Restricted
	}
	best := core.Internal
	for _, r := range snap.Resources {
		for _, pre := range r.URIPrefixes {
			if len(pre) > 0 && strings.HasPrefix(canon, pre) {
				best = max(best, r.Classification)
			}
		}
	}
	return best
}

func (g *Gateway) refuseNonTool(ctx context.Context, rc *reqCtx, out Responder, reason string) {
	v := core.Verdict{Outcome: core.Block, Agent: core.AgentExplanation{Code: "policy", Reason: reason, Hint: "Use resources your role is allowed to read."}}
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindCallRefused, Verdict: &v, Outcome: core.OutcomeRefused})
	g.refuseVerdict(ctx, rc, out, v)
}

// refuseVerdict writes the non-tool refusal (PROXY D9): a JSON-RPC -33003 with the verdict object in error.data.
func (g *Gateway) refuseVerdict(ctx context.Context, rc *reqCtx, out Responder, v core.Verdict) {
	e := jsonrpc.NewError(jsonrpc.CodeRefused, v.Agent.Reason)
	e.Data = marshal(verdictMeta(v, rc.decision))
	_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, e), 200, nil)
}

// completion is denied unless the agent's policy allows it (PROXY D5); allowed calls are relayed and the
// suggested values scanned like a result.
func (g *Gateway) completion(ctx context.Context, rc *reqCtx, out Responder) {
	if rc.agent == nil || !rc.agent.AllowCompletion {
		g.refuseNonTool(ctx, rc, out, "Completion requests are not enabled for your role.")
		return
	}
	g.nonToolRead(ctx, rc, out)
}

// passthrough relays a policy-listed custom method with its scan mode (PROXY D5 escape hatch). Never relay
// unscanned content: an unknown or disabled scan mode is refused (ARC-07).
func (g *Gateway) passthrough(ctx context.Context, rc *reqCtx, out Responder, pt policy.PassthroughRule) {
	switch pt.ScanMode {
	case policy.ScanParams, policy.ScanParamsResult:
	default:
		g.refuseNonTool(ctx, rc, out, "This passthrough method is not configured for safe inspection.")
		return
	}
	facts := core.ToolFacts{Tool: rc.msg.Method, Effect: core.EffectExternal, Class: core.Restricted,
		SourceType: core.ChannelOther, TrustSource: core.Untrusted}
	if !g.guardNonToolContent(ctx, rc, out, facts, rc.msg.Params) {
		return
	}
	resp, err := g.forward(ctx, rc, rc.msg, nil)
	if err != nil {
		_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeInternalError, "upstream unavailable")), 502, nil)
		return
	}
	outMsg := resp.Msg
	if pt.ScanMode == policy.ScanParamsResult && resp.Msg.Kind == jsonrpc.KindResult {
		c := &call{rc: rc, p: callParams{Name: rc.msg.Method, Arguments: jsontext.Value(`{}`)}, facts: facts, resolvedFailMode: policy.FailClosedBlock}
		c.dctx = detect.Context{Snap: rc.snap, Agent: rc.agent, Facts: c.facts, ToolNames: g.pins.Names(),
			Session: g.sessionView(g.securityScope(rc.principal)), Now: g.d.Now(), AgentID: rc.principal.AgentID}
		c.verdict = core.Verdict{Outcome: core.Allow}
		result, rv, ok := g.scanResult(ctx, c, resp.Msg.Result)
		if err := g.completeCall(ctx, c, rv, result, core.OutcomeExecuted, upstreamIsError(resp.Msg.Result)); err != nil {
			g.refuseVerdict(ctx, rc, out, auditUnavailableVerdict)
			return
		}
		if !ok {
			g.refuseVerdict(ctx, rc, out, rv)
			return
		}
		cp := *resp.Msg
		cp.Result = result
		outMsg = &cp
	}
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "passthrough"})
	_ = out.Reply(outMsg, 200, nil)
}

// allowlistInitializeParams reconstructs initialize params from allowlisted MCP fields only
// (protocolVersion, stripped capabilities, and allowlisted clientInfo.{name,version}) so arbitrary
// caller-controlled keys cannot smuggle data across routes (P0-7). It also returns the extracted
// clientInfo object for security scanning when non-empty.
func allowlistInitializeParams(params jsontext.Value) (jsontext.Value, jsontext.Value) {
	var raw map[string]jsontext.Value
	if params == nil || unmarshal(params, &raw) != nil {
		return jsontext.Value(`{}`), nil
	}
	out := map[string]jsontext.Value{}
	if v, ok := raw["protocolVersion"]; ok {
		out["protocolVersion"] = v
	}
	if caps, ok := raw["capabilities"]; ok {
		if c, err := mcp.StripCapabilities(caps); err == nil {
			out["capabilities"] = c
		}
	}
	var scannedClientInfo jsontext.Value
	if ciRaw, ok := raw["clientInfo"]; ok && ciRaw.Kind() == '{' {
		var ci map[string]jsontext.Value
		if unmarshal(ciRaw, &ci) == nil {
			allowedCI := map[string]jsontext.Value{}
			if name, ok := ci["name"]; ok {
				allowedCI["name"] = name
			}
			if ver, ok := ci["version"]; ok {
				allowedCI["version"] = ver
			}
			if len(allowedCI) > 0 {
				scannedClientInfo = marshal(allowedCI)
				out["clientInfo"] = scannedClientInfo
			}
		}
	}
	return marshal(out), scannedClientInfo
}

// allowlistDiscoverParams reconstructs server/discover params keeping only stripped _meta.clientCapabilities.
func allowlistDiscoverParams(params jsontext.Value) jsontext.Value {
	var raw map[string]jsontext.Value
	if params == nil || unmarshal(params, &raw) != nil {
		return jsontext.Value(`{}`)
	}
	metaRaw, ok := raw["_meta"]
	if !ok || metaRaw.Kind() != '{' {
		return jsontext.Value(`{}`)
	}
	var meta map[string]jsontext.Value
	if unmarshal(metaRaw, &meta) != nil {
		return jsontext.Value(`{}`)
	}
	allowedMeta := map[string]jsontext.Value{}
	if v, ok := meta[mcp.MetaProtocolVersion]; ok {
		allowedMeta[mcp.MetaProtocolVersion] = v
	}
	if caps, ok := meta[mcp.MetaClientCapabilities]; ok {
		if c, err := mcp.StripCapabilities(caps); err == nil {
			allowedMeta[mcp.MetaClientCapabilities] = c
		}
	}
	if len(allowedMeta) == 0 {
		return jsontext.Value(`{}`)
	}
	return marshal(map[string]jsontext.Value{"_meta": marshal(allowedMeta)})
}

package gateway

import (
	"context"
	"encoding/json/jsontext"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// Scanning of non-tool request content (PROXY D8c; THREAT_MODEL TM-15). An agent that cannot put a secret into a
// tool argument can still put it into a prompt argument, a completion value, or the answer to an upstream MRTR
// request; those carry the same DLP, taint and injection scan as tool arguments.
//
// The scan is fail-closed: a detector error blocks the request, exactly as it does on the tools/call path (D14).

// nonToolPayload picks the content of a non-tool request that is scanned as request data (PROXY D8c, D5b):
//
//	prompts/get         params.arguments
//	completion/complete params.argument.value and params.context.arguments
//
// It returns nil when the request carries no free-form content of its own.
func nonToolPayload(method string, params jsontext.Value) jsontext.Value {
	if params == nil || params.Kind() != '{' {
		return nil
	}
	var p map[string]jsontext.Value
	if unmarshal(params, &p) != nil {
		return nil
	}
	switch method {
	case "prompts/get":
		if a, ok := p["arguments"]; ok && a.Kind() == '{' {
			return a
		}
	case "completion/complete":
		out := map[string]jsontext.Value{}
		if arg, ok := p["argument"]; ok && arg.Kind() == '{' {
			var a map[string]jsontext.Value
			if unmarshal(arg, &a) == nil {
				if v, ok := a["value"]; ok {
					out["value"] = v
				}
			}
		}
		if ctxv, ok := p["context"]; ok && ctxv.Kind() == '{' {
			var c map[string]jsontext.Value
			if unmarshal(ctxv, &c) == nil {
				if a, ok := c["arguments"]; ok {
					out["context"] = a
				}
			}
		}
		if len(out) == 0 {
			return nil
		}
		return marshal(out)
	}
	return nil
}

// inputResponses returns params.inputResponses (the client's answer to an upstream MRTR request, PROXY D5b) or nil.
func inputResponses(params jsontext.Value) jsontext.Value {
	if params == nil || params.Kind() != '{' {
		return nil
	}
	var p map[string]jsontext.Value
	if unmarshal(params, &p) != nil {
		return nil
	}
	v, ok := p["inputResponses"]
	if !ok || len(v) == 0 || string(v) == "null" {
		return nil
	}
	return v
}

// scanRequestPayload runs the request detectors over one payload and decides with the given facts (PROXY D8c). The
// returned verdict is BLOCK when the content must not go upstream; ok is false when a detector failed, which also
// blocks (fail closed, PROXY D14).
func (g *Gateway) scanRequestPayload(ctx context.Context, rc *reqCtx, facts core.ToolFacts, payload jsontext.Value) (core.Verdict, []core.Signal, bool) {
	dctx := detect.Context{Snap: rc.snap, Agent: rc.agent, ToolNames: g.pins.Names(),
		Facts: facts, Session: g.sessionView(g.securityScope(rc.principal)), Now: g.d.Now(), AgentID: rc.principal.AgentID}
	res, err := g.d.Detect.Request(ctx, payload, dctx)
	if err != nil {
		// A payload the detectors cannot read must not leave the broker (PROXY D14).
		return core.Verdict{Outcome: core.Block, Agent: core.AgentExplanation{Code: "availability.detector_timeout",
				Reason: "The request could not be inspected, so it was not sent.", Hint: "Retry the request."}},
			[]core.Signal{{ID: "availability.detector_timeout", Family: core.FamilyAvailability, PValue: 1, Rule: "request/scan"}}, false
	}
	if res.Truncated {
		signals := append([]core.Signal(nil), res.Signals...)
		hasTrunc := false
		for _, s := range signals {
			if s.ID == "availability.scan_truncated" {
				hasTrunc = true
				break
			}
		}
		if !hasTrunc {
			signals = append(signals, core.Signal{ID: "availability.scan_truncated", Family: core.FamilyAvailability,
				Score: 1, PValue: 1, Hard: true, Rule: "fields/caps"})
		}
		return core.Verdict{
			Outcome:       core.Block,
			Contributions: []core.Contribution{{Signal: "availability.scan_truncated", Share: 1}},
			Agent: core.AgentExplanation{Code: "availability.scan_truncated",
				Reason: "The request was too large to inspect completely, so it was blocked.",
				Hint:   "Reduce the size of the request."},
		}, signals, false
	}
	if res.MLFailed != nil {
		return core.Verdict{
			Outcome:       core.Block,
			Contributions: []core.Contribution{{Signal: "availability.detector_timeout", Share: 1}},
			Agent: core.AgentExplanation{Code: "availability.ml_timeout",
				Reason: "The security classifier timed out on a request payload, so it was blocked.",
				Hint:   "Retry the request shortly."},
		}, res.Signals, false
	}
	flows := rc.snap.EvaluateFlows(policy.FlowRequest{AgentID: rc.principal.AgentID, ToolName: facts.Tool,
		CarriedClasses: res.CarriedClasses, DestinationExternal: res.External})
	// This payload is a request side channel: like a tool argument, it must carry no Hard signal and no data-flow
	// violation, whatever the tool's own declared effect (THREAT_MODEL TM-15). A non-tool request has no approval
	// path, so STEP_UP is refused as well: the content is never sent.
	v := g.d.Decide.Decide(decide.Facts{Phase: decide.Request, AgentID: rc.principal.AgentID,
		Tool:    core.ToolFacts{Tool: facts.Tool, Effect: core.EffectExternal, Class: facts.Class, SinkClass: facts.SinkClass},
		Signals: res.Signals, Session: dctx.Session, External: res.External,
		Policy: decide.PolicyFacts{Static: core.AllowWithMonitoring, Flow: flows.Outcome, FlowRules: flows.DeterminingRules}})
	if v.Outcome >= core.StepUpValidation {
		if v.Agent.Code == "" {
			v.Agent.Code = "exfiltration"
		}
		// A non-tool request is refused, so the verdict says BLOCK even when the table raised STEP_UP: the agent
		// must not read a STEP_UP answer as "an approval might make this work".
		v.Outcome = core.Block
		if v.Agent.Reason == "" || v.Agent.Hint == "" || v.Agent.Code == "exfiltration" {
			v.Agent.Reason = "This request content is not allowed to leave the broker."
			v.Agent.Hint = "Remove the sensitive value from the request and try again."
		}
		return v, res.Signals, false
	}
	return v, res.Signals, true
}

// guardNonToolContent scans a non-tool payload before it is forwarded and refuses the request when it is blocked
// (PROXY D8c, THREAT_MODEL TM-15). ok=false means the caller must stop; the refusal is already written.
func (g *Gateway) guardNonToolContent(ctx context.Context, rc *reqCtx, out Responder, facts core.ToolFacts, payload jsontext.Value) bool {
	if payload == nil {
		return true
	}
	v, signals, ok := g.scanRequestPayload(ctx, rc, facts, payload)
	if ok {
		return true
	}
	// A non-tool refusal changes no session state, so the record carries the scope's unchanged score in both
	// fields rather than an unexplained zero after it.
	trust := g.trustScore(g.securityScope(rc.principal))
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindCallRefused, Verdict: &v, Outcome: core.OutcomeRefused,
		Signals: signals, TrustBefore: trust, TrustAfter: trust,
		Tool: &core.AuditTool{Name: facts.Tool, Effect: facts.Effect, Class: facts.Class, ArgsSHA256: sha(payload),
			ArgsShape: argsShape(payload)}})
	g.refuseVerdict(ctx, rc, out, v)
	return false
}

// guardInputResponses scans the client's answer to an upstream MRTR request before it is forwarded (PROXY D5b,
// THREAT_MODEL TM-15). The answer is request data on a tools/call, so a refusal uses that method's own shape: an
// isError result the model can read (PROXY D9), not the -33003 non-tool error.
func (g *Gateway) guardInputResponses(ctx context.Context, c *call, out Responder) bool {
	payload := inputResponses(c.rc.msg.Params)
	if payload == nil {
		return true
	}
	v, signals, ok := g.scanRequestPayload(ctx, c.rc, c.facts, payload)
	if ok {
		return true
	}
	c.verdict = v
	c.signals = append(c.signals, signals...)
	c.refusedPayload = payload
	g.finishRefused(ctx, c, out)
	return false
}

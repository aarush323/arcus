package decide

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aarush323/zscalerthon/internal/core"
)

// Phase of a decision.
type Phase uint8

// Phases.
const (
	Request Phase = iota
	Response
)

// PolicyFacts are the policy results for one call (POLICY §2.4, §4.4).
type PolicyFacts struct {
	Static       core.Outcome   // Evaluate (steps 1–8): Allow, AllowWithMonitoring, StepUpValidation or Block
	StaticRules  []core.RuleRef // determining rules of Evaluate
	Flow         core.Outcome   // EvaluateFlows (step 9) on the classes the content carries
	FlowRules    []core.RuleRef // determining rules of EvaluateFlows
	MaxStepUps   int            // agent.max_step_ups_per_session (0 = no cap)
	MaxCalls     int            // agent.max_calls_per_session (0 = no cap)
	RevealSecret bool           // allow-rule reveal_secrets for this tool (response phase)
	Impact       float64        // tool impact_override (0 = use the table)
	OrgName      string         // org.name display name for agent-facing text ("" = neutral wording)
}

// LeafScore is one result leaf's fused injection evidence (response phase).
type LeafScore struct {
	Path     string
	Score    float64
	Tripwire bool
	Bytes    int
}

// Facts are everything one decision depends on (DECISIONS §1).
type Facts struct {
	Phase    Phase
	AgentID  string
	Tool     core.ToolFacts
	Policy   PolicyFacts
	Signals  []core.Signal
	Session  core.SessionView
	External bool // the call's destination is outside the organisation (DETECT §6 sink check)

	// Response phase.
	Leaves        []LeafScore
	FreeTextBytes int
	HasSecrets    bool
	// Channel is the tool's source_type (DETECT §3), which selects the per-channel response thresholds (TM-06).
	// Empty means ChannelOther.
	Channel core.Channel
}

// Engine decides with fixed tables.
type Engine struct{ t Tables }

// New binds the tables (DECISIONS §1).
func New(t Tables) *Engine { return &Engine{t: t} }

// Tables returns the bound tables.
func (e *Engine) Tables() Tables { return e.t }

// Decide returns the verdict for f.
func (e *Engine) Decide(f Facts) core.Verdict {
	if f.Phase == Response {
		return e.response(f)
	}
	return e.request(f)
}

// band names a trust score's band (DECISIONS §5).
func (e *Engine) band(score float64) string {
	tp := e.t.Trust
	switch {
	case score >= tp.High:
		return "high"
	case score >= tp.Low:
		return "normal"
	case score >= tp.Quarantine:
		return "low"
	}
	return "quarantined"
}

func (e *Engine) request(f Facts) core.Verdict {
	v := core.Verdict{Outcome: core.Allow}
	v.Rules = append(slices.Clone(f.Policy.StaticRules), f.Policy.FlowRules...)

	// Row 1: static policy BLOCK is final.
	if f.Policy.Static == core.Block {
		v.Outcome = core.Block
		e.finish(&v, f, "policy")
		return v
	}
	// Row 1b: data-flow rule on the classes this call's content carries.
	floor := f.Policy.Flow
	if floor == core.Block {
		v.Outcome = core.Block
		e.finish(&v, f, "flow")
		return v
	}
	// Row 1c: the agent's per-session call budget is spent.
	if f.Policy.MaxCalls > 0 && f.Session.TotalCalls >= f.Policy.MaxCalls {
		v.Outcome = core.Block
		v.Rules = append(v.Rules, maxCallsRule(f.Policy.MaxCalls))
		e.finish(&v, f, "session")
		return v
	}
	// Row 2: Hard signals.
	if s, ok := e.hardBlock(f); ok {
		v.Outcome = core.Block
		v.Contributions = []core.Contribution{{Signal: s.ID, Share: 1, Where: s.Where}}
		e.finish(&v, f, "hard")
		return v
	}
	// Row 3: policy STEP-UP / MONITOR floor.
	policyFloor := core.Stricter(floor, f.Policy.Static)

	// Row 4: scored risk.
	v.Risk, v.Contributions = e.risk(f)
	zone := e.zone(v.Risk)
	if zone == core.StepUpValidation && policyFloor < core.StepUpValidation && narrowStepUpExempt(f.Tool) {
		zone = core.AllowWithMonitoring // narrow STEP-UP: reads of Public/Internal data go to MONITOR
	}
	// Trust softening (DECISIONS §5) applies to the scored zone only, before context raises, so more evidence can
	// never produce a lower outcome: never for Hard signals, Restricted data, admin effects or policy step-ups.
	if zone == core.StepUpValidation && policyFloor < core.StepUpValidation && e.band(f.Session.Trust.Score()) == "high" &&
		f.Tool.Class < core.Restricted && f.Tool.Effect != core.EffectAdmin && !anyHard(f.Signals) {
		zone = core.AllowWithMonitoring
		v.ContextRaises = append(v.ContextRaises, "trust_softened")
	}
	out := core.Stricter(policyFloor, zone)

	// Row 5: context raises, capped at STEP-UP (DECISIONS §4).
	out = e.contextRaises(f, out, &v)

	// Row 7: approval-fatigue cap.
	if out == core.StepUpValidation && f.Policy.MaxStepUps > 0 && f.Session.StepUps >= f.Policy.MaxStepUps {
		out = core.Block
		v.Contributions = append([]core.Contribution{{Signal: "abuse.stepup_cap", Share: 1}}, v.Contributions...)
		v.ContextRaises = append(v.ContextRaises, "stepup_cap")
	}
	v.Outcome = out
	e.finish(&v, f, "scored")
	return v
}

// maxCallsRule is the rule reported when an agent has spent its whole call budget for the session
// (agent.max_calls_per_session).
func maxCallsRule(maxCalls int) core.RuleRef {
	return core.RuleRef{
		ID:          "session.max_calls_exceeded",
		Outcome:     core.Block,
		Reason:      fmt.Sprintf("The session call budget for this agent is spent (max %d).", maxCalls),
		Remediation: "Finish the task with the results you already have, or start a new session with a fresh budget.",
		Taxonomy:    []string{"OWASP-LLM10", "OWASP-ASI02"},
	}
}

// hardBlock implements DECISIONS §2 row 2.
func (e *Engine) hardBlock(f Facts) (core.Signal, bool) {
	egressOrWrite := f.External || f.Tool.Effect == core.EffectWrite || f.Tool.Effect == core.EffectAdmin
	for _, s := range f.Signals {
		if !s.Hard {
			continue
		}
		id := string(s.ID)
		switch {
		case id == "exfil.canary", id == "escalation.self_grant", id == "escalation.cross_agent", id == "availability.scan_truncated", strings.HasPrefix(id, "integrity."):
			return s, true
		case (id == "exfil.tainted_value" || id == "exfil.secret") && f.External:
			return s, true
		case id == "injection.structural_tripwire" && egressOrWrite:
			return s, true
		}
	}
	return core.Signal{}, false
}

// risk is the leaky noisy-OR over family-weighted signal scores times the impact (DECISIONS §3).
// Signals of one family on the same field are merged with max first.
func (e *Engine) risk(f Facts) (float64, []core.Contribution) {
	type key struct {
		fam  core.Family
		path string
	}
	best := map[key]core.Signal{}
	for _, s := range f.Signals {
		path := ""
		if len(s.Where) > 0 {
			path = s.Where[0].Path
		}
		k := key{s.Family, path}
		if cur, ok := best[k]; !ok || s.Score > cur.Score {
			best[k] = s
		}
	}
	keep := 1 - e.t.Leak
	var parts []core.Contribution
	for _, s := range best {
		w := e.t.Weights[s.Family] * float64(s.Score)
		if w <= 0 {
			continue
		}
		keep *= 1 - min(w, 1)
		parts = append(parts, core.Contribution{Signal: s.ID, Share: w, Where: s.Where})
	}
	p := 1 - keep
	impact := f.Policy.Impact
	if impact <= 0 {
		impact = e.impact(f.Tool)
	}
	r := p * impact
	normalise(parts)
	return r, parts
}

func (e *Engine) impact(t core.ToolFacts) float64 {
	row, ok := e.t.Impact[t.Effect]
	if !ok {
		return 1
	}
	return row[min(int(t.Class), 3)]
}

func (e *Engine) zone(r float64) core.Outcome {
	switch {
	case r >= e.t.TBlock:
		return core.Block
	case r >= e.t.TStepUp:
		return core.StepUpValidation
	case r >= e.t.TMonitor:
		return core.AllowWithMonitoring
	}
	return core.Allow
}

func anyHard(ss []core.Signal) bool {
	for _, s := range ss {
		if s.Hard {
			return true
		}
	}
	return false
}

func narrowStepUpExempt(t core.ToolFacts) bool {
	return t.Effect == core.EffectRead && t.Class <= core.Internal
}

func (e *Engine) contextRaises(f Facts, out core.Outcome, v *core.Verdict) core.Outcome {
	raise := func(name string) {
		if out < core.StepUpValidation {
			out++
			v.ContextRaises = append(v.ContextRaises, name)
		}
	}
	egressOrAdmin := f.External || f.Tool.Effect == core.EffectAdmin
	if f.Session.UntrustedContent && egressOrAdmin {
		raise("untrusted_content")
	}
	band := e.band(f.Session.Trust.Score())
	if (band == "low" || band == "quarantined") && f.Tool.Effect != core.EffectRead {
		raise("low_trust")
	}
	if band == "quarantined" && f.Tool.Effect == core.EffectAdmin {
		out = core.Block
		v.ContextRaises = append(v.ContextRaises, "quarantined_admin")
	}
	if f.External && out < core.StepUpValidation {
		for _, s := range f.Signals {
			if (s.ID == "exfil.tainted_copy" || s.ID == "exfil.tainted_paraphrase") && s.Class == core.Restricted {
				out = core.StepUpValidation
				v.ContextRaises = append(v.ContextRaises, "restricted_taint")
				break
			}
		}
	}
	return out
}

func (e *Engine) response(f Facts) core.Verdict {
	v := core.Verdict{Outcome: core.Allow, Action: core.ActionPass}
	if f.Tool.Class >= core.Confidential {
		v.Action = core.ActionPassLabel
	}
	for _, s := range f.Signals {
		if strings.HasPrefix(string(s.ID), "integrity.") || s.ID == "availability.scan_truncated" {
			v.Outcome, v.Action = core.Block, core.ActionWithhold
			v.Contributions = []core.Contribution{{Signal: s.ID, Share: 1, Where: s.Where}}
			cause := "integrity"
			if s.ID == "availability.scan_truncated" {
				cause = "availability"
			}
			e.finish(&v, f, cause)
			return v
		}
	}
	quarBytes, tripLeaves := 0, 0
	maxScore := 0.0
	labelT, quarT := e.t.ResponseThresholds(f.Channel)
	for _, l := range f.Leaves {
		maxScore = max(maxScore, l.Score)
		if l.Tripwire {
			tripLeaves++
		}
		if l.Tripwire || l.Score >= quarT {
			v.QuarantinePaths = append(v.QuarantinePaths, l.Path)
			quarBytes += l.Bytes
		}
	}
	v.Risk = maxScore
	switch {
	case tripLeaves >= 3:
		v.Outcome, v.Action, v.QuarantinePaths = core.Block, core.ActionWithhold, nil
	case f.FreeTextBytes > 0 && quarBytes*2 >= f.FreeTextBytes && len(v.QuarantinePaths) > 0 &&
		!hasCleanSiblingRecord(f.Leaves, v.QuarantinePaths):
		v.Outcome, v.Action, v.QuarantinePaths = core.Block, core.ActionWithhold, nil
	case len(v.QuarantinePaths) > 0:
		v.Outcome, v.Action = core.AllowWithMonitoring, core.ActionSanitize
	case maxScore >= labelT:
		v.Outcome, v.Action = core.AllowWithMonitoring, core.ActionPassLabel
	}
	if f.HasSecrets && !f.Policy.RevealSecret && v.Action != core.ActionWithhold {
		v.RedactSecrets = true
		v.Action = core.ActionSanitize
		v.Outcome = core.Stricter(v.Outcome, core.AllowWithMonitoring)
	}
	if v.Outcome >= core.AllowWithMonitoring && maxScore >= labelT {
		v.Delta.MarkUntrusted = true
	}
	if f.Tool.TrustSource == core.Untrusted {
		v.Delta.MarkUntrusted = true
	}
	for _, s := range f.Signals {
		if s.Family == core.FamilyInjection && float64(s.Score) >= labelT {
			v.Contributions = append(v.Contributions, core.Contribution{Signal: s.ID, Share: float64(s.Score), Where: s.Where})
		}
	}
	normalise(v.Contributions)
	e.finish(&v, f, "response")
	return v
}

// hasCleanSiblingRecord reports whether a multi-record result holds at least one record with no quarantined leaf,
// so the poisoned records can be removed field by field instead of withholding the whole reply. A result whose
// leaves sit in one record, or outside any record, keeps the whole-reply withhold rule: only a clean sibling record
// is worth delivering (DETECT §5, TM-06).
func hasCleanSiblingRecord(leaves []LeafScore, quarPaths []string) bool {
	quarantined := make(map[string]struct{}, len(quarPaths))
	for _, p := range quarPaths {
		quarantined[p] = struct{}{}
	}
	records := make(map[string]struct{}, len(leaves))
	dirty := make(map[string]struct{}, len(quarPaths))
	for _, l := range leaves {
		rec := recordKey(l.Path)
		if rec == "" {
			continue
		}
		records[rec] = struct{}{}
		if _, bad := quarantined[l.Path]; bad {
			dirty[rec] = struct{}{}
		}
	}
	return len(records) >= 2 && len(dirty) < len(records)
}

// recordKey names the record a leaf path belongs to: the path up to and including its last array element, so
// `$.content[0].text` names `$.content[0]` while `$.content[0].text#json$.emails[1].body` names
// `$.content[0].text#json$.emails[1]`. A leaf outside any array names no record ("").
func recordKey(path string) string {
	key := ""
	for i := 0; i < len(path); i++ {
		if path[i] != '[' {
			continue
		}
		j := i + 1
		for j < len(path) && path[j] >= '0' && path[j] <= '9' {
			j++
		}
		if j > i+1 && j < len(path) && path[j] == ']' {
			key = path[:j+1]
			i = j
		}
	}
	return key
}

func normalise(parts []core.Contribution) {
	sum := 0.0
	for _, p := range parts {
		sum += p.Share
	}
	if sum == 0 {
		return
	}
	for i := range parts {
		parts[i].Share /= sum
	}
	slices.SortFunc(parts, func(a, b core.Contribution) int {
		switch {
		case a.Share > b.Share:
			return -1
		case a.Share < b.Share:
			return 1
		}
		return strings.Compare(string(a.Signal), string(b.Signal))
	})
}

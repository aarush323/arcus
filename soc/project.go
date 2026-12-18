// Package soc implements the read-only SOC dashboard for the ZeroTrust MCP
// security broker (techspec/SOC.md).
//
// Everything the dashboard exposes is an explicit projection of an audit
// record: no raw arguments, results, tokens or secrets are ever served. The
// view types in this file are the complete JSON allowlist of the HTTP API.
package soc

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/aarush323/zscalerthon/internal/audit"
)

// Trust bands in milli-points (techspec/DECISIONS.md §5).
const (
	BandHigh   = 800
	BandNormal = 500
	BandLow    = 300
)

// knownFamilies are the detector families from core.Family. SignalRef stores a
// detector/rule id rather than a family, so the threat map normalises the
// family name out of the (already redacted) signal id/detector.
var knownFamilies = []string{
	"injection", "exfiltration", "abuse", "escalation", "integrity", "evasion", "availability",
}

// Event is the safe projection used by the live feed and the SSE stream.
type Event struct {
	StepUpOutcome    string            `json:"step_up_outcome,omitempty"`
	MatchedRules     []string          `json:"matched_rules,omitempty"`
	LatencyUS        int64             `json:"latency_us,omitempty"`
	Seq              int64             `json:"seq"`
	TS               string            `json:"ts"`
	Kind             string            `json:"kind"`
	EventType        string            `json:"event_type"`
	Agent            string            `json:"agent"`
	Tool             string            `json:"tool"`
	Server           string            `json:"server,omitempty"`
	Decision         string            `json:"decision"`
	Outcome          string            `json:"outcome"`
	ResponseAction   string            `json:"response_action"`
	TopSignal        string            `json:"top_signal"`
	RiskMilli        int               `json:"risk_milli"`
	TrustBeforeMilli int               `json:"trust_before_milli"`
	TrustMilli       int               `json:"trust_milli"`
	SignalCount      int               `json:"signal_count"`
	Quarantined      bool              `json:"quarantined"`
	Summary          string            `json:"summary,omitempty"`
	ArgsPreview      map[string]string `json:"args_preview,omitempty"`
	RedactedEntities []string          `json:"redacted_entities,omitempty"`
}

// ToolView is the structural, DLP-scrubbed description of a tool call. ArgsShape
// contains leaf types and lengths; ArgsPreview carries DLP-redacted previews
// re-scrubbed by the SOC's DLP engine so raw secrets or PII are never served.
type ToolView struct {
	Name          string            `json:"name"`
	Server        string            `json:"server,omitempty"`
	Effect        string            `json:"effect"`
	ResourceClass string            `json:"resource_class"`
	ResourceURI   string            `json:"resource_uri"`
	DefHash       string            `json:"def_hash"`
	ArgsShape     map[string]string `json:"args_shape"`
	ArgsPreview   map[string]string `json:"args_preview,omitempty"`
}

// SignalView is one detector finding plus the (redacted) field paths it
// touched. EvidenceSummary is the audit record's deterministic template note.
type SignalView struct {
	ID              string   `json:"id"`
	Detector        string   `json:"detector"`
	Stage           string   `json:"stage"`
	ScoreMilli      int      `json:"score_milli"`
	OWASP           string   `json:"owasp"`
	ATLAS           string   `json:"atlas"`
	EvidenceSummary string   `json:"evidence_summary"`
	FieldPaths      []string `json:"field_paths"`
}

// ExplanationView is the deterministic operator explanation from the record.
type ExplanationView struct {
	Summary     string `json:"summary"`
	Remediation string `json:"remediation"`
	TemplateID  string `json:"template_id"`
}

// PolicyView is the policy snapshot attached to the decision.
type PolicyView struct {
	BundleVersion int64    `json:"bundle_version"`
	BundleDigest  string   `json:"bundle_digest"`
	MatchedRules  []string `json:"matched_rules"`
}

// PolicyReloadView is the safe part of a policy reload record.
type PolicyReloadView struct {
	OldVersion      int64    `json:"old_version"`
	NewVersion      int64    `json:"new_version"`
	OldDigest       string   `json:"old_digest"`
	NewDigest       string   `json:"new_digest"`
	Trigger         string   `json:"trigger"`
	DurationUS      int64    `json:"duration_us"`
	PrivilegeChange string   `json:"privilege_change"`
	PrivilegeDiff   []string `json:"privilege_diff"`
	Error           string   `json:"error"`
	TS              string   `json:"ts"`
}

// StepUpView omits the approver identity; only the outcome and cost are shown.
type StepUpView struct {
	ApproverKind string `json:"approver_kind"`
	Outcome      string `json:"outcome"`
	LatencyUS    int64  `json:"latency_us"`
}

// StageView holds the per-stage latency microsecond counters.
type StageView struct {
	Frame      int64 `json:"frame"`
	Identity   int64 `json:"identity"`
	Protocol   int64 `json:"protocol"`
	Schema     int64 `json:"schema"`
	Policy     int64 `json:"policy"`
	ReqDetect  int64 `json:"req_detect"`
	Decide     int64 `json:"decide"`
	StepUp     int64 `json:"step_up"`
	Upstream   int64 `json:"upstream"`
	RespDetect int64 `json:"resp_detect"`
}

// ChainProofView exposes the cryptographic integrity digests linking one audit
// record to the tamper-evident SHA-256 chain without revealing any raw payloads.
type ChainProofView struct {
	RecordSHA256           string `json:"record_sha256,omitempty"`
	PrevRecordSHA256       string `json:"prev_record_sha256,omitempty"`
	ArgsDigestSHA256       string `json:"args_digest_sha256,omitempty"`
	ResultDigestSHA256     string `json:"result_digest_sha256,omitempty"`
	QuarantineDigestSHA256 string `json:"quarantine_digest_sha256,omitempty"`
	ToolPinSHA256          string `json:"tool_pin_sha256,omitempty"`
	PolicyBundleDigest     string `json:"policy_bundle_digest,omitempty"`
	MCPMethod              string `json:"mcp_method,omitempty"`
	UpstreamIsError        bool   `json:"upstream_is_error,omitempty"`
	Scheme                 string `json:"scheme,omitempty"`
}

// RedactionStepView describes how DLP/PII redaction ran on one argument field.
type RedactionStepView struct {
	FieldPath     string   `json:"field_path"`
	Shape         string   `json:"shape,omitempty"`
	Entities      []string `json:"entities,omitempty"`
	Action        string   `json:"action"`
	RedactedValue string   `json:"redacted_value,omitempty"`
}

// AgentResponseView shows what the calling agent actually received after
// broker enforcement (clean result, sanitized output, withheld marker, or refusal).
type AgentResponseView struct {
	Delivery         string            `json:"delivery"`
	UpstreamCalled   bool              `json:"upstream_called"`
	RedactionApplied bool              `json:"redaction_applied"`
	Quarantined      bool              `json:"quarantined"`
	Summary          string            `json:"summary"`
	ResultPreview    map[string]string `json:"result_preview,omitempty"`
	WireJSON         string            `json:"wire_json,omitempty"`
}

// RecordDetail is the complete safe projection of one audit record.
type RecordDetail struct {
	Seq              int64               `json:"seq"`
	TS               string              `json:"ts"`
	Kind             string              `json:"kind"`
	EventType        string              `json:"event_type"`
	Decision         string              `json:"decision"`
	Outcome          string              `json:"outcome"`
	ResponseAction   string              `json:"response_action"`
	Agent            string              `json:"agent"`
	RiskMilli        int                 `json:"risk_milli"`
	TrustBeforeMilli int                 `json:"trust_before_milli"`
	TrustMilli       int                 `json:"trust_milli"`
	LatencyUS        int64               `json:"latency_us"`
	FailMode         string              `json:"fail_mode"`
	ResultSHA256     string              `json:"result_sha256"`
	QuarantineSHA256 string              `json:"quarantine_sha256"`
	TaintLabels      []string            `json:"taint_labels"`
	RedactedEntities []string            `json:"redacted_entities,omitempty"`
	Tool             *ToolView           `json:"tool"`
	Explanation      ExplanationView     `json:"explanation"`
	Signals          []SignalView        `json:"signals"`
	Policy           PolicyView          `json:"policy"`
	PolicyReload     *PolicyReloadView   `json:"policy_reload"`
	StepUp           *StepUpView         `json:"step_up"`
	StageUS          StageView           `json:"stage_us"`
	ChainProof       *ChainProofView     `json:"chain_proof,omitempty"`
	RedactionSteps   []RedactionStepView `json:"redaction_steps,omitempty"`
	AgentResponse    *AgentResponseView  `json:"agent_response,omitempty"`
}

// OutcomeCounts is the decision mix for one agent and one time window.
type OutcomeCounts struct {
	Allow   int `json:"allow"`
	Monitor int `json:"monitor"`
	StepUp  int `json:"step_up"`
	Block   int `json:"block"`
	Info    int `json:"info"`
}

func (c *OutcomeCounts) add(decision string) {
	switch decision {
	case "ALLOW":
		c.Allow++
	case "ALLOW_WITH_MONITORING":
		c.Monitor++
	case "STEP_UP_VALIDATION":
		c.StepUp++
	case "BLOCK":
		c.Block++
	default:
		c.Info++
	}
}

// OutcomeWindow holds the per-agent decision mix for one window.
type OutcomeWindow struct {
	Label  string                   `json:"label"`
	Agents map[string]OutcomeCounts `json:"agents"`
	Total  OutcomeCounts            `json:"total"`
}

// TrustPoint is one trust observation for an agent.
type TrustPoint struct {
	Seq      int64    `json:"seq"`
	TS       string   `json:"ts"`
	Decision string   `json:"decision"`
	Before   int      `json:"before"`
	After    int      `json:"after"`
	Moved    bool     `json:"moved"`
	Signals  []string `json:"signals"`
}

// TrustSeries is the per-agent trust timeline plus the band lines.
type TrustSeries struct {
	Agents []string                `json:"agents"`
	Series map[string][]TrustPoint `json:"series"`
	Bands  map[string]int          `json:"bands"`
}

// ThreatGrid is a signal-family × agent heat map of counts.
type ThreatGrid struct {
	Families []string `json:"families"`
	Agents   []string `json:"agents"`
	Counts   [][]int  `json:"counts"`
	Total    int      `json:"total"`
}

// QuarantineItem is a withheld/sanitised result by hash only: never content.
type QuarantineItem struct {
	Seq    int64  `json:"seq"`
	TS     string `json:"ts"`
	Agent  string `json:"agent"`
	Tool   string `json:"tool"`
	SHA256 string `json:"sha256"`
	Reason string `json:"reason"`
}

// PolicyStatus is the loaded policy plus recent reload history.
type PolicyStatus struct {
	Version      int64              `json:"version"`
	Digest       string             `json:"digest"`
	LastReloadTS string             `json:"last_reload_ts"`
	LastReloadUS int64              `json:"last_reload_us"`
	History      []PolicyReloadItem `json:"history"`
}

// PolicyReloadItem is one entry in the reload history.
type PolicyReloadItem struct {
	Seq             int64    `json:"seq"`
	TS              string   `json:"ts"`
	OldVersion      int64    `json:"old_version"`
	NewVersion      int64    `json:"new_version"`
	OldDigest       string   `json:"old_digest"`
	NewDigest       string   `json:"new_digest"`
	Trigger         string   `json:"trigger"`
	DurationUS      int64    `json:"duration_us"`
	PrivilegeChange string   `json:"privilege_change"`
	PrivilegeDiff   []string `json:"privilege_diff,omitempty"`
	Error           string   `json:"error"`
}

// IntegrityStatus is the result of the same verifier zt-verify uses.
type IntegrityStatus struct {
	Status              string   `json:"status"`
	VerifiedSeq         int64    `json:"verified_seq"`
	HeadSeq             int64    `json:"head_seq"`
	RecordsChecked      int      `json:"records_checked"`
	CheckpointsVerified int      `json:"checkpoints_verified"`
	LatestCheckpointSeq int64    `json:"latest_checkpoint_seq"`
	LatestSigner        string   `json:"latest_signer"`
	LatestWitness       string   `json:"latest_witness"`
	WitnessCosigned     bool     `json:"witness_cosigned"`
	UnmatchedDispatches int      `json:"unmatched_dispatches"`
	AnchorVerified      bool     `json:"anchor_verified"`
	Classes             []string `json:"classes"`
	Detail              string   `json:"detail"`
	CheckedAt           string   `json:"checked_at"`
}

// StageLatency is one p50/p99 pair from the broker's read-only /metrics.
type StageLatency struct {
	Stage string `json:"stage"`
	P50US int64  `json:"p50_us"`
	P99US int64  `json:"p99_us"`
}

// LatencyStatus is the current (optional) metrics view.
type LatencyStatus struct {
	AuditWindow string         `json:"audit_window,omitempty"`
	Available   bool           `json:"available"`
	Source      string         `json:"source"`
	Detail      string         `json:"detail"`
	Stages      []StageLatency `json:"stages"`
}

// Summary is the single JSON document the page polls every five seconds.
type Summary struct {
	GeneratedAt string           `json:"generated_at"`
	HeadSeq     int64            `json:"head_seq"`
	RecordCount int              `json:"record_count"`
	Feed        []Event          `json:"feed"`
	Windows     []OutcomeWindow  `json:"windows"`
	Trust       TrustSeries      `json:"trust"`
	ThreatMap   ThreatGrid       `json:"threat_map"`
	Policy      PolicyStatus     `json:"policy"`
	Integrity   IntegrityStatus  `json:"integrity"`
	Latency     LatencyStatus    `json:"latency"`
	Quarantine  []QuarantineItem `json:"quarantine"`
}

// projectEvent reduces a record to the handful of fields the feed displays.
func projectEvent(r audit.Record) Event {
	top := ""
	if len(r.Signals) > 0 {
		top = r.Signals[0].ID
		if top == "" {
			top = r.Signals[0].Detector
		}
	}
	tool, server := "", ""
	var argsPreview map[string]string
	var redactedEntities []string
	if r.Tool != nil {
		tool = r.Tool.Name
		server = r.Tool.Server
		argsPreview, redactedEntities = scrubArgsPreview(r.Tool.ArgsRedacted, 4, 96)
	}
	redactedEntities = mergeEntities(redactedEntities, extractSignalEntities(r.Signals))
	approval := ""
	if r.StepUp != nil {
		approval = r.StepUp.Outcome
	}
	return Event{
		StepUpOutcome: approval,
		MatchedRules:  r.Policy.MatchedRules, LatencyUS: r.LatencyUS,
		Seq:              r.Seq,
		TS:               r.TS,
		Kind:             r.Kind,
		EventType:        r.EventType,
		Agent:            r.Principal.AgentID,
		Tool:             tool,
		Server:           server,
		Decision:         r.Decision,
		Outcome:          r.Outcome,
		ResponseAction:   r.ResponseAction,
		TopSignal:        top,
		RiskMilli:        r.RiskMilli,
		TrustBeforeMilli: r.TrustBeforeMilli,
		TrustMilli:       r.TrustMilli,
		SignalCount:      len(r.Signals),
		Quarantined:      r.QuarantineSHA256 != "",
		Summary:          truncateRunesSOC(r.Explanation.Summary, 140),
		ArgsPreview:      argsPreview,
		RedactedEntities: redactedEntities,
	}
}

// projectRecord builds the detail view for /api/record/<seq>. The token JTI,
// key ID, session, trace/span IDs, OCSF view and redacted argument previews
// are intentionally not projected.
func projectRecord(r audit.Record) RecordDetail {
	d := RecordDetail{
		Seq:              r.Seq,
		TS:               r.TS,
		Kind:             r.Kind,
		EventType:        r.EventType,
		Decision:         r.Decision,
		Outcome:          r.Outcome,
		ResponseAction:   r.ResponseAction,
		Agent:            r.Principal.AgentID,
		RiskMilli:        r.RiskMilli,
		TrustBeforeMilli: r.TrustBeforeMilli,
		TrustMilli:       r.TrustMilli,
		LatencyUS:        r.LatencyUS,
		FailMode:         r.FailModeTriggered,
		ResultSHA256:     r.ResultSHA256,
		QuarantineSHA256: r.QuarantineSHA256,
		TaintLabels:      nonNilStrings(r.TaintLabels),
		Explanation: ExplanationView{
			Summary:     r.Explanation.Summary,
			Remediation: r.Explanation.Remediation,
			TemplateID:  r.Explanation.TemplateID,
		},
		Signals: make([]SignalView, 0, len(r.Signals)),
		Policy: PolicyView{
			BundleVersion: r.Policy.BundleVersion,
			BundleDigest:  r.Policy.BundleDigest,
			MatchedRules:  nonNilStrings(r.Policy.MatchedRules),
		},
		StageUS: StageView{
			Frame:      r.StageUS.Frame,
			Identity:   r.StageUS.Identity,
			Protocol:   r.StageUS.Protocol,
			Schema:     r.StageUS.Schema,
			Policy:     r.StageUS.Policy,
			ReqDetect:  r.StageUS.ReqDetect,
			Decide:     r.StageUS.Decide,
			StepUp:     r.StageUS.StepUp,
			Upstream:   r.StageUS.Upstream,
			RespDetect: r.StageUS.RespDetect,
		},
	}
	var redactedEntities []string
	if r.Tool != nil {
		shape := make(map[string]string, len(r.Tool.ArgsShape))
		for path, shapeDesc := range r.Tool.ArgsShape {
			shape[path] = shapeDesc
		}
		var preview map[string]string
		preview, redactedEntities = scrubArgsPreview(r.Tool.ArgsRedacted, 0, 256)
		d.Tool = &ToolView{
			Name:          r.Tool.Name,
			Server:        r.Tool.Server,
			Effect:        r.Tool.Effect,
			ResourceClass: r.Tool.ResourceClass,
			ResourceURI:   r.Tool.ResourceURI,
			DefHash:       r.Tool.DefHash,
			ArgsShape:     shape,
			ArgsPreview:   preview,
		}
	}
	d.RedactedEntities = mergeEntities(redactedEntities, extractSignalEntities(r.Signals))
	for _, s := range r.Signals {
		d.Signals = append(d.Signals, SignalView{
			ID:              s.ID,
			Detector:        s.Detector,
			Stage:           s.Stage,
			ScoreMilli:      s.ScoreMilli,
			OWASP:           s.OWASP,
			ATLAS:           s.ATLAS,
			EvidenceSummary: s.EvidenceSummary,
			FieldPaths:      signalFieldPaths(r, s),
		})
	}
	if r.PolicyReload != nil {
		d.PolicyReload = &PolicyReloadView{
			OldVersion:      r.PolicyReload.OldVersion,
			NewVersion:      r.PolicyReload.NewVersion,
			OldDigest:       r.PolicyReload.OldDigest,
			NewDigest:       r.PolicyReload.NewDigest,
			Trigger:         r.PolicyReload.Trigger,
			DurationUS:      r.PolicyReload.DurationUS,
			PrivilegeChange: r.PolicyReload.PrivilegeChange,
			PrivilegeDiff:   nonNilStrings(r.PolicyReload.PrivilegeDiff),
			Error:           r.PolicyReload.Error,
			TS:              r.TS,
		}
	}
	if r.StepUp != nil {
		d.StepUp = &StepUpView{
			ApproverKind: r.StepUp.ApproverKind,
			Outcome:      r.StepUp.Outcome,
			LatencyUS:    r.StepUp.LatencyUS,
		}
	}
	d.ChainProof = buildChainProof(r)
	if d.Tool != nil {
		d.RedactionSteps = buildRedactionSteps(d.Tool.ArgsShape, d.Tool.ArgsPreview)
	}
	resultPrev, resultEnts := scrubArgsPreview(r.ResultRedacted, 0, 512)
	if len(resultEnts) > 0 {
		d.RedactedEntities = mergeEntities(d.RedactedEntities, resultEnts)
	}
	d.AgentResponse = buildAgentResponse(r, resultPrev, d.RedactedEntities)
	return d
}

func buildChainProof(r audit.Record) *ChainProofView {
	cp := &ChainProofView{
		ResultDigestSHA256:     r.ResultSHA256,
		QuarantineDigestSHA256: r.QuarantineSHA256,
		PolicyBundleDigest:     r.Policy.BundleDigest,
		MCPMethod:              r.MCPMethod,
		UpstreamIsError:        r.UpstreamIsError,
		Scheme:                 "RFC 8785 Canonical JSON · SHA-256 Chain · Ed25519 Witness Checkpoint",
	}
	if !r.Hash.IsZero() {
		cp.RecordSHA256 = r.Hash.String()
	}
	if r.PrevHash != nil && !r.PrevHash.IsZero() {
		cp.PrevRecordSHA256 = r.PrevHash.String()
	} else if r.Seq <= 1 {
		cp.PrevRecordSHA256 = "GENESIS (initial chain record)"
	}
	if r.Tool != nil {
		cp.ArgsDigestSHA256 = r.Tool.ArgsSHA256
		cp.ToolPinSHA256 = r.Tool.DefHash
	}
	return cp
}

func buildRedactionSteps(shape, preview map[string]string) []RedactionStepView {
	keySet := make(map[string]struct{}, len(shape)+len(preview))
	for k := range shape {
		keySet[k] = struct{}{}
	}
	for k := range preview {
		keySet[k] = struct{}{}
	}
	if len(keySet) == 0 {
		return nil
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	steps := make([]RedactionStepView, 0, len(keys))
	for _, k := range keys {
		val, hasPrev := preview[k]
		var ents []string
		if hasPrev {
			seen := make(map[string]struct{})
			for _, m := range reRedactedTag.FindAllStringSubmatch(val, -1) {
				if len(m) > 1 && m[1] != "" {
					if _, ok := seen[m[1]]; !ok {
						seen[m[1]] = struct{}{}
						ents = append(ents, m[1])
					}
				}
			}
			slices.Sort(ents)
		}
		action := "SHAPE_ONLY"
		if hasPrev {
			if len(ents) > 0 || strings.Contains(val, "[redacted]") {
				action = "DLP_MASKED"
			} else {
				action = "CLEAN_PASS"
			}
		}
		steps = append(steps, RedactionStepView{
			FieldPath:     k,
			Shape:         shape[k],
			Entities:      ents,
			Action:        action,
			RedactedValue: val,
		})
	}
	return steps
}

func buildAgentResponse(r audit.Record, resultPrev map[string]string, redactedEnts []string) *AgentResponseView {
	upstreamCalled := r.Outcome == "executed" || r.StageUS.Upstream > 0
	quarantined := r.QuarantineSHA256 != ""
	redactionApplied := len(redactedEnts) > 0 || r.ResponseAction == "sanitize" || r.ResponseAction == "withhold" || quarantined

	isSystem := r.Kind != "call_completed" && r.Kind != "call_refused" && r.Kind != "call_dispatched"
	if isSystem {
		return nil
	}

	ar := &AgentResponseView{
		UpstreamCalled:   upstreamCalled,
		RedactionApplied: redactionApplied,
		Quarantined:      quarantined,
		ResultPreview:    resultPrev,
	}

	toolName := ""
	if r.Tool != nil {
		toolName = r.Tool.Name
	}
	topSig := ""
	if len(r.Signals) > 0 {
		topSig = r.Signals[0].ID
		if topSig == "" {
			topSig = r.Signals[0].Detector
		}
	}

	var envelope map[string]any
	switch {
	case r.Decision == "BLOCK" && !upstreamCalled:
		ar.Delivery = "refused_pre_exec"
		ar.Summary = "Blocked pre-execution. Upstream MCP tool was never invoked; agent received a structured broker refusal."
		reason := r.Explanation.Summary
		if reason == "" {
			reason = "Tool call refused by Arcus security broker."
		}
		envelope = map[string]any{
			"jsonrpc": "2.0",
			"result": map[string]any{
				"isError": true,
				"content": []map[string]any{{
					"type": "text",
					"text": "[ARCUS BLOCKED PRE-EXEC] " + reason,
				}},
				"_arcus": map[string]any{
					"decision":          "BLOCK",
					"upstream_executed": false,
					"tool":              toolName,
					"matched_rules":     nonNilStrings(r.Policy.MatchedRules),
					"top_signal":        topSig,
					"redacted_entities": nonNilStrings(redactedEnts),
				},
			},
		}
	case r.ResponseAction == "withhold" || (r.Decision == "BLOCK" && upstreamCalled):
		ar.Delivery = "withheld"
		ar.Summary = "Upstream response failed post-execution inspection and was withheld into the quarantine vault; raw output was never delivered to the agent."
		envelope = map[string]any{
			"jsonrpc": "2.0",
			"result": map[string]any{
				"isError": true,
				"content": []map[string]any{{
					"type": "text",
					"text": "[QUARANTINED: tool result withheld by Arcus security broker" + formatReasonSuffix(topSig) + "]",
				}},
				"_arcus": map[string]any{
					"decision":          r.Decision,
					"response_action":   "withhold",
					"quarantine_sha256": r.QuarantineSHA256,
					"taint_labels":      nonNilStrings(r.TaintLabels),
				},
			},
		}
	case r.ResponseAction == "sanitize":
		ar.Delivery = "sanitized_and_delivered"
		ar.Summary = "Upstream response contained untrusted/sensitive spans. Broker sanitized & purified the payload inline, quarantined the raw original, and delivered the safe result."
		content := any("[SANITIZED & PURIFIED BY BROKER — sensitive/injected spans replaced]")
		if len(resultPrev) > 0 {
			content = resultPrev
		}
		envelope = map[string]any{
			"jsonrpc": "2.0",
			"result": map[string]any{
				"isError": false,
				"content": content,
				"_arcus": map[string]any{
					"decision":          r.Decision,
					"response_action":   "sanitize",
					"result_sha256":     r.ResultSHA256,
					"quarantine_sha256": r.QuarantineSHA256,
					"taint_labels":      nonNilStrings(r.TaintLabels),
				},
			},
		}
	case r.UpstreamIsError || r.Outcome == "upstream_error" || r.Outcome == "timeout":
		ar.Delivery = "upstream_error"
		ar.Summary = "Upstream MCP tool returned an error or timed out; broker sanitized upstream error details before replying to the agent."
		envelope = map[string]any{
			"jsonrpc": "2.0",
			"error": map[string]any{
				"code":    -32000,
				"message": "Upstream tool error (sanitized by broker)",
				"data":    map[string]any{"outcome": r.Outcome, "tool": toolName},
			},
		}
	default:
		ar.Delivery = "delivered"
		ar.Summary = "Tool executed and passed all request & response guards; clean output was delivered to the agent."
		content := any(map[string]any{
			"status":        "delivered_clean",
			"result_sha256": r.ResultSHA256,
			"note":          "Enable ZT_AUDIT_INCLUDE_REDACTED_ARGS=true for live redacted response field previews",
		})
		if len(resultPrev) > 0 {
			content = resultPrev
		}
		envelope = map[string]any{
			"jsonrpc": "2.0",
			"result": map[string]any{
				"isError": false,
				"content": content,
				"_arcus": map[string]any{
					"decision":        r.Decision,
					"response_action": r.ResponseAction,
					"result_sha256":   r.ResultSHA256,
					"taint_labels":    nonNilStrings(r.TaintLabels),
				},
			},
		}
	}
	if raw, err := json.MarshalIndent(envelope, "", "  "); err == nil {
		ar.WireJSON = string(raw)
	}
	return ar
}

func formatReasonSuffix(sig string) string {
	if sig == "" {
		return ""
	}
	return ", reason: " + sig
}

// signalFieldPaths returns the safe field paths a signal is associated with:
// argument leaf paths for request signals, taint labels for response signals.
func signalFieldPaths(r audit.Record, s audit.SignalRef) []string {
	var paths []string
	if s.Stage == "request" && r.Tool != nil {
		for path := range r.Tool.ArgsShape {
			paths = append(paths, path)
		}
	} else if s.Stage == "response" {
		paths = append(paths, r.TaintLabels...)
	}
	return nonNilStrings(paths)
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func extractSignalEntities(signals []audit.SignalRef) []string {
	if len(signals) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	add := func(ent string) {
		if ent == "" {
			return
		}
		if _, ok := seen[ent]; ok {
			return
		}
		seen[ent] = struct{}{}
		out = append(out, ent)
	}
	for _, s := range signals {
		for _, tok := range strings.FieldsFunc(s.EvidenceSummary+" "+s.ID+" "+s.Detector, func(r rune) bool {
			return r == ' ' || r == ',' || r == ';' || r == '(' || r == ')' || r == '[' || r == ']' || r == '"' || r == '\''
		}) {
			if strings.HasPrefix(tok, "pii:") {
				add(strings.ToUpper(strings.TrimPrefix(tok, "pii:")))
			} else if strings.HasPrefix(tok, "secret:") {
				add("SECRET:" + strings.TrimPrefix(tok, "secret:"))
			} else if strings.HasPrefix(tok, "canary:") {
				add("CANARY")
			}
		}
	}
	slices.Sort(out)
	return out
}

func mergeEntities(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, v := range list {
			if v == "" {
				continue
			}
			if _, ok := seen[v]; ok {
				continue
			}
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return out
}

// familyOf normalises the (already redacted) signal id/detector into one of
// the core detector families, falling back to the detector id itself.
func familyOf(s audit.SignalRef) string {
	hay := strings.ToLower(s.ID + " " + s.Detector + " " + s.Stage)
	for _, f := range knownFamilies {
		if strings.Contains(hay, f) {
			return f
		}
	}
	hints := []struct {
		needle string
		family string
	}{
		{"dlp", "exfiltration"}, {"secret", "exfiltration"}, {"exfil", "exfiltration"},
		{"prompt", "injection"}, {"inject", "injection"}, {"poison", "injection"},
		{"escalat", "escalation"}, {"privilege", "escalation"}, {"evad", "evasion"},
		{"obfusc", "evasion"}, {"avail", "availability"}, {"flood", "availability"},
		{"integrity", "integrity"}, {"tamper", "integrity"}, {"abuse", "abuse"},
	}
	for _, h := range hints {
		if strings.Contains(hay, h.needle) {
			return h.family
		}
	}
	if s.Detector != "" {
		return s.Detector
	}
	if s.ID != "" {
		return s.ID
	}
	return "other"
}

// Package soc implements the read-only SOC dashboard for the ZeroTrust MCP
// security broker (techspec/SOC.md).
//
// Everything the dashboard exposes is an explicit projection of an audit
// record: no raw arguments, results, tokens or secrets are ever served. The
// view types in this file are the complete JSON allowlist of the HTTP API.
package soc

import (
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
	StepUpOutcome    string   `json:"step_up_outcome,omitempty"`
	MatchedRules     []string `json:"matched_rules,omitempty"`
	LatencyUS        int64    `json:"latency_us,omitempty"`
	Seq              int64    `json:"seq"`
	TS               string   `json:"ts"`
	Kind             string   `json:"kind"`
	EventType        string   `json:"event_type"`
	Agent            string   `json:"agent"`
	Tool             string   `json:"tool"`
	Server           string   `json:"server,omitempty"`
	Decision         string   `json:"decision"`
	Outcome          string   `json:"outcome"`
	ResponseAction   string   `json:"response_action"`
	TopSignal        string   `json:"top_signal"`
	RiskMilli        int      `json:"risk_milli"`
	TrustBeforeMilli int      `json:"trust_before_milli"`
	TrustMilli       int      `json:"trust_milli"`
	SignalCount      int      `json:"signal_count"`
	Quarantined      bool     `json:"quarantined"`
}

// ToolView is the structural, redacted description of a tool call. ArgsShape
// contains leaf types and lengths only; args_redacted is deliberately omitted.
type ToolView struct {
	Name          string            `json:"name"`
	Server        string            `json:"server,omitempty"`
	Effect        string            `json:"effect"`
	ResourceClass string            `json:"resource_class"`
	ResourceURI   string            `json:"resource_uri"`
	DefHash       string            `json:"def_hash"`
	ArgsShape     map[string]string `json:"args_shape"`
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

// RecordDetail is the complete safe projection of one audit record.
type RecordDetail struct {
	Seq              int64             `json:"seq"`
	TS               string            `json:"ts"`
	Kind             string            `json:"kind"`
	EventType        string            `json:"event_type"`
	Decision         string            `json:"decision"`
	Outcome          string            `json:"outcome"`
	ResponseAction   string            `json:"response_action"`
	Agent            string            `json:"agent"`
	RiskMilli        int               `json:"risk_milli"`
	TrustBeforeMilli int               `json:"trust_before_milli"`
	TrustMilli       int               `json:"trust_milli"`
	LatencyUS        int64             `json:"latency_us"`
	FailMode         string            `json:"fail_mode"`
	ResultSHA256     string            `json:"result_sha256"`
	QuarantineSHA256 string            `json:"quarantine_sha256"`
	TaintLabels      []string          `json:"taint_labels"`
	Tool             *ToolView         `json:"tool"`
	Explanation      ExplanationView   `json:"explanation"`
	Signals          []SignalView      `json:"signals"`
	Policy           PolicyView        `json:"policy"`
	PolicyReload     *PolicyReloadView `json:"policy_reload"`
	StepUp           *StepUpView       `json:"step_up"`
	StageUS          StageView         `json:"stage_us"`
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
	if r.Tool != nil {
		tool = r.Tool.Name
		server = r.Tool.Server
	}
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
	if r.Tool != nil {
		shape := make(map[string]string, len(r.Tool.ArgsShape))
		for path, shapeDesc := range r.Tool.ArgsShape {
			shape[path] = shapeDesc
		}
		d.Tool = &ToolView{
			Name:          r.Tool.Name,
			Server:        r.Tool.Server,
			Effect:        r.Tool.Effect,
			ResourceClass: r.Tool.ResourceClass,
			ResourceURI:   r.Tool.ResourceURI,
			DefHash:       r.Tool.DefHash,
			ArgsShape:     shape,
		}
	}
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
	return d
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

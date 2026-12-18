// Package audit implements the tamper-evident audit log, RFC 8785 canonicalization,
// SHA-256 hash chain, RFC 6962 Merkle tree, C2SP signed checkpoints, witness client,
// OCSF projection, and multi-segment verifier (techspec/AUDIT.md).
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/aarush323/zscalerthon/internal/core"
)

const (
	// SchemaVersion is the audit record schema version (AUDIT D1).
	SchemaVersion = 1

	// MaxRecordBytes is the maximum size of a single JSONL audit record line (64 KiB, AUDIT D1).
	MaxRecordBytes = 64 << 10

	// DefaultProductVersion is the fallback broker version written into OCSF metadata.
	DefaultProductVersion = "0.1.0"
)

var reHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Hash is a SHA-256 digest encoded as 64 lowercase hex characters in JSON.
type Hash [sha256.Size]byte

// String returns the digest as 64 lowercase hex characters.
func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// IsZero reports whether h is the all-zero digest.
func (h Hash) IsZero() bool { return h == (Hash{}) }

// MarshalText writes the digest as lowercase hex.
func (h Hash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }

// UnmarshalText parses 64 lowercase hex characters and refuses anything else.
func (h *Hash) UnmarshalText(b []byte) error {
	if !reHash.Match(b) {
		return fmt.Errorf("hash %q is not 64 lowercase hex characters", b)
	}
	_, err := hex.Decode(h[:], b)
	return err
}

// ParseHash parses a 64-char lowercase hex string into a Hash.
func ParseHash(s string) (Hash, error) {
	var h Hash
	if err := h.UnmarshalText([]byte(s)); err != nil {
		return Hash{}, err
	}
	return h, nil
}

// PrincipalRef identifies the calling agent without storing raw tokens (AUDIT D1).
type PrincipalRef struct {
	AgentID   string `json:"agent_id"`
	TokenJTI  string `json:"token_jti"`
	TokenKID  string `json:"token_kid"`
	SessionID string `json:"session_id"`
}

// ToolRef describes the targeted tool without storing raw arguments (AUDIT D1).
type ToolRef struct {
	Name          string            `json:"name"`
	Server        string            `json:"server,omitempty"`
	DefHash       string            `json:"def_hash"`
	Effect        string            `json:"effect"`
	ResourceClass string            `json:"resource_class"`
	ResourceURI   string            `json:"resource_uri"`
	ArgsSHA256    string            `json:"args_sha256"`
	ArgsShape     map[string]string `json:"args_shape"`
	ArgsRedacted  map[string]string `json:"args_redacted"`
}

// PolicyRef captures the policy snapshot version, digest, and matched rules (AUDIT D1).
type PolicyRef struct {
	BundleVersion int64    `json:"bundle_version"`
	BundleDigest  string   `json:"bundle_digest"`
	MatchedRules  []string `json:"matched_rules"`
}

// SignalRef is a single detector finding in strict-integer canonical form (AUDIT D1).
type SignalRef struct {
	ID              string `json:"id"`
	Detector        string `json:"detector"`
	Stage           string `json:"stage"`
	ScoreMilli      int    `json:"score_milli"`
	OWASP           string `json:"owasp"`
	ATLAS           string `json:"atlas"`
	EvidenceSummary string `json:"evidence_summary"`
}

// ExplanationRef carries deterministic template explanations (AUDIT D1).
type ExplanationRef struct {
	Summary     string `json:"summary"`
	Remediation string `json:"remediation"`
	TemplateID  string `json:"template_id"`
}

// StepUpRef summarizes a step-up approval exchange (AUDIT D1).
type StepUpRef struct {
	ApproverKind string `json:"approver_kind"`
	ApproverID   string `json:"approver_id"`
	Outcome      string `json:"outcome"`
	LatencyUS    int64  `json:"latency_us"`
}

// PolicyReloadRef records a policy bundle reload attempt (AUDIT D1, POLICY §5.5).
type PolicyReloadRef struct {
	OldVersion      int64    `json:"old_version"`
	NewVersion      int64    `json:"new_version"`
	OldDigest       string   `json:"old_digest"`
	NewDigest       string   `json:"new_digest"`
	SignerKeyID     string   `json:"signer_key_id"`
	Trigger         string   `json:"trigger"`
	DurationUS      int64    `json:"duration_us"`
	PrivilegeChange string   `json:"privilege_change"`
	PrivilegeDiff   []string `json:"privilege_diff"`
	Error           string   `json:"error"`
}

// StageTiming records per-stage latencies in integer microseconds (AUDIT D1).
type StageTiming struct {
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

// RotateRef binds a new segment to the rotated predecessor segment (AUDIT D1, D5).
type RotateRef struct {
	PrevFile       string `json:"prev_file"`
	PrevFileSHA256 string `json:"prev_file_sha256"`
	PrevLastSeq    int64  `json:"prev_last_seq"`
}

// Record is one tamper-evident audit log entry (AUDIT D1).
// Every field except Hash is covered by the RFC 8785 canonical SHA-256 chain.
// No floating-point values are permitted anywhere in the record.
type Record struct {
	SchemaVersion     int               `json:"schema_version"`
	Seq               int64             `json:"seq"`
	ID                string            `json:"id"`
	DecisionID        string            `json:"decision_id"`
	EventType         string            `json:"event_type"`
	TS                string            `json:"ts"`
	TimeMS            int64             `json:"time_ms"`
	Kind              string            `json:"kind"`
	BrokerID          string            `json:"broker_id"`
	TraceID           string            `json:"trace_id"`
	SpanID            string            `json:"span_id"`
	PrevHash          *Hash             `json:"prev_hash"`
	Principal         PrincipalRef      `json:"principal"`
	Server            string            `json:"server,omitempty"`
	MCPMethod         string            `json:"mcp_method"`
	Tool              *ToolRef          `json:"tool"`
	Policy            PolicyRef         `json:"policy"`
	Decision          string            `json:"decision"`
	Outcome           string            `json:"outcome"`
	UpstreamIsError   bool              `json:"upstream_is_error"`
	ResponseAction    string            `json:"response_action"`
	RiskMilli         int               `json:"risk_milli"`
	TrustBeforeMilli  int               `json:"trust_before_milli"`
	TrustMilli        int               `json:"trust_milli"`
	ArtefactDigests   map[string]string `json:"artefact_digests"`
	PolicyReload      *PolicyReloadRef  `json:"policy_reload"`
	Signals           []SignalRef       `json:"signals"`
	Explanation       ExplanationRef    `json:"explanation"`
	StepUp            *StepUpRef        `json:"step_up"`
	ResultSHA256      string            `json:"result_sha256"`
	ResultRedacted    map[string]string `json:"result_redacted,omitempty"`
	QuarantineSHA256  string            `json:"quarantine_sha256"`
	TaintLabels       []string          `json:"taint_labels"`
	LatencyUS         int64             `json:"latency_us"`
	StageUS           StageTiming       `json:"stage_us"`
	FailModeTriggered string            `json:"fail_mode_triggered"`
	Rotate            *RotateRef        `json:"rotate"`
	OCSF              OCSFView          `json:"ocsf"`
	Hash              Hash              `json:"hash"`
}

// BuildRecord constructs a normalized Record (without Hash) from core.AuditInput.
func BuildRecord(
	in core.AuditInput,
	seq int64,
	prevHash *Hash,
	now time.Time,
	brokerID string,
	productVersion string,
	includeRedactedArgs bool,
) (Record, error) {
	if !in.At.IsZero() {
		now = in.At
	}
	now = now.UTC()
	if productVersion == "" {
		productVersion = DefaultProductVersion
	}

	recID, err := newRecordID()
	if err != nil {
		return Record{}, fmt.Errorf("generate record id: %w", err)
	}

	decision := "INFO"
	responseAction := ""
	riskMilli := 0
	matchedRules := []string{}
	var explanation ExplanationRef
	if in.Verdict != nil {
		decision = in.Verdict.Outcome.String()
		responseAction = string(in.Verdict.Action)
		riskMilli = clampMilli(in.Verdict.Risk)
		explanation = ExplanationRef{
			Summary:     in.Verdict.Operator.Summary,
			Remediation: in.Verdict.Operator.Remediation,
			TemplateID:  in.Verdict.Operator.TemplateID,
		}
		if len(in.Verdict.Rules) > 0 {
			matchedRules = make([]string, 0, len(in.Verdict.Rules))
			for _, r := range in.Verdict.Rules {
				if r.ID != "" {
					matchedRules = append(matchedRules, r.ID)
				}
			}
		}
	}

	stage := "request"
	if in.Kind == core.KindCallCompleted && responseAction != "" {
		stage = "response"
	} else if in.Kind == core.KindMCPEvent || in.Kind == core.KindPolicyReload || in.Kind == core.KindRotate || in.Kind == core.KindFrameDrops {
		stage = ""
	}

	signals := make([]SignalRef, 0, len(in.Signals))
	for _, s := range in.Signals {
		owasp, atlas := splitTaxonomy(s.Taxonomy)
		detector := s.Rule
		if detector == "" {
			detector = string(s.Family)
		}
		signals = append(signals, SignalRef{
			ID:              string(s.ID),
			Detector:        detector,
			Stage:           stage,
			ScoreMilli:      clampMilli(float64(s.Score)),
			OWASP:           owasp,
			ATLAS:           atlas,
			EvidenceSummary: s.Note,
		})
	}
	slices.SortFunc(signals, func(a, b SignalRef) int {
		if c := strings.Compare(a.ID, b.ID); c != 0 {
			return c
		}
		return strings.Compare(a.Detector, b.Detector)
	})

	taint := make([]string, len(in.TaintLabels))
	copy(taint, in.TaintLabels)
	slices.Sort(taint)

	var toolRef *ToolRef
	if in.Tool != nil {
		toolRef = &ToolRef{
			Name:          in.Tool.Name,
			Server:        in.Tool.Server,
			DefHash:       in.Tool.DefHash,
			Effect:        string(in.Tool.Effect),
			ResourceClass: in.Tool.Class.String(),
			ResourceURI:   in.Tool.ResourceURI,
			ArgsSHA256:    in.Tool.ArgsSHA256,
			ArgsShape:     sanitizeStringMap(in.Tool.ArgsShape),
		}
		if includeRedactedArgs && len(in.Tool.ArgsRedacted) > 0 {
			toolRef.ArgsRedacted = sanitizeStringMap(in.Tool.ArgsRedacted)
		}
	}

	var stepUpRef *StepUpRef
	if in.StepUp != nil {
		outcome := "denied"
		if in.StepUp.Approved {
			outcome = "approved"
		}
		stepUpRef = &StepUpRef{
			ApproverKind: in.StepUp.ApproverKind,
			ApproverID:   in.StepUp.ApproverID,
			Outcome:      outcome,
			LatencyUS:    in.StepUp.LatencyUS,
		}
	}

	var reloadRef *PolicyReloadRef
	if in.PolicyReload != nil {
		diff := make([]string, len(in.PolicyReload.PrivilegeDiff))
		copy(diff, in.PolicyReload.PrivilegeDiff)
		reloadRef = &PolicyReloadRef{
			OldVersion:      in.PolicyReload.OldVersion,
			NewVersion:      in.PolicyReload.NewVersion,
			OldDigest:       in.PolicyReload.OldDigest,
			NewDigest:       in.PolicyReload.NewDigest,
			SignerKeyID:     in.PolicyReload.SignerKeyID,
			Trigger:         in.PolicyReload.Trigger,
			DurationUS:      in.PolicyReload.DurationUS,
			PrivilegeChange: in.PolicyReload.PrivilegeChange,
			PrivilegeDiff:   diff,
			Error:           in.PolicyReload.Error,
		}
	}

	rec := Record{
		SchemaVersion: SchemaVersion,
		Seq:           seq,
		ID:            recID,
		DecisionID:    in.DecisionID,
		EventType:     in.EventType,
		TS:            now.Format(time.RFC3339Nano),
		TimeMS:        now.UnixMilli(),
		Kind:          string(in.Kind),
		BrokerID:      brokerID,
		TraceID:       in.TraceID,
		SpanID:        in.SpanID,
		PrevHash:      prevHash,
		Principal: PrincipalRef{
			AgentID:   in.Principal.AgentID,
			TokenJTI:  in.Principal.TokenID,
			TokenKID:  in.Principal.KeyID,
			SessionID: in.Principal.Scope.Key,
		},
		Server:    in.Server,
		MCPMethod: in.MCPMethod,
		Tool:      toolRef,
		Policy: PolicyRef{
			BundleVersion: in.PolicyVersion,
			BundleDigest:  in.PolicyDigest,
			MatchedRules:  matchedRules,
		},
		Decision:         decision,
		Outcome:          string(in.Outcome),
		UpstreamIsError:  in.UpstreamIsError,
		ResponseAction:   responseAction,
		RiskMilli:        riskMilli,
		TrustBeforeMilli: clampMilli(in.TrustBefore),
		TrustMilli:       clampMilli(in.TrustAfter),
		ArtefactDigests:  sanitizeStringMap(in.ArtefactDigests),
		PolicyReload:     reloadRef,
		Signals:          signals,
		Explanation:      explanation,
		StepUp:           stepUpRef,
		ResultSHA256:     digestOrEmpty(in.ResultSHA256),
		QuarantineSHA256: digestOrEmpty(in.QuarantineSHA),
		TaintLabels:      taint,
		LatencyUS:        in.LatencyUS,
		StageUS: StageTiming{
			Frame:      in.Stages.Frame,
			Identity:   in.Stages.Identity,
			Protocol:   in.Stages.Protocol,
			Schema:     in.Stages.Schema,
			Policy:     in.Stages.Policy,
			ReqDetect:  in.Stages.ReqDetect,
			Decide:     in.Stages.Decide,
			StepUp:     in.Stages.StepUp,
			Upstream:   in.Stages.Upstream,
			RespDetect: in.Stages.RespDetect,
		},
		FailModeTriggered: in.FailMode,
	}

	if includeRedactedArgs && len(in.ResultRedacted) > 0 {
		rec.ResultRedacted = sanitizeStringMap(in.ResultRedacted)
	}
	rec.OCSF = BuildOCSF(rec, productVersion)
	if err := validateRecordUTF8(rec); err != nil {
		return Record{}, err
	}
	return rec, nil
}

// digestOrEmpty keeps a SHA-256 hex digest written by the gateway and drops anything else, so a record's
// result_sha256 and quarantine_sha256 are either a 64-character lowercase digest or "" (AUDIT D1).
func digestOrEmpty(s string) string {
	if !reHash.MatchString(s) {
		return ""
	}
	return s
}

func newRecordID() (string, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	return "rec_" + u.String(), nil
}

func clampMilli(v float64) int {
	if math.IsNaN(v) || v <= 0 {
		return 0
	}
	if v >= 1 {
		return 1000
	}
	return int(math.Round(v * 1000))
}

func splitTaxonomy(tax []string) (owasp, atlas string) {
	var ow, at []string
	for _, t := range tax {
		if strings.HasPrefix(t, "AML.") || strings.HasPrefix(t, "ATLAS") {
			at = append(at, t)
		} else if t != "" {
			ow = append(ow, t)
		}
	}
	return strings.Join(ow, ","), strings.Join(at, ",")
}

// sanitizeStringMap returns a non-nil copy whose keys conform to [A-Za-z0-9_]+
// so strict JSON validation (AUDIT D2) never fails on dotted or slashed filenames.
func sanitizeStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[sanitizeKey(k)] = v
	}
	return out
}

func sanitizeKey(k string) string {
	if k == "" {
		return "_"
	}
	var b strings.Builder
	b.Grow(len(k))
	for i := 0; i < len(k); i++ {
		c := k[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// validateRecordUTF8 rejects any invalid UTF-8 string before encoding/json can silently
// replace invalid bytes with U+FFFD (AUDIT D2, D9 case 5).
func validateRecordUTF8(r Record) error {
	check := func(name, s string) error {
		if !utf8.ValidString(s) {
			return fmt.Errorf("field %s contains invalid UTF-8", name)
		}
		return nil
	}
	pairs := [][2]string{
		{"id", r.ID}, {"decision_id", r.DecisionID}, {"event_type", r.EventType},
		{"ts", r.TS}, {"kind", r.Kind}, {"broker_id", r.BrokerID},
		{"trace_id", r.TraceID}, {"span_id", r.SpanID},
		{"principal.agent_id", r.Principal.AgentID}, {"principal.token_jti", r.Principal.TokenJTI},
		{"principal.token_kid", r.Principal.TokenKID}, {"principal.session_id", r.Principal.SessionID},
		{"mcp_method", r.MCPMethod}, {"policy.bundle_digest", r.Policy.BundleDigest},
		{"decision", r.Decision}, {"outcome", r.Outcome}, {"response_action", r.ResponseAction},
		{"explanation.summary", r.Explanation.Summary}, {"explanation.remediation", r.Explanation.Remediation},
		{"explanation.template_id", r.Explanation.TemplateID},
		{"result_sha256", r.ResultSHA256}, {"quarantine_sha256", r.QuarantineSHA256},
		{"fail_mode_triggered", r.FailModeTriggered},
	}
	for _, p := range pairs {
		if err := check(p[0], p[1]); err != nil {
			return err
		}
	}
	for _, rule := range r.Policy.MatchedRules {
		if err := check("policy.matched_rules", rule); err != nil {
			return err
		}
	}
	for _, label := range r.TaintLabels {
		if err := check("taint_labels", label); err != nil {
			return err
		}
	}
	for k, v := range r.ArtefactDigests {
		if err := check("artefact_digests.key", k); err != nil {
			return err
		}
		if err := check("artefact_digests.val", v); err != nil {
			return err
		}
	}
	if r.Tool != nil {
		for _, p := range [][2]string{
			{"tool.name", r.Tool.Name}, {"tool.def_hash", r.Tool.DefHash},
			{"tool.effect", r.Tool.Effect}, {"tool.resource_class", r.Tool.ResourceClass},
			{"tool.resource_uri", r.Tool.ResourceURI}, {"tool.args_sha256", r.Tool.ArgsSHA256},
		} {
			if err := check(p[0], p[1]); err != nil {
				return err
			}
		}
		for k, v := range r.Tool.ArgsShape {
			if err := check("tool.args_shape", k); err != nil {
				return err
			}
			if err := check("tool.args_shape", v); err != nil {
				return err
			}
		}
		for k, v := range r.Tool.ArgsRedacted {
			if err := check("tool.args_redacted", k); err != nil {
				return err
			}
			if err := check("tool.args_redacted", v); err != nil {
				return err
			}
		}
	}
	for _, s := range r.Signals {
		for _, p := range [][2]string{
			{"signals.id", s.ID}, {"signals.detector", s.Detector}, {"signals.stage", s.Stage},
			{"signals.owasp", s.OWASP}, {"signals.atlas", s.ATLAS}, {"signals.evidence_summary", s.EvidenceSummary},
		} {
			if err := check(p[0], p[1]); err != nil {
				return err
			}
		}
	}
	if r.StepUp != nil {
		for _, p := range [][2]string{
			{"step_up.approver_kind", r.StepUp.ApproverKind},
			{"step_up.approver_id", r.StepUp.ApproverID},
			{"step_up.outcome", r.StepUp.Outcome},
		} {
			if err := check(p[0], p[1]); err != nil {
				return err
			}
		}
	}
	if r.PolicyReload != nil {
		for _, p := range [][2]string{
			{"policy_reload.old_digest", r.PolicyReload.OldDigest},
			{"policy_reload.new_digest", r.PolicyReload.NewDigest},
			{"policy_reload.signer_key_id", r.PolicyReload.SignerKeyID},
			{"policy_reload.trigger", r.PolicyReload.Trigger},
			{"policy_reload.privilege_change", r.PolicyReload.PrivilegeChange},
			{"policy_reload.error", r.PolicyReload.Error},
		} {
			if err := check(p[0], p[1]); err != nil {
				return err
			}
		}
		for _, d := range r.PolicyReload.PrivilegeDiff {
			if err := check("policy_reload.privilege_diff", d); err != nil {
				return err
			}
		}
	}
	if r.Rotate != nil {
		if err := check("rotate.prev_file", r.Rotate.PrevFile); err != nil {
			return err
		}
		if err := check("rotate.prev_file_sha256", r.Rotate.PrevFileSHA256); err != nil {
			return err
		}
	}
	return nil
}

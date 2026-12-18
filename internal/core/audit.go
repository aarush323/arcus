package core

import "time"

// AuditKind is a record kind (AUDIT D1).
type AuditKind string

// Record kinds.
const (
	KindCallDispatched AuditKind = "call_dispatched"
	KindCallCompleted  AuditKind = "call_completed"
	KindCallRefused    AuditKind = "call_refused"
	KindMCPEvent       AuditKind = "mcp_event"
	KindPolicyReload   AuditKind = "policy_reload"
	KindRotate         AuditKind = "rotate"
	KindFrameDrops     AuditKind = "frame_drop_summary"
)

// CallOutcome is what happened to a call (AUDIT D1 `outcome`).
type CallOutcome string

// Call outcomes.
const (
	OutcomeNone               CallOutcome = ""
	OutcomeExecuted           CallOutcome = "executed"
	OutcomeRefused            CallOutcome = "refused"
	OutcomeUpstreamError      CallOutcome = "upstream_error"
	OutcomeClientDisconnected CallOutcome = "client_disconnected"
	OutcomeTimeout            CallOutcome = "timeout"
)

// AuditTool describes the tool of a call without its raw arguments (AUDIT D1 ToolRef).
type AuditTool struct {
	Name         string
	Server       string // upstream server label (populated in multi-MCP mode)
	DefHash      string
	Effect       Effect
	Class        Class
	ResourceURI  string
	ArgsSHA256   string
	ArgsShape    map[string]string // leaf path -> "<type:len=N>"
	ArgsRedacted map[string]string // optional redacted previews when ZT_AUDIT_INCLUDE_REDACTED_ARGS=true
}

// StepUpRecord is the step-up part of an audit record.
type StepUpRecord struct {
	ApproverKind string
	ApproverID   string
	Approved     bool
	LatencyUS    int64
}

// PolicyReloadRecord is the payload of a policy_reload record.
type PolicyReloadRecord struct {
	OldVersion, NewVersion int64
	OldDigest, NewDigest   string
	SignerKeyID            string
	Trigger                string // startup | sighup | poll
	DurationUS             int64
	PrivilegeChange        string   // narrowed | unchanged | expanded
	PrivilegeDiff          []string // expanded items
	Error                  string
}

// StageTimings are per-stage durations in microseconds (AUDIT D1 stage_us).
type StageTimings struct {
	Frame, Identity, Protocol, Schema, Policy, ReqDetect, Decide, StepUp, Upstream, RespDetect int64
}

// AuditInput is everything the pipeline hands the audit writer for one record (AUDIT D1).
// The writer adds seq, timestamps, prev_hash, hash and the OCSF projection.
type AuditInput struct {
	Kind            AuditKind
	EventType       string
	DecisionID      string
	At              time.Time
	TraceID, SpanID string
	Principal       Principal
	Server          string // upstream server label (populated in multi-MCP mode)
	MCPMethod       string
	Tool            *AuditTool
	PolicyVersion   int64
	PolicyDigest    string
	Verdict         *Verdict // nil for records without a decision
	Outcome         CallOutcome
	UpstreamIsError bool
	Signals         []Signal
	TrustBefore     float64
	TrustAfter      float64
	ArtefactDigests map[string]string
	StepUp          *StepUpRecord
	ResultSHA256    string
	ResultRedacted  map[string]string // optional DLP-redacted preview of final output delivered to agent
	QuarantineSHA   string
	TaintLabels     []string
	LatencyUS       int64
	Stages          StageTimings
	FailMode        string
	PolicyReload    *PolicyReloadRecord
}

// AuditReceipt confirms a durable append.
type AuditReceipt struct {
	Seq        int64
	DecisionID string
	Hash       [32]byte
}

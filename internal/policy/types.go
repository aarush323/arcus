// Package policy implements the ZeroTrust MCP policy schema, strict YAML decoder,
// DSSE Ed25519 signing/verification, static linter (L01-L10), pure in-memory evaluator,
// and atomic live-reload store (techspec/POLICY.md).
package policy

import (
	"errors"
	"net/netip"
	"regexp"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

// CurrentSchemaVersion is the supported policy YAML schema_version.
const CurrentSchemaVersion = 1

// MaxBundleBytes caps policy file reads to prevent memory exhaustion.
const MaxBundleBytes = 2 << 20 // 2 MiB

// Sentinel errors returned by decoding, validation, signature verification, and reloading.
var (
	ErrInvalidPolicy      = errors.New("invalid policy")
	ErrStalePolicyVersion = errors.New("stale policy version")
	ErrSignatureInvalid   = errors.New("invalid policy signature")
	ErrUnsignedPolicy     = errors.New("unsigned policy rejected")
)

// FailMode controls how ML detector timeouts/errors are handled (PROXY D14, PROXY_REVIEW F-04).
type FailMode string

const (
	FailOpenMonitor FailMode = "fail_open_monitor"
	FailClosedBlock FailMode = "fail_closed_block"
)

// ScanMode controls how passthrough MCP methods are inspected (PROXY D5).
type ScanMode string

const (
	ScanNone         ScanMode = "none"
	ScanParams       ScanMode = "params"
	ScanParamsResult ScanMode = "params+result"
)

// Valid reports whether m is a recognized scan mode.
func (m ScanMode) Valid() bool {
	switch m {
	case ScanNone, ScanParams, ScanParamsResult:
		return true
	}
	return false
}

// ValidSinkClass reports whether s is a valid sink_class value (POLICY §2.2).
func ValidSinkClass(s string) bool {
	switch s {
	case "none", "internal", "email", "web", "storage", "webhook", "iam", "payment", "ticket", "code":
		return true
	}
	return false
}

// ValidSourceType reports whether c is a valid tool source_type value (POLICY §2.2, DETECT §3).
func ValidSourceType(c core.Channel) bool {
	switch c {
	case core.ChannelEmail, core.ChannelWeb, core.ChannelFile, core.ChannelRecord, core.ChannelLog, core.ChannelOther:
		return true
	}
	return false
}

// ValidTrustSource reports whether t is a valid trust_source value.
func ValidTrustSource(t core.TrustSource) bool {
	return t == core.InternalTrusted || t == core.Untrusted
}

// Privilege change classifications for PolicyReloadRecord.PrivilegeChange.
const (
	PrivilegeUnchanged = "unchanged"
	PrivilegeNarrowed  = "narrowed"
	PrivilegeExpanded  = "expanded"
)

// ============================================================================
// Raw YAML Schema Types (decoded strictly with KnownFields(true))
// ============================================================================

// Bundle is the raw YAML representation of a policy bundle.
type Bundle struct {
	SchemaVersion      int                     `yaml:"schema_version"`
	BundleVersion      int64                   `yaml:"bundle_version"`
	BundleID           string                  `yaml:"bundle_id"`
	Description        string                  `yaml:"description"`
	Global             GlobalYAML              `yaml:"global"`
	Org                OrgYAML                 `yaml:"org"`
	PassthroughMethods []PassthroughMethodYAML `yaml:"passthrough_methods"`
	// Pins are the approved tool-definition hashes and the pinned server-instructions hash (PROXY D10, TM-09,
	// TM-25). A signed bundle is the only way to approve a changed definition without a restart.
	Pins      PinsYAML             `yaml:"pins"`
	Resources []ResourceYAML       `yaml:"resources"`
	Tools     map[string]ToolYAML  `yaml:"tools"`
	Agents    map[string]AgentYAML `yaml:"agents"`
}

// PinsYAML is the `pins:` block of a policy bundle.
type PinsYAML struct {
	// Instructions pins the upstream server's `instructions` text (TM-09). A later change is drift.
	Instructions string `yaml:"instructions,omitempty"`
	// Tools lists approved tool definitions. `tool` alone accepts that name from any server; `tool` + `server`
	// approves exactly that pair under `pins.alias` (TM-25). A name that two upstreams both expose, with no alias,
	// is ambiguous and stays fail-closed.
	Tools []PinYAML `yaml:"tools"`
}

// PinYAML approves one tool definition by the canonical SHA-256 of the whole `Tool` object.
type PinYAML struct {
	Tool        string `yaml:"tool"`
	Server      string `yaml:"server,omitempty"`
	SHA256      string `yaml:"sha256"`
	Alias       string `yaml:"alias,omitempty"`
	Description string `yaml:"description,omitempty"`
}

// PinClaim is one compiled entry of `pins.tools`: the approved definition hash of a tool, optionally bound to one
// upstream server and exposed under a broker alias (THREAT_MODEL TM-25).
type PinClaim struct {
	Tool   string `json:"tool"`
	Server string `json:"server,omitempty"`
	Alias  string `json:"alias,omitempty"`
	SHA256 string `json:"sha256"`
}

type GlobalYAML struct {
	DefaultAction          string `yaml:"default_action"`
	RequireSignedPins      bool   `yaml:"require_signed_pins"`
	TaintTTL               string `yaml:"taint_ttl"`
	MaxTaintedBytesPerSink int    `yaml:"max_tainted_bytes_per_sink"`
}

type OrgYAML struct {
	Name            string       `yaml:"name"`
	InternalDomains []string     `yaml:"internal_domains"`
	URLAllowlist    []string     `yaml:"url_allowlist"`
	Canaries        []CanaryYAML `yaml:"canaries"`
}

type CanaryYAML struct {
	ID     string `yaml:"id"`
	SHA256 string `yaml:"sha256"`
}

type PassthroughMethodYAML struct {
	Method   string `yaml:"method"`
	ScanMode string `yaml:"scan_mode"`
}

type ResourceYAML struct {
	ID             string   `yaml:"id"`
	URIPrefixes    []string `yaml:"uri_prefixes"`
	Classification string   `yaml:"classification"`
	Markers        []string `yaml:"markers"`
	OwnerRole      string   `yaml:"owner_role"`
	AllowedReaders []string `yaml:"allowed_readers"`
}

type ToolYAML struct {
	Family                string                    `yaml:"family"`
	Effect                string                    `yaml:"effect"`
	SinkClass             string                    `yaml:"sink_class"`
	SourceType            string                    `yaml:"source_type"`
	TrustSource           string                    `yaml:"trust_source"`
	Classification        string                    `yaml:"classification"`
	MaxClassification     string                    `yaml:"max_classification"`
	ClassificationByArg   []ClassificationByArgYAML `yaml:"classification_by_arg"`
	MaxTextRatio          float64                   `yaml:"max_text_ratio"`
	Destructive           bool                      `yaml:"destructive"`
	IrreversibleFinancial bool                      `yaml:"irreversible_financial"`
	PinSHA256             string                    `yaml:"pin_sha256"`
	ImpactOverride        float64                   `yaml:"impact_override"`
}

type ClassificationByArgYAML struct {
	ArgPath        string `yaml:"arg_path"`
	MatchPrefix    string `yaml:"match_prefix"`
	MatchRegex     string `yaml:"match_regex"`
	MatchBool      *bool  `yaml:"match_bool"`
	Classification string `yaml:"classification"`
}

type AgentYAML struct {
	DisplayName              string           `yaml:"display_name"`
	MaxResourceClass         string           `yaml:"max_resource_class"`
	AnalysesUntrustedContent bool             `yaml:"analyses_untrusted_content"`
	MaxStepUpsPerSession     int              `yaml:"max_step_ups_per_session"`
	MaxCallsPerSession       int              `yaml:"max_calls_per_session"` // 0 = no cap on the calls of one session
	AllowCompletion          bool             `yaml:"allow_completion"`
	AllowLogLevel            bool             `yaml:"allow_log_level"`
	Delegation               DelegationYAML   `yaml:"delegation"`
	TimeWindow               *TimeWindowYAML  `yaml:"time_window"`
	RateLimits               RateLimitsYAML   `yaml:"rate_limits"`
	AllowResources           []string         `yaml:"allow_resources"`
	AllowPrompts             []string         `yaml:"allow_prompts"`
	ForbidTools              []ForbidToolYAML `yaml:"forbid_tools"`
	AllowTools               []AllowToolYAML  `yaml:"allow_tools"`
	Flows                    []FlowRuleYAML   `yaml:"flows"`
}

type DelegationYAML struct {
	AllowOnBehalfOf    bool     `yaml:"allow_on_behalf_of"`
	AllowActAs         []string `yaml:"allow_act_as"`
	MaxDelegationDepth int      `yaml:"max_delegation_depth"`
}

type TimeWindowYAML struct {
	Start         string `yaml:"start"`
	End           string `yaml:"end"`
	TZ            string `yaml:"tz"`
	OutsideAction string `yaml:"outside_action"`
}

type RateBucket struct {
	PerMinute int `yaml:"per_minute"`
	Burst     int `yaml:"burst"`
}

type RateLimitsYAML struct {
	Read     RateBucket `yaml:"read"`
	Write    RateBucket `yaml:"write"`
	External RateBucket `yaml:"external"`
	Admin    RateBucket `yaml:"admin"`
}

type ForbidToolYAML struct {
	Tool        string   `yaml:"tool"`
	ID          string   `yaml:"id"`
	Reason      string   `yaml:"reason"`
	Remediation string   `yaml:"remediation"`
	Taxonomy    []string `yaml:"taxonomy"`
}

type AllowToolYAML struct {
	Tool                     string           `yaml:"tool"`
	ID                       string           `yaml:"id"`
	MaxResourceClass         string           `yaml:"max_resource_class"`
	RevealSecrets            bool             `yaml:"reveal_secrets"`
	RequireApprovalBoundArgs bool             `yaml:"require_approval_bound_args"`
	VerifyTrustedPayment     bool             `yaml:"verify_trusted_payment,omitempty"` // match an invoice read from a trusted source
	RateLimit                *RateBucket      `yaml:"rate_limit"`
	ArgRules                 []ArgRuleYAML    `yaml:"arg_rules"`
	ForbidWhen               []ForbidWhenYAML `yaml:"forbid_when"`
	StepUpWhen               []StepUpWhenYAML `yaml:"step_up_when"`
}

type ArgRuleYAML struct {
	ID                  string   `yaml:"id"`
	Path                string   `yaml:"path"`
	Required            bool     `yaml:"required"`
	MaxLen              *int     `yaml:"max_len"`
	MinLen              *int     `yaml:"min_len"`
	Regex               string   `yaml:"regex"`
	AllowedPrefixes     []string `yaml:"allowed_prefixes"`
	DeniedPrefixes      []string `yaml:"denied_prefixes"`
	Enum                []string `yaml:"enum"`
	ForbidWildcards     bool     `yaml:"forbid_wildcards"`
	InternalDomainsOnly bool     `yaml:"internal_domains_only"`
	URLAllowlistOnly    bool     `yaml:"url_allowlist_only"`
	MinNum              *float64 `yaml:"min_num"`
	MaxNum              *float64 `yaml:"max_num"`
	GtNum               *float64 `yaml:"gt_num"`
	LtNum               *float64 `yaml:"lt_num"`
	MaxItems            *int     `yaml:"max_items"`
	DeniedCIDRs         []string `yaml:"denied_cidrs"`
	Action              string   `yaml:"action"`
	Shadow              bool     `yaml:"shadow,omitempty"` // record a match but never decide on it (POLICY §4.4)
	Reason              string   `yaml:"reason"`
	Remediation         string   `yaml:"remediation"`
	Taxonomy            []string `yaml:"taxonomy"`
}

type ForbidWhenYAML struct {
	ID                     string   `yaml:"id"`
	WhenUntrustedContent   bool     `yaml:"when_untrusted_content"`
	RequireNoBoundApproval bool     `yaml:"require_no_bound_approval"`
	Action                 string   `yaml:"action"`
	Shadow                 bool     `yaml:"shadow,omitempty"`
	Reason                 string   `yaml:"reason"`
	Remediation            string   `yaml:"remediation"`
	Taxonomy               []string `yaml:"taxonomy"`
}

type StepUpWhenYAML struct {
	ID          string   `yaml:"id"`
	Always      bool     `yaml:"always"`
	ArgPath     string   `yaml:"arg_path"`
	GtNum       *float64 `yaml:"gt_num"`
	LtNum       *float64 `yaml:"lt_num"`
	MatchRegex  string   `yaml:"match_regex"`
	MatchBool   *bool    `yaml:"match_bool"`
	Shadow      bool     `yaml:"shadow,omitempty"`
	Reason      string   `yaml:"reason"`
	Remediation string   `yaml:"remediation"`
	Taxonomy    []string `yaml:"taxonomy"`
}

type FlowRuleYAML struct {
	ID            string   `yaml:"id"`
	FromClass     string   `yaml:"from_class"`
	ToSinkClasses []string `yaml:"to_sink_classes"`
	ExternalOnly  bool     `yaml:"external_only"`
	Action        string   `yaml:"action"`
	Shadow        bool     `yaml:"shadow,omitempty"`
	Reason        string   `yaml:"reason"`
	Remediation   string   `yaml:"remediation"`
	Taxonomy      []string `yaml:"taxonomy"`
}

// ============================================================================
// Compiled Immutable Snapshot Types
// ============================================================================

// Snapshot is an immutable, pre-indexed policy ready for concurrent lock-free evaluation.
type Snapshot struct {
	SchemaVersion int
	BundleVersion int64
	BundleID      string
	Description   string
	BundleDigest  string // 64-char hex SHA-256 of raw YAML payload
	SignerKeyID   string // verified DSSE keyid (empty when unsigned in tests)
	LoadedAt      time.Time

	Global      GlobalConfig
	Org         OrgConfig
	Passthrough map[string]PassthroughRule // method -> scan mode
	Pins        PinSet                     // approved tool-definition and instructions hashes (TM-09, TM-25)
	Resources   []CompiledResource
	Tools       map[string]*ToolSpec  // O(1) lookup by tool name
	Agents      map[string]*AgentSpec // O(1) lookup by verified principal
}

type GlobalConfig struct {
	DefaultAction          core.Outcome
	RequireSignedPins      bool
	TaintTTL               time.Duration
	MaxTaintedBytesPerSink int
}

type CanarySpec struct {
	ID     string
	SHA256 string
}

type OrgConfig struct {
	Name            string
	InternalDomains []string
	URLAllowlist    []string
	Canaries        []CanarySpec
}

type PassthroughRule struct {
	Method   string
	ScanMode ScanMode
}

type CompiledResource struct {
	ID             string
	URIPrefixes    []string
	Classification core.Class
	Markers        []string
	OwnerRole      string
	AllowedReaders []string
}

type ToolSpec struct {
	Name                  string
	Family                string
	Effect                core.Effect
	SinkClass             string
	SourceType            core.Channel
	TrustSource           core.TrustSource
	Classification        core.Class
	MaxClassification     core.Class
	MinClassification     core.Class
	ClassificationByArg   []CompiledClassRule
	MaxTextRatio          float64
	Destructive           bool
	IrreversibleFinancial bool
	PinSHA256             string
	ImpactOverride        float64
}

type CompiledClassRule struct {
	ArgPath        string
	path           compiledPath
	MatchPrefix    string
	MatchRegexRaw  string
	MatchRegex     *regexp.Regexp
	MatchBool      *bool
	Classification core.Class
}

type AgentSpec struct {
	ID                       string
	DisplayName              string
	MaxResourceClass         core.Class
	AnalysesUntrustedContent bool
	MaxStepUpsPerSession     int
	MaxCallsPerSession       int
	AllowCompletion          bool
	AllowLogLevel            bool
	Delegation               CompiledDelegation
	TimeWindow               *CompiledTimeWindow
	RateLimits               RateLimitsYAML
	AllowResources           []string
	AllowPrompts             []string
	ForbidTools              map[string]*CompiledForbidTool
	AllowTools               map[string]*CompiledAllowTool
	allowedToolNames         []string // sorted, immutable
	Flows                    []CompiledFlowRule

	// Pre-allocated 1-element slices for 0-alloc common-path evaluation.
	delegationDenyRule []core.RuleRef
	defaultDenyRule    []core.RuleRef
	classExceededRule  []core.RuleRef
}

// AllowedToolNames returns the sorted list of tool names allowed for this agent.
func (a *AgentSpec) AllowedToolNames() []string {
	return a.allowedToolNames
}

type CompiledDelegation struct {
	AllowOnBehalfOf    bool
	AllowActAs         map[string]struct{}
	AllowActAsList     []string
	MaxDelegationDepth int
}

type CompiledTimeWindow struct {
	Start         string
	End           string
	TZ            string
	loc           *time.Location
	startMin      int // minutes since 00:00
	endMin        int
	OutsideAction core.Outcome
	rule          core.RuleRef
	singleRule    []core.RuleRef
}

type CompiledForbidTool struct {
	Tool       string
	Rule       core.RuleRef
	singleRule []core.RuleRef
}

type CompiledAllowTool struct {
	Tool                     string
	ID                       string
	HasMaxResourceClass      bool
	MaxResourceClass         core.Class
	RevealSecrets            bool
	RequireApprovalBoundArgs bool
	VerifyTrustedPayment     bool
	RateLimit                *RateBucket
	ArgRules                 []CompiledArgRule
	ForbidWhen               []CompiledForbidWhen
	StepUpWhen               []CompiledStepUpWhen

	allowRule            []core.RuleRef
	boundApproveRef      core.RuleRef
	boundApproveOne      []core.RuleRef
	trustedMismatchRef   core.RuleRef
	unverifiedInvoiceRef core.RuleRef
}

type CompiledArgRule struct {
	ID                  string
	Path                string
	path                compiledPath
	Required            bool
	MaxLen              *int
	MinLen              *int
	RegexRaw            string
	Regex               *regexp.Regexp
	AllowedPrefixes     []string
	DeniedPrefixes      []string
	Enum                []string
	ForbidWildcards     bool
	InternalDomainsOnly bool
	URLAllowlistOnly    bool
	MinNum              *float64
	MaxNum              *float64
	GtNum               *float64
	LtNum               *float64
	MaxItems            *int
	DeniedCIDRsRaw      []string
	DeniedCIDRs         []netip.Prefix
	Action              core.Outcome
	Shadow              bool
	Rule                core.RuleRef
	singleRule          []core.RuleRef
}

type CompiledForbidWhen struct {
	ID                     string
	WhenUntrustedContent   bool
	RequireNoBoundApproval bool
	Action                 core.Outcome
	Shadow                 bool
	Rule                   core.RuleRef
	singleRule             []core.RuleRef
}

type CompiledStepUpWhen struct {
	ID            string
	Always        bool
	ArgPath       string
	path          compiledPath
	GtNum         *float64
	LtNum         *float64
	MatchRegexRaw string
	MatchRegex    *regexp.Regexp
	MatchBool     *bool
	Shadow        bool
	Rule          core.RuleRef
	singleRule    []core.RuleRef
}

type CompiledFlowRule struct {
	ID            string
	FromClass     core.Class
	ToSinkClasses map[string]struct{}
	ToSinkList    []string
	ExternalOnly  bool
	Action        core.Outcome
	Shadow        bool
	Rule          core.RuleRef
	singleRule    []core.RuleRef
}

// ============================================================================
// Evaluation Request & Result Types
// ============================================================================

// EvalRequest is the pure input to Snapshot.Evaluate (POLICY §4.1).
type EvalRequest struct {
	AgentID              string
	ToolName             string
	Args                 map[string]any // strictly decoded JSON arguments
	ActClaim             string         // RFC 8693 actor claim, if any
	HasBoundApproval     bool           // true iff Stage 9 approver approved these exact args
	UntrustedContentSeen bool           // from SessionView
	DestinationExternal  bool           // pre-checked against Org.InternalDomains
	OverrideClass        *core.Class    // optional dynamic classification from live external catalog (e.g. resources.yaml)
	Now                  time.Time      // injected clock; evaluator never calls time.Now()
	// TrustedInvoices and TrustedVendors are the payment references this session read from internal-trusted
	// sources; allow rules with verify_trusted_payment compare the call against them (POLICY §4.4).
	TrustedInvoices map[string]core.TrustedInvoice
	TrustedVendors  map[string]core.TrustedVendor
}

// FlowRequest is the Stage 8 input to Snapshot.EvaluateFlows (POLICY §2.4 step 9).
type FlowRequest struct {
	AgentID             string
	ToolName            string
	CarriedClasses      []core.Class // from Stage 7 content signals
	DestinationExternal bool
}

// EvalResult is the deterministic output of Evaluate or EvaluateFlows.
type EvalResult struct {
	Outcome          core.Outcome
	DeterminingRules []core.RuleRef
	// ShadowRules are the rules with `shadow: true` that matched. They never move the outcome; the gateway records
	// them as informational signals so shadow hits land in the audit log and the SOC stream (POLICY §4.4).
	ShadowRules   []core.RuleRef
	ResolvedClass core.Class
	ClassExact    bool // true if resolved from args; false if conservative MaxClassification
	FailMode      FailMode
	BundleVersion int64
	BundleDigest  string
}

// Tool looks up a compiled tool specification in O(1).
func (s *Snapshot) Tool(toolName string) (*ToolSpec, bool) {
	if s == nil {
		return nil, false
	}
	t, ok := s.Tools[toolName]
	return t, ok
}

// PinSet is the compiled `pins:` block: the instructions the operator approved and the approved tool-definition
// hashes (PROXY D10, TM-09, TM-25).
type PinSet struct {
	Instructions string
	Tools        []PinClaim
}

// PinDecision is what the signed bundle says about one observed definition.
type PinDecision int

// Pin decisions.
const (
	// PinUnlisted: the bundle has no entry for this tool from this server. Only `require_signed_pins: true`
	// (or a policy that pins at all) turns that into a refusal; see Gateway.
	PinUnlisted PinDecision = iota
	// PinApproved: the observed hash is the approved hash.
	PinApproved
	// PinDenied: an entry covers this tool and names a different hash. Fail closed.
	PinDenied
	// PinAmbiguous: more than one entry could approve this observation (a tool-only pin plus a per-server pin,
	// or two per-server pins). Fail closed (TM-25 cross-server collision).
	PinAmbiguous
)

// Decide reports the signed bundle's decision for one observed definition of tool from server. server is the
// broker's label for the upstream; alias is the broker-facing name the tool is published under.
func (p PinSet) Decide(tool, server, alias, hash string) (PinDecision, PinClaim) {
	var matching []PinClaim
	for _, c := range p.Tools {
		if c.Tool != tool {
			continue
		}
		if c.Server == "" || (c.Server == server && c.Alias == alias) {
			matching = append(matching, c)
		}
	}
	switch {
	case len(matching) == 0:
		return PinUnlisted, PinClaim{}
	case len(matching) > 1:
		return PinAmbiguous, PinClaim{}
	case matching[0].SHA256 == hash:
		return PinApproved, matching[0]
	}
	return PinDenied, matching[0]
}

// DecideServerBound enforces strict server-scoped authorization for multi-MCP routing: only a signed pin
// explicitly bound to `server` (never an empty-server wildcard) may approve (tool, server, alias, hash).
func (p PinSet) DecideServerBound(tool, server, alias, hash string) (PinDecision, PinClaim) {
	if server == "" {
		return PinUnlisted, PinClaim{}
	}
	var matching []PinClaim
	for _, c := range p.Tools {
		if c.Tool != tool || c.Server == "" || c.Server != server {
			continue
		}
		claimAlias := c.Alias
		if claimAlias == "" {
			claimAlias = c.Tool
		}
		if claimAlias == alias {
			matching = append(matching, c)
		}
	}
	switch {
	case len(matching) == 0:
		return PinUnlisted, PinClaim{}
	case len(matching) > 1:
		return PinAmbiguous, PinClaim{}
	case matching[0].SHA256 == hash:
		return PinApproved, matching[0]
	}
	return PinDenied, matching[0]
}

// Approved reports whether the bundle approves this definition (PinApproved).
func (p PinSet) Approved(tool, server, alias, hash string) bool {
	d, _ := p.Decide(tool, server, alias, hash)
	return d == PinApproved
}

// Pinned reports whether the bundle names this tool at all (from any server).
func (p PinSet) Pinned(tool string) bool {
	for _, c := range p.Tools {
		if c.Tool == tool {
			return true
		}
	}
	return false
}

// Claims returns the approved entries (read-only).
func (p PinSet) Claims() []PinClaim { return p.Tools }

// AliasOf returns the broker-facing name for (tool, server): the approved pin's alias when it has one, else the
// upstream name itself.
func (p PinSet) AliasOf(tool, server string) string {
	for _, c := range p.Tools {
		if c.Tool == tool && c.Server == server && c.Alias != "" {
			return c.Alias
		}
	}
	return tool
}

// Agent looks up a compiled agent specification in O(1).
func (s *Snapshot) Agent(agentID string) (*AgentSpec, bool) {
	if s == nil {
		return nil, false
	}
	a, ok := s.Agents[agentID]
	return a, ok
}

// AllowedToolsFor returns the sorted list of allowed tool names for agentID.
func (s *Snapshot) AllowedToolsFor(agentID string) []string {
	a, ok := s.Agent(agentID)
	if !ok {
		return nil
	}
	return a.allowedToolNames
}

// ToolFactsFor builds a core.ToolFacts struct from a compiled ToolSpec and resolved classification.
func (s *Snapshot) ToolFactsFor(tool *ToolSpec, resolved core.Class, exact bool) core.ToolFacts {
	if tool == nil {
		return core.ToolFacts{
			Class:      core.Restricted,
			ClassExact: false,
		}
	}
	return core.ToolFacts{
		Tool:           tool.Name,
		Effect:         tool.Effect,
		SinkClass:      tool.SinkClass,
		SourceType:     tool.SourceType,
		TrustSource:    tool.TrustSource,
		Class:          resolved,
		ClassExact:     exact,
		ImpactOverride: tool.ImpactOverride,
	}
}

// compiledPath represents a pre-parsed JSONPath like $.field, $.a.b, or $.cc[*].addr.
type compiledPath struct {
	raw      string
	segments []pathSegment
}

type pathSegment struct {
	key      string
	wildcard bool // true for [*]
}

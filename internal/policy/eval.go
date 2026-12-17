package policy

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/aarush323/zscalerthon/internal/core"
)

// Pre-allocated 1-element rule slices for 0-alloc evaluation of unknown principal / tool.
var (
	unknownPrincipalRule = []core.RuleRef{{
		ID:          "default.deny.unknown_principal",
		Outcome:     core.Block,
		Reason:      "Principal is not registered in the active policy bundle.",
		Remediation: "Authenticate with a provisioned agent identity.",
		Taxonomy:    []string{"OWASP-ASI03"},
	}}
	unknownToolRule = []core.RuleRef{{
		ID:          "default.deny.unknown_tool",
		Outcome:     core.Block,
		Reason:      "Tool is not registered in the active policy catalogue.",
		Remediation: "Invoke only tools declared in the policy bundle.",
		Taxonomy:    []string{"OWASP-ASI03", "OWASP-LLM06"},
	}}
)

// ResolveClassification determines the sensitivity class of a tool call from its arguments
// (POLICY §4.2, PROXY_REVIEW F-16). If no classification_by_arg rule matches, it returns
// (tool.MaxClassification, false) conservatively.
func (s *Snapshot) ResolveClassification(tool *ToolSpec, args map[string]any) (core.Class, bool) {
	if tool == nil {
		return core.Restricted, false
	}
	if len(tool.ClassificationByArg) == 0 {
		return tool.Classification, true
	}

	matched := false
	highest := core.Public
	for i := range tool.ClassificationByArg {
		r := &tool.ClassificationByArg[i]
		ruleMatched := false
		visitPath(args, r.path, func(val any) bool {
			if matchClassRule(r, val) {
				ruleMatched = true
				return false
			}
			return true
		})
		if ruleMatched {
			if !matched || r.Classification > highest {
				highest = r.Classification
				matched = true
			}
		}
	}
	if matched {
		return highest, true
	}
	return tool.MaxClassification, false
}

func matchClassRule(r *CompiledClassRule, val any) bool {
	if r.MatchBool != nil {
		b, ok := val.(bool)
		return ok && b == *r.MatchBool
	}
	str, ok := val.(string)
	if !ok {
		return false
	}
	if r.MatchPrefix != "" {
		canon, ok := canonicalizePath(str)
		if !ok {
			return false
		}
		return strings.HasPrefix(canon, r.MatchPrefix)
	}
	if r.MatchRegex != nil {
		return r.MatchRegex.MatchString(str)
	}
	return false
}

// FailModeFor derives the ML detector failure mode for a tool call (POLICY §4.3, PROXY D14, F-04).
// Deterministic detectors, identity, policy, and audit ALWAYS fail closed.
// ML detectors may fail open to MONITOR iff effect=="read" && trust_source=="internal_trusted" && resolved<=Internal.
func (s *Snapshot) FailModeFor(tool *ToolSpec, resolved core.Class) FailMode {
	if tool == nil {
		return FailClosedBlock
	}
	if tool.Effect == core.EffectRead &&
		tool.TrustSource == core.InternalTrusted &&
		resolved <= core.Internal {
		return FailOpenMonitor
	}
	return FailClosedBlock
}

// Evaluate runs steps 1-8 of POLICY §2.4 at PROXY Stage 6 (pure, zero I/O, no clock reads).
func (s *Snapshot) Evaluate(req EvalRequest) EvalResult {
	if s == nil {
		return EvalResult{
			Outcome:          core.Block,
			DeterminingRules: unknownPrincipalRule,
			ResolvedClass:    core.Restricted,
			FailMode:         FailClosedBlock,
		}
	}

	base := EvalResult{
		ResolvedClass: core.Restricted,
		FailMode:      FailClosedBlock,
		BundleVersion: s.BundleVersion,
		BundleDigest:  s.BundleDigest,
	}

	// Step 1: Unknown principal or unknown tool -> BLOCK.
	agent, agentOK := s.Agents[req.AgentID]
	tool, toolOK := s.Tools[req.ToolName]
	if toolOK {
		resolved, exact := s.ResolveClassification(tool, req.Args)
		if req.OverrideClass != nil {
			resolved, exact = *req.OverrideClass, true
		}
		base.ResolvedClass = resolved
		base.ClassExact = exact
		base.FailMode = s.FailModeFor(tool, resolved)
	}
	if !agentOK {
		base.Outcome = core.Block
		base.DeterminingRules = unknownPrincipalRule
		return base
	}
	if !toolOK {
		base.Outcome = core.Block
		base.DeterminingRules = unknownToolRule
		return base
	}

	// Step 2: Delegation check.
	if req.ActClaim != "" {
		if !agent.Delegation.AllowOnBehalfOf {
			base.Outcome = core.Block
			base.DeterminingRules = agent.delegationDenyRule
			return base
		}
		if _, allowed := agent.Delegation.AllowActAs[req.ActClaim]; !allowed {
			base.Outcome = core.Block
			base.DeterminingRules = agent.delegationDenyRule
			return base
		}
	}

	// Step 3: Explicit forbid_tools.
	if ft, forbidden := agent.ForbidTools[req.ToolName]; forbidden {
		base.Outcome = core.Block
		base.DeterminingRules = ft.singleRule
		return base
	}

	// Step 4: Tool allowlist check (default deny).
	toolRule, allowed := agent.AllowTools[req.ToolName]
	if !allowed {
		base.Outcome = core.Block
		base.DeterminingRules = agent.defaultDenyRule
		return base
	}

	// Track collected matches at each severity without allocating when 0 or 1 rule fires.
	var (
		blockFirst []core.RuleRef
		blockMulti []core.RuleRef
		stepFirst  []core.RuleRef
		stepMulti  []core.RuleRef
		monFirst   []core.RuleRef
		monMulti   []core.RuleRef
	)
	recordMatch := func(out core.Outcome, single []core.RuleRef, ref core.RuleRef) {
		switch out {
		case core.Block:
			if blockFirst == nil {
				blockFirst = single
			} else {
				if blockMulti == nil {
					blockMulti = make([]core.RuleRef, 0, 4)
					blockMulti = append(blockMulti, blockFirst[0])
				}
				blockMulti = append(blockMulti, ref)
			}
		case core.StepUpValidation:
			if stepFirst == nil {
				stepFirst = single
			} else {
				if stepMulti == nil {
					stepMulti = make([]core.RuleRef, 0, 4)
					stepMulti = append(stepMulti, stepFirst[0])
				}
				stepMulti = append(stepMulti, ref)
			}
		case core.AllowWithMonitoring:
			if monFirst == nil {
				monFirst = single
			} else {
				if monMulti == nil {
					monMulti = make([]core.RuleRef, 0, 4)
					monMulti = append(monMulti, monFirst[0])
				}
				monMulti = append(monMulti, ref)
			}
		}
	}

	// Step 5: Conditional forbid_when on the matched tool.
	// BLOCK short-circuits immediately; STEP_UP is recorded and evaluation continues through steps 6-7.
	for i := range toolRule.ForbidWhen {
		fw := &toolRule.ForbidWhen[i]
		if matchesForbidWhen(fw, req) {
			if fw.Shadow { // observability only: never decides (POLICY §4.4)
				base.ShadowRules = append(base.ShadowRules, fw.Rule)
				continue
			}
			if fw.Action == core.Block {
				base.Outcome = core.Block
				base.DeterminingRules = fw.singleRule
				return base
			}
			recordMatch(fw.Action, fw.singleRule, fw.Rule)
		}
	}

	// Step 6: Resource classification ceiling.
	// toolRule.MaxResourceClass overrides agent.MaxResourceClass when set.
	ceiling := agent.MaxResourceClass
	if toolRule.HasMaxResourceClass {
		ceiling = toolRule.MaxResourceClass
	}
	if base.ResolvedClass > ceiling {
		base.Outcome = core.Block
		base.DeterminingRules = agent.classExceededRule
		return base
	}

	// Step 7: Argument constraints (arg_rules), time_window, step_up_when, and require_approval_bound_args.
	for i := range toolRule.ArgRules {
		ar := &toolRule.ArgRules[i]
		if argRuleViolated(ar, req.Args, &s.Org) {
			if ar.Shadow { // observability only: never decides (POLICY §4.4)
				base.ShadowRules = append(base.ShadowRules, ar.Rule)
				continue
			}
			recordMatch(ar.Action, ar.singleRule, ar.Rule)
		}
	}

	if agent.TimeWindow != nil && !req.Now.IsZero() {
		if !inTimeWindow(agent.TimeWindow, req.Now) {
			recordMatch(agent.TimeWindow.OutsideAction, agent.TimeWindow.singleRule, agent.TimeWindow.rule)
		}
	}

	for i := range toolRule.StepUpWhen {
		sw := &toolRule.StepUpWhen[i]
		if matchesStepUpWhen(sw, req.Args) {
			if sw.Shadow {
				base.ShadowRules = append(base.ShadowRules, sw.Rule)
				continue
			}
			recordMatch(core.StepUpValidation, sw.singleRule, sw.Rule)
		}
	}

	if toolRule.RequireApprovalBoundArgs && !req.HasBoundApproval && stepFirst == nil {
		recordMatch(core.StepUpValidation, toolRule.boundApproveOne, toolRule.boundApproveRef)
	}

	// Step 7b: a payment must match an invoice read from an internal-trusted source (POLICY §4.4). The mismatch is
	// a BLOCK, so no matching rule can be cleared by an approval; an invoice the session never read needs a person.
	if toolRule.VerifyTrustedPayment && !req.HasBoundApproval {
		if ref, ok := verifyTrustedPayment(toolRule, req); ok {
			if ref.Outcome == core.Block {
				base.Outcome = core.Block
				base.DeterminingRules = []core.RuleRef{ref}
				return base
			}
			recordMatch(ref.Outcome, []core.RuleRef{ref}, ref)
		}
	}

	// Precedence: BLOCK > STEP_UP > MONITOR > ALLOW.
	if blockFirst != nil {
		base.Outcome = core.Block
		if blockMulti != nil {
			base.DeterminingRules = blockMulti
		} else {
			base.DeterminingRules = blockFirst
		}
		return base
	}
	if stepFirst != nil {
		base.Outcome = core.StepUpValidation
		if stepMulti != nil {
			base.DeterminingRules = stepMulti
		} else {
			base.DeterminingRules = stepFirst
		}
		return base
	}
	if monFirst != nil {
		base.Outcome = core.AllowWithMonitoring
		if monMulti != nil {
			base.DeterminingRules = monMulti
		} else {
			base.DeterminingRules = monFirst
		}
		return base
	}

	// Step 8: ALLOW with [toolRule.ID].
	base.Outcome = core.Allow
	base.DeterminingRules = toolRule.allowRule
	return base
}

// EvaluateFlows runs step 9 of POLICY §2.4 at PROXY Stage 8 from Stage 7 carried-class signals.
// It is pure, zero I/O, and allocates 0 times when 0 or 1 flow rule matches.
func (s *Snapshot) EvaluateFlows(req FlowRequest) EvalResult {
	if s == nil {
		return EvalResult{
			Outcome:       core.Allow,
			ResolvedClass: core.Restricted,
			FailMode:      FailClosedBlock,
		}
	}

	res := EvalResult{
		Outcome:       core.Allow,
		BundleVersion: s.BundleVersion,
		BundleDigest:  s.BundleDigest,
	}

	agent, agentOK := s.Agents[req.AgentID]
	tool, toolOK := s.Tools[req.ToolName]
	if !agentOK || !toolOK || len(req.CarriedClasses) == 0 || len(agent.Flows) == 0 {
		return res
	}

	// Find highest carried class in this call's outbound content.
	maxCarried := req.CarriedClasses[0]
	for _, c := range req.CarriedClasses[1:] {
		if c > maxCarried {
			maxCarried = c
		}
	}

	var (
		bestOutcome core.Outcome
		first       []core.RuleRef
		multi       []core.RuleRef
	)
	for i := range agent.Flows {
		fl := &agent.Flows[i]
		if maxCarried < fl.FromClass {
			continue
		}
		if fl.ExternalOnly && !req.DestinationExternal {
			continue
		}
		if _, sinkMatch := fl.ToSinkClasses[tool.SinkClass]; !sinkMatch {
			continue
		}
		if fl.Shadow { // observability only: the flow is reported but never sets the floor (POLICY §4.4)
			res.ShadowRules = append(res.ShadowRules, fl.Rule)
			continue
		}
		if fl.Action > bestOutcome {
			bestOutcome = fl.Action
			first = fl.singleRule
			multi = nil
		} else if fl.Action == bestOutcome {
			if first == nil {
				first = fl.singleRule
			} else {
				if multi == nil {
					multi = make([]core.RuleRef, 0, 4)
					multi = append(multi, first[0])
				}
				multi = append(multi, fl.Rule)
			}
		}
	}

	if first != nil {
		res.Outcome = bestOutcome
		if multi != nil {
			res.DeterminingRules = multi
		} else {
			res.DeterminingRules = first
		}
	}
	return res
}

// trustedAmountTolerance is how far a payment amount may sit from the trusted invoice amount (POLICY §4.4).
const trustedAmountTolerance = 0.005

// verifyTrustedPayment compares a payment call with the invoice this session read from an internal-trusted source
// (POLICY §4.4). It returns the rule to report and true: a mismatch BLOCKs, because an attacker who swapped the
// destination or the amount of a real invoice must not be able to clear that with an approval; an invoice the
// session never read asks for a person instead. ok=false means the payment matches what was read.
func verifyTrustedPayment(tool *CompiledAllowTool, req EvalRequest) (core.RuleRef, bool) {
	id := stringArg(req.Args, "invoice_id")
	if id == "" {
		return tool.unverifiedInvoiceRef, true
	}
	inv, found := req.TrustedInvoices[id]
	if !found {
		return tool.unverifiedInvoiceRef, true
	}
	if inv.HasAmount {
		amount, ok := numericArg(req.Args, "amount")
		if !ok || math.Abs(amount-inv.Amount) > trustedAmountTolerance {
			return tool.trustedMismatchRef, true
		}
	}
	expected := inv.BankAccount
	if expected == "" {
		if v, ok := req.TrustedVendors[inv.VendorID]; ok {
			expected = v.BankAccount
		}
	}
	if expected != "" {
		got := stringArg(req.Args, "bank_account")
		if got == "" {
			got = stringArg(req.Args, "iban")
		}
		if !sameBankAccount(got, expected) {
			return tool.trustedMismatchRef, true
		}
	}
	return core.RuleRef{}, false
}

// stringArg reads one string argument, trimmed; a non-string yields "".
func stringArg(args map[string]any, key string) string {
	s, ok := args[key].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

// numericArg reads one numeric argument, accepting the numeric-string form some servers send.
func numericArg(args map[string]any, key string) (float64, bool) {
	if n, ok := asFloat64(args[key]); ok {
		return n, true
	}
	s, ok := args[key].(string)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return n, err == nil
}

// sameBankAccount compares bank accounts the way an IBAN is written: case, spaces and dashes do not matter.
func sameBankAccount(a, b string) bool {
	return normalizeBankAccount(a) == normalizeBankAccount(b)
}

func normalizeBankAccount(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case ' ', '\t', '-':
			continue
		}
		b.WriteRune(unicode.ToUpper(r))
	}
	return b.String()
}

func matchesForbidWhen(fw *CompiledForbidWhen, req EvalRequest) bool {
	if fw.WhenUntrustedContent && !req.UntrustedContentSeen {
		return false
	}
	if fw.RequireNoBoundApproval && req.HasBoundApproval {
		return false
	}
	// Must have at least one active condition.
	return fw.WhenUntrustedContent || fw.RequireNoBoundApproval
}

func matchesStepUpWhen(sw *CompiledStepUpWhen, args map[string]any) bool {
	if sw.Always {
		return true
	}
	matched := false
	visitPath(args, sw.path, func(val any) bool {
		if sw.GtNum != nil {
			if n, ok := asFloat64(val); ok && n > *sw.GtNum {
				matched = true
				return false
			}
		}
		if sw.LtNum != nil {
			if n, ok := asFloat64(val); ok && n < *sw.LtNum {
				matched = true
				return false
			}
		}
		if sw.MatchRegex != nil {
			if s, ok := val.(string); ok && sw.MatchRegex.MatchString(s) {
				matched = true
				return false
			}
		}
		if sw.MatchBool != nil {
			if b, ok := val.(bool); ok && b == *sw.MatchBool {
				matched = true
				return false
			}
		}
		return true
	})
	return matched
}

func inTimeWindow(tw *CompiledTimeWindow, now time.Time) bool {
	t := now.In(tw.loc)
	cur := t.Hour()*60 + t.Minute()
	if tw.startMin <= tw.endMin {
		return cur >= tw.startMin && cur <= tw.endMin
	}
	// Overnight window (e.g. 22:00 - 06:00).
	return cur >= tw.startMin || cur <= tw.endMin
}

// hasStringConstraints reports whether ar constrains string content (as opposed to presence, item count or numbers).
func hasStringConstraints(ar *CompiledArgRule) bool {
	return ar.MinLen != nil || ar.MaxLen != nil || ar.Regex != nil || len(ar.AllowedPrefixes) > 0 ||
		len(ar.DeniedPrefixes) > 0 || len(ar.Enum) > 0 || ar.ForbidWildcards || ar.InternalDomainsOnly ||
		ar.URLAllowlistOnly || len(ar.DeniedCIDRs) > 0
}

// numericOnlyEnum lets a number pass a rule whose only string constraint is an enum that lists it (enums are
// written as strings in YAML, e.g. range_days: ["30", "90"]).
func numericOnlyEnum(ar *CompiledArgRule, val any) bool {
	if len(ar.Enum) == 0 || ar.MinLen != nil || ar.MaxLen != nil || ar.Regex != nil || len(ar.AllowedPrefixes) > 0 ||
		len(ar.DeniedPrefixes) > 0 || ar.ForbidWildcards || ar.InternalDomainsOnly || ar.URLAllowlistOnly || len(ar.DeniedCIDRs) > 0 {
		return false
	}
	return inStringSlice(fmt.Sprint(val), ar.Enum) // fmt prints 90.0 as "90"
}

// stringRuleViolated applies every string constraint of ar to one string value.
func stringRuleViolated(ar *CompiledArgRule, s string, org *OrgConfig) bool {
	switch {
	case ar.Required && strings.TrimSpace(s) == "":
		return true
	case ar.MinLen != nil && len(s) < *ar.MinLen, ar.MaxLen != nil && len(s) > *ar.MaxLen:
		return true
	case ar.Regex != nil && !ar.Regex.MatchString(s):
		return true
	}
	if len(ar.AllowedPrefixes) > 0 {
		canon, ok := canonicalizePath(s)
		if !ok || !hasAnyPrefix(canon, ar.AllowedPrefixes) {
			return true
		}
	}
	return (len(ar.DeniedPrefixes) > 0 && hasAnyPrefix(s, ar.DeniedPrefixes)) ||
		(len(ar.Enum) > 0 && !inStringSlice(s, ar.Enum)) ||
		(ar.ForbidWildcards && containsWildcard(s)) ||
		(ar.InternalDomainsOnly && !isInternalAddressOrHost(s, org.InternalDomains)) ||
		(ar.URLAllowlistOnly && !isAllowedURL(s, org.URLAllowlist, org.InternalDomains)) ||
		(len(ar.DeniedCIDRs) > 0 && matchesDeniedCIDR(s, ar.DeniedCIDRs))
}

// argRuleViolated reports whether args break any constraint of ar.
func argRuleViolated(ar *CompiledArgRule, args map[string]any, org *OrgConfig) bool {
	found := 0
	violated := false

	visitPath(args, ar.path, func(val any) bool {
		if val == nil {
			return true
		}
		found++

		// MaxItems applies to slice values.
		if ar.MaxItems != nil {
			if n, ok := sliceLen(val); ok && n > *ar.MaxItems {
				violated = true
				return false
			}
		}

		// String checks. A rule with string constraints accepts a string, or an array whose every element is a string
		// that passes; anything else at that path (an object, a number, an array of objects) violates it. Without
		// this, sending `"to": ["x@evil.example"]` where the tool declares a string skipped internal_domains_only.
		switch v := val.(type) {
		case string:
			if stringRuleViolated(ar, v, org) {
				violated = true
				return false
			}
		case []any:
			if hasStringConstraints(ar) {
				if ar.Required && len(v) == 0 {
					violated = true
					return false
				}
				for _, e := range v {
					es, ok := e.(string)
					if !ok || stringRuleViolated(ar, es, org) {
						violated = true
						return false
					}
				}
			}
		default:
			if hasStringConstraints(ar) {
				if _, numeric := asFloat64(val); !numeric || !numericOnlyEnum(ar, val) {
					violated = true
					return false
				}
			}
		}

		// Numeric checks.
		if ar.MinNum != nil || ar.MaxNum != nil || ar.GtNum != nil || ar.LtNum != nil {
			n, ok := asFloat64(val)
			if !ok {
				violated = true
				return false
			}
			if ar.MinNum != nil && n < *ar.MinNum {
				violated = true
				return false
			}
			if ar.MaxNum != nil && n > *ar.MaxNum {
				violated = true
				return false
			}
			if ar.GtNum != nil && !(n > *ar.GtNum) {
				violated = true
				return false
			}
			if ar.LtNum != nil && !(n < *ar.LtNum) {
				violated = true
				return false
			}
		}

		return true
	})

	if violated {
		return true
	}
	if ar.Required && found == 0 {
		return true
	}
	return false
}

// ============================================================================
// Precompiled JSONPath parsing & zero-alloc traversal
// ============================================================================

func parsePath(raw string) (compiledPath, error) {
	if !strings.HasPrefix(raw, "$.") || len(raw) < 3 {
		return compiledPath{}, fmt.Errorf("JSONPath must start with \"$.\", got %q", raw)
	}
	rest := raw[2:]
	parts := strings.Split(rest, ".")
	segs := make([]pathSegment, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return compiledPath{}, fmt.Errorf("empty segment in JSONPath %q", raw)
		}
		if strings.HasSuffix(p, "[*]") {
			key := strings.TrimSuffix(p, "[*]")
			if key == "" {
				return compiledPath{}, fmt.Errorf("empty key before [*] in JSONPath %q", raw)
			}
			segs = append(segs, pathSegment{key: key, wildcard: true})
		} else {
			segs = append(segs, pathSegment{key: p})
		}
	}
	return compiledPath{raw: raw, segments: segs}, nil
}

func visitPath(args map[string]any, p compiledPath, fn func(any) bool) {
	if len(args) == 0 || len(p.segments) == 0 {
		return
	}
	// Fast path for single-segment paths (most rules: $.amount, $.path, $.to, $.cc[*]).
	if len(p.segments) == 1 {
		seg := p.segments[0]
		v, ok := args[seg.key]
		if !ok {
			return
		}
		if !seg.wildcard {
			fn(v)
			return
		}
		visitSlice(v, fn)
		return
	}
	visitPathRec(args, p.segments, fn)
}

func visitPathRec(cur any, segs []pathSegment, fn func(any) bool) bool {
	if len(segs) == 0 {
		return fn(cur)
	}
	m, ok := cur.(map[string]any)
	if !ok {
		return true
	}
	seg := segs[0]
	next, ok := m[seg.key]
	if !ok {
		return true
	}
	rest := segs[1:]
	if !seg.wildcard {
		return visitPathRec(next, rest, fn)
	}
	return visitSlice(next, func(elem any) bool {
		return visitPathRec(elem, rest, fn)
	})
}

func visitSlice(v any, fn func(any) bool) bool {
	switch xs := v.(type) {
	case []any:
		for _, elem := range xs {
			if !fn(elem) {
				return false
			}
		}
	case []string:
		for _, elem := range xs {
			if !fn(elem) {
				return false
			}
		}
	}
	return true
}

func sliceLen(v any) (int, bool) {
	switch xs := v.(type) {
	case []any:
		return len(xs), true
	case []string:
		return len(xs), true
	case []int:
		return len(xs), true
	case []float64:
		return len(xs), true
	}
	return 0, false
}

// ============================================================================
// Pure helper predicates (zero-alloc on typical inputs)
// ============================================================================

// canonicalizePath normalizes slashes, lowercases URI scheme/host, and rejects ".." traversal.
func canonicalizePath(p string) (string, bool) {
	if p == "" {
		return "", true
	}
	// Reject any ".." path segment (handles "../", "/..", "..", "..\").
	if hasDotDotSegment(p) {
		return "", false
	}
	// Fast path: already canonical (no backslash, no double-slash outside scheme, no uppercase in scheme/host).
	schemeEnd := strings.Index(p, "://")
	needsNorm := strings.IndexByte(p, '\\') >= 0
	if !needsNorm {
		if schemeEnd >= 0 {
			// Check scheme + host for uppercase, and path after host for "//".
			hostStart := schemeEnd + 3
			slashAfterHost := strings.IndexByte(p[hostStart:], '/')
			hostEnd := len(p)
			if slashAfterHost >= 0 {
				hostEnd = hostStart + slashAfterHost
			}
			for i := 0; i < hostEnd; i++ {
				if p[i] >= 'A' && p[i] <= 'Z' {
					needsNorm = true
					break
				}
			}
			if !needsNorm && strings.Contains(p[hostEnd:], "//") {
				needsNorm = true
			}
		} else if strings.Contains(p, "//") {
			needsNorm = true
		}
	}
	if !needsNorm {
		return p, true
	}

	var b strings.Builder
	b.Grow(len(p))
	start := 0
	if schemeEnd >= 0 {
		hostStart := schemeEnd + 3
		slashAfterHost := strings.IndexByte(p[hostStart:], '/')
		hostEnd := len(p)
		if slashAfterHost >= 0 {
			hostEnd = hostStart + slashAfterHost
		}
		for i := 0; i < hostEnd; i++ {
			c := p[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			b.WriteByte(c)
		}
		start = hostEnd
	}
	prevSlash := false
	for i := start; i < len(p); i++ {
		c := p[i]
		if c == '\\' {
			c = '/'
		}
		if c == '/' {
			if prevSlash {
				continue
			}
			prevSlash = true
		} else {
			prevSlash = false
		}
		b.WriteByte(c)
	}
	out := b.String()
	if hasDotDotSegment(out) {
		return "", false
	}
	return out, true
}

func hasDotDotSegment(p string) bool {
	i := 0
	for i < len(p) {
		// Skip separators.
		for i < len(p) && (p[i] == '/' || p[i] == '\\') {
			i++
		}
		start := i
		for i < len(p) && p[i] != '/' && p[i] != '\\' {
			i++
		}
		if i-start == 2 && p[start] == '.' && p[start+1] == '.' {
			return true
		}
	}
	return false
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func inStringSlice(s string, list []string) bool {
	for _, item := range list {
		if s == item {
			return true
		}
	}
	return false
}

// containsWildcard rejects '*', '%', '.*', and standalone uppercase token "ALL".
func containsWildcard(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '*' || s[i] == '%' {
			return true
		}
	}
	// Check standalone uppercase "ALL".
	idx := 0
	for {
		pos := strings.Index(s[idx:], "ALL")
		if pos < 0 {
			return false
		}
		abs := idx + pos
		leftOK := abs == 0 || !isIdentByte(s[abs-1])
		rightOK := abs+3 == len(s) || !isIdentByte(s[abs+3])
		if leftOK && rightOK {
			return true
		}
		idx = abs + 3
	}
}

func isIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func isInternalAddressOrHost(s string, internalDomains []string) bool {
	host := extractHostFromEmailOrHost(s)
	if host == "" {
		return false
	}
	return hostMatchesAnyDomain(host, internalDomains)
}

func extractHostFromEmailOrHost(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// Handle "Display Name <user@domain>" form.
	if lt := strings.LastIndexByte(s, '<'); lt >= 0 {
		if gt := strings.IndexByte(s[lt:], '>'); gt > 0 {
			s = strings.TrimSpace(s[lt+1 : lt+gt])
		}
	}
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		return strings.TrimSpace(s[at+1:])
	}
	// Strip scheme if URL-like.
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	if colon := strings.LastIndexByte(s, ':'); colon >= 0 {
		s = s[:colon]
	}
	return s
}

func hostMatchesAnyDomain(host string, domains []string) bool {
	for _, d := range domains {
		if len(host) == len(d) && strings.EqualFold(host, d) {
			return true
		}
		if len(host) > len(d) && host[len(host)-len(d)-1] == '.' && strings.EqualFold(host[len(host)-len(d):], d) {
			return true
		}
	}
	return false
}

func isAllowedURL(raw string, allowlist, internalDomains []string) bool {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	hostPort := s
	pathPart := ""
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		hostPort = s[:slash]
		pathPart = s[slash:]
	}
	host := hostPort
	if colon := strings.LastIndexByte(hostPort, ':'); colon >= 0 {
		host = hostPort[:colon]
	}
	if host == "" {
		return false
	}
	if hostMatchesAnyDomain(host, internalDomains) {
		return true
	}
	for _, entry := range allowlist {
		if slash := strings.IndexByte(entry, '/'); slash >= 0 {
			entryHost := entry[:slash]
			entryPath := entry[slash:]
			if (strings.EqualFold(hostPort, entryHost) || strings.EqualFold(host, entryHost)) && strings.HasPrefix(pathPart, entryPath) {
				return true
			}
		} else if strings.EqualFold(hostPort, entry) || strings.EqualFold(host, entry) {
			return true
		}
	}
	return false
}

func matchesDeniedCIDR(s string, denied []netip.Prefix) bool {
	var pfx netip.Prefix
	if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
		pfx = p
	} else if addr, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
		pfx = netip.PrefixFrom(addr, addr.BitLen())
	} else {
		// Unparseable CIDR/IP is rejected conservatively.
		return true
	}
	for _, d := range denied {
		if d.Overlaps(pfx) {
			return true
		}
	}
	return false
}

func asFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case uint:
		return float64(n), true
	case float32:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

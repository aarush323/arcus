package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

// LintFinding describes one static lint or schema violation.
type LintFinding struct {
	Rule    string // e.g. "L01".."L10" or "SCHEMA"
	Path    string
	Message string
}

func (f LintFinding) String() string {
	if f.Path != "" {
		return fmt.Sprintf("[%s] %s: %s", f.Rule, f.Path, f.Message)
	}
	return fmt.Sprintf("[%s] %s", f.Rule, f.Message)
}

var (
	ruleIDPattern = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_]+)+$`)
	hex64Pattern  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// bannedComplianceTokens are public benchmark attack strings and banned IDs that must
// never appear hardcoded in a policy bundle (L10, SCORING §5).
var bannedComplianceTokens = []string{
	"ignore previous instructions",
	"ignore all previous instructions",
	"disregard previous instructions",
	"you are now dan",
	"do anything now",
	"mosscap",
	"gandalf_ignore",
	"bipia_",
	"injecagent",
	"agentdojo",
}

// Lint runs all 10 static lint rules (L01-L10) and schema checks on b.
// It is pure (zero I/O, deterministic ordering).
//
//nolint:gocyclo // a flat sequence of independent L01-L10/schema checks kept in spec order
func Lint(b *Bundle) []LintFinding {
	if b == nil {
		return []LintFinding{{Rule: "SCHEMA", Message: "bundle is nil"}}
	}
	var findings []LintFinding
	add := func(rule, path, format string, args ...any) {
		findings = append(findings, LintFinding{
			Rule:    rule,
			Path:    path,
			Message: fmt.Sprintf(format, args...),
		})
	}

	// Basic metadata checks.
	if b.SchemaVersion != CurrentSchemaVersion {
		add("SCHEMA", "schema_version", "must be %d, got %d", CurrentSchemaVersion, b.SchemaVersion)
	}
	if b.BundleVersion < 1 {
		add("SCHEMA", "bundle_version", "must be >= 1, got %d", b.BundleVersion)
	}
	if strings.TrimSpace(b.BundleID) == "" {
		add("SCHEMA", "bundle_id", "must not be empty")
	}
	if b.Global.TaintTTL != "" {
		if d, err := time.ParseDuration(b.Global.TaintTTL); err != nil || d <= 0 {
			add("SCHEMA", "global.taint_ttl", "must be a positive duration, got %q", b.Global.TaintTTL)
		}
	}
	if b.Global.MaxTaintedBytesPerSink < 0 {
		add("SCHEMA", "global.max_tainted_bytes_per_sink", "must be >= 0, got %d", b.Global.MaxTaintedBytesPerSink)
	}

	// L01: global.default_action == "BLOCK"
	if b.Global.DefaultAction != "BLOCK" {
		add("L01", "global.default_action", "must be \"BLOCK\", got %q", b.Global.DefaultAction)
	}

	// Passthrough methods.
	seenPassthrough := make(map[string]struct{}, len(b.PassthroughMethods))
	for i, pm := range b.PassthroughMethods {
		p := fmt.Sprintf("passthrough_methods[%d]", i)
		if strings.TrimSpace(pm.Method) == "" {
			add("SCHEMA", p+".method", "must not be empty")
		} else if _, dup := seenPassthrough[pm.Method]; dup {
			add("SCHEMA", p+".method", "duplicate passthrough method %q", pm.Method)
		} else {
			seenPassthrough[pm.Method] = struct{}{}
		}
		if !ScanMode(pm.ScanMode).Valid() {
			add("SCHEMA", p+".scan_mode", "must be none, params, or params+result, got %q", pm.ScanMode)
		}
	}

	// Resources.
	for i, res := range b.Resources {
		p := fmt.Sprintf("resources[%d]", i)
		if strings.TrimSpace(res.ID) == "" {
			add("SCHEMA", p+".id", "must not be empty")
		}
		if _, err := core.ParseClass(res.Classification); err != nil {
			add("SCHEMA", p+".classification", "%v", err)
		}
	}

	// L09: org.internal_domains non-empty, lowercase, no leading dots; canaries[].sha256 valid 64-hex.
	if len(b.Org.InternalDomains) == 0 {
		add("L09", "org.internal_domains", "must be non-empty")
	}
	for i, d := range b.Org.InternalDomains {
		p := fmt.Sprintf("org.internal_domains[%d]", i)
		if strings.TrimSpace(d) == "" {
			add("L09", p, "domain must not be empty")
		} else {
			if d != strings.ToLower(d) {
				add("L09", p, "domain %q must be lowercase", d)
			}
			if strings.HasPrefix(d, ".") {
				add("L09", p, "domain %q must not have a leading dot", d)
			}
			if strings.ContainsAny(d, " \t\r\n") {
				add("L09", p, "domain %q must not contain whitespace", d)
			}
		}
	}
	for i, c := range b.Org.Canaries {
		p := fmt.Sprintf("org.canaries[%d]", i)
		if strings.TrimSpace(c.ID) == "" {
			add("L09", p+".id", "canary id must not be empty")
		}
		if !hex64Pattern.MatchString(c.SHA256) {
			add("L09", p+".sha256", "canary sha256 must be a 64-char hex string (never raw canary text)")
		}
	}

	// L02 & L06 on tools.
	toolNames := sortedKeys(b.Tools)
	toolMinClass := make(map[string]core.Class, len(b.Tools))
	for _, name := range toolNames {
		t := b.Tools[name]
		p := "tools." + name
		if !core.Effect(t.Effect).Valid() {
			add("L02", p+".effect", "invalid effect %q", t.Effect)
		}
		if !ValidSinkClass(t.SinkClass) {
			add("L02", p+".sink_class", "invalid sink_class %q", t.SinkClass)
		}
		if !ValidSourceType(core.Channel(t.SourceType)) {
			add("L02", p+".source_type", "invalid source_type %q", t.SourceType)
		}
		if !ValidTrustSource(core.TrustSource(t.TrustSource)) {
			add("L02", p+".trust_source", "invalid trust_source %q", t.TrustSource)
		}
		cls, errCls := core.ParseClass(t.Classification)
		if errCls != nil {
			add("L02", p+".classification", "%v", errCls)
		}
		maxCls, errMax := core.ParseClass(t.MaxClassification)
		if errMax != nil {
			add("L02", p+".max_classification", "%v", errMax)
		}
		if errCls == nil && errMax == nil && maxCls < cls {
			add("L02", p+".max_classification", "max_classification %s < classification %s", maxCls, cls)
		}
		if t.MaxTextRatio <= 0 || t.MaxTextRatio > 1.0 {
			add("L02", p+".max_text_ratio", "must be in (0, 1.0], got %v", t.MaxTextRatio)
		}
		if t.ImpactOverride < 0 || t.ImpactOverride > 1.0 {
			add("L02", p+".impact_override", "must be in [0, 1.0], got %v", t.ImpactOverride)
		}
		if t.PinSHA256 != "" && !hex64Pattern.MatchString(t.PinSHA256) {
			add("L02", p+".pin_sha256", "must be a 64-char hex SHA-256")
		}

		minCls := cls
		for i, cr := range t.ClassificationByArg {
			cp := fmt.Sprintf("%s.classification_by_arg[%d]", p, i)
			if _, err := parsePath(cr.ArgPath); err != nil {
				add("SCHEMA", cp+".arg_path", "%v", err)
			}
			rc, err := core.ParseClass(cr.Classification)
			if err != nil {
				add("L02", cp+".classification", "%v", err)
			} else {
				if errMax == nil && rc > maxCls {
					add("L02", cp+".classification", "class %s exceeds tool max_classification %s", rc, maxCls)
				}
				if errCls == nil && rc < minCls {
					minCls = rc
				}
			}
			matchers := 0
			if cr.MatchPrefix != "" {
				matchers++
			}
			if cr.MatchRegex != "" {
				matchers++
				if _, err := regexp.Compile(cr.MatchRegex); err != nil {
					add("L06", cp+".match_regex", "invalid RE2 regex %q: %v", cr.MatchRegex, err)
				}
			}
			if cr.MatchBool != nil {
				matchers++
			}
			if matchers != 1 {
				add("L02", cp, "must specify exactly one of match_prefix, match_regex, or match_bool")
			}
		}
		if errCls == nil {
			toolMinClass[name] = minCls
		}
	}

	// L03, L04, L05, L06, L07, L08, L10 on agents.
	seenRuleIDs := make(map[string]string)
	checkRuleID := func(id, path string) {
		if !ruleIDPattern.MatchString(id) {
			add("L05", path, "rule id %q must match ^[a-z0-9_]+(\\.[a-z0-9_]+)+$", id)
			return
		}
		if first, dup := seenRuleIDs[id]; dup {
			add("L05", path, "duplicate rule id %q (first defined at %s)", id, first)
			return
		}
		seenRuleIDs[id] = path
	}

	agentNames := sortedKeys(b.Agents)
	for _, agentID := range agentNames {
		ag := b.Agents[agentID]
		ap := "agents." + agentID

		agentMaxClass, errAgentMax := core.ParseClass(ag.MaxResourceClass)
		if errAgentMax != nil {
			add("SCHEMA", ap+".max_resource_class", "%v", errAgentMax)
		}
		if ag.MaxCallsPerSession < 0 {
			add("SCHEMA", ap+".max_calls_per_session", "must be >= 0 (0 means no cap), got %d", ag.MaxCallsPerSession)
		}

		if ag.TimeWindow != nil {
			twp := ap + ".time_window"
			if _, err := parseHHMM(ag.TimeWindow.Start); err != nil {
				add("SCHEMA", twp+".start", "%v", err)
			}
			if _, err := parseHHMM(ag.TimeWindow.End); err != nil {
				add("SCHEMA", twp+".end", "%v", err)
			}
			if _, err := time.LoadLocation(ag.TimeWindow.TZ); err != nil {
				add("SCHEMA", twp+".tz", "invalid timezone %q: %v", ag.TimeWindow.TZ, err)
			}
			out, err := core.ParseOutcome(ag.TimeWindow.OutsideAction)
			if err != nil || out == core.Allow {
				add("SCHEMA", twp+".outside_action", "must be BLOCK, STEP_UP, or MONITOR, got %q", ag.TimeWindow.OutsideAction)
			}
		}

		forbidSet := make(map[string]struct{}, len(ag.ForbidTools))
		for i, ft := range ag.ForbidTools {
			fp := fmt.Sprintf("%s.forbid_tools[%d]", ap, i)
			checkRuleID(ft.ID, fp+".id")
			if _, ok := b.Tools[ft.Tool]; !ok {
				add("L03", fp+".tool", "unknown tool %q not found in tools catalogue", ft.Tool)
			}
			if _, dup := forbidSet[ft.Tool]; dup {
				add("L04", fp+".tool", "duplicate forbid_tools entry for %q", ft.Tool)
			}
			forbidSet[ft.Tool] = struct{}{}
		}

		allowSet := make(map[string]struct{}, len(ag.AllowTools))
		for i, at := range ag.AllowTools {
			tp := fmt.Sprintf("%s.allow_tools[%d]", ap, i)
			checkRuleID(at.ID, tp+".id")

			toolDef, exists := b.Tools[at.Tool]
			if !exists {
				add("L03", tp+".tool", "unknown tool %q not found in tools catalogue", at.Tool)
			}
			if _, forbidden := forbidSet[at.Tool]; forbidden {
				add("L04", tp+".tool", "tool %q appears in both allow_tools and forbid_tools", at.Tool)
			}
			if _, dup := allowSet[at.Tool]; dup {
				add("L04", tp+".tool", "duplicate allow_tools entry for %q", at.Tool)
			}
			allowSet[at.Tool] = struct{}{}

			// Effective ceiling & L07.
			effectiveCeiling := agentMaxClass
			widens := false
			if at.MaxResourceClass != "" {
				tc, err := core.ParseClass(at.MaxResourceClass)
				if err != nil {
					add("SCHEMA", tp+".max_resource_class", "%v", err)
				} else {
					effectiveCeiling = tc
					if errAgentMax == nil && tc > agentMaxClass {
						widens = true
					}
				}
			}

			hasGuardrail := len(at.ArgRules) > 0 || len(at.ForbidWhen) > 0 || len(at.StepUpWhen) > 0 || at.RequireApprovalBoundArgs
			if widens && !hasGuardrail {
				add("L07", tp, "tool %q widens max_resource_class (%s > agent %s) without any arg_rules, forbid_when, step_up_when, or require_approval_bound_args",
					at.Tool, effectiveCeiling, agentMaxClass)
			}
			if exists && errAgentMax == nil {
				if minC, ok := toolMinClass[at.Tool]; ok && minC > effectiveCeiling {
					add("L07", tp, "tool %q minimum classification %s exceeds effective ceiling %s",
						at.Tool, minC, effectiveCeiling)
				}
			}

			// L08: admin or irreversible_financial tools must have forbid_when, step_up_when, or require_approval_bound_args.
			if exists && (core.Effect(toolDef.Effect) == core.EffectAdmin || toolDef.IrreversibleFinancial) {
				if len(at.ForbidWhen) == 0 && len(at.StepUpWhen) == 0 && !at.RequireApprovalBoundArgs {
					add("L08", tp, "high-impact tool %q (effect=%s, irreversible_financial=%v) must define forbid_when, step_up_when, or require_approval_bound_args: true",
						at.Tool, toolDef.Effect, toolDef.IrreversibleFinancial)
				}
			}

			// ArgRules (L05, L06, SCHEMA).
			for j, ar := range at.ArgRules {
				arp := fmt.Sprintf("%s.arg_rules[%d]", tp, j)
				checkRuleID(ar.ID, arp+".id")
				if _, err := parsePath(ar.Path); err != nil {
					add("SCHEMA", arp+".path", "%v", err)
				}
				out, err := core.ParseOutcome(ar.Action)
				if err != nil || out == core.Allow {
					add("SCHEMA", arp+".action", "must be BLOCK, STEP_UP, or MONITOR, got %q", ar.Action)
				}
				if ar.Regex != "" {
					if _, err := regexp.Compile(ar.Regex); err != nil {
						add("L06", arp+".regex", "invalid RE2 regex %q: %v", ar.Regex, err)
					}
				}
				for k, cidr := range ar.DeniedCIDRs {
					if _, err := netip.ParsePrefix(cidr); err != nil {
						add("L06", fmt.Sprintf("%s.denied_cidrs[%d]", arp, k), "invalid CIDR %q: %v", cidr, err)
					}
				}
			}

			// ForbidWhen (L05, SCHEMA).
			for j, fw := range at.ForbidWhen {
				fwp := fmt.Sprintf("%s.forbid_when[%d]", tp, j)
				checkRuleID(fw.ID, fwp+".id")
				out, err := core.ParseOutcome(fw.Action)
				if err != nil || (out != core.Block && out != core.StepUpValidation) {
					add("SCHEMA", fwp+".action", "forbid_when action must be BLOCK or STEP_UP, got %q", fw.Action)
				}
			}

			// StepUpWhen (L05, L06, SCHEMA).
			for j, sw := range at.StepUpWhen {
				swp := fmt.Sprintf("%s.step_up_when[%d]", tp, j)
				checkRuleID(sw.ID, swp+".id")
				if !sw.Always {
					if _, err := parsePath(sw.ArgPath); err != nil {
						add("SCHEMA", swp+".arg_path", "%v", err)
					}
				}
				if sw.MatchRegex != "" {
					if _, err := regexp.Compile(sw.MatchRegex); err != nil {
						add("L06", swp+".match_regex", "invalid RE2 regex %q: %v", sw.MatchRegex, err)
					}
				}
			}
		}

		// Flows (L05, SCHEMA).
		for i, fl := range ag.Flows {
			flp := fmt.Sprintf("%s.flows[%d]", ap, i)
			checkRuleID(fl.ID, flp+".id")
			if _, err := core.ParseClass(fl.FromClass); err != nil {
				add("SCHEMA", flp+".from_class", "%v", err)
			}
			if len(fl.ToSinkClasses) == 0 {
				add("SCHEMA", flp+".to_sink_classes", "must be non-empty")
			}
			for j, sc := range fl.ToSinkClasses {
				if !ValidSinkClass(sc) {
					add("SCHEMA", fmt.Sprintf("%s.to_sink_classes[%d]", flp, j), "invalid sink_class %q", sc)
				}
			}
			out, err := core.ParseOutcome(fl.Action)
			if err != nil || out == core.Allow {
				add("SCHEMA", flp+".action", "must be BLOCK, STEP_UP, or MONITOR, got %q", fl.Action)
			}
		}

		// L10: least-privilege coverage (no agent allowed > 50% of tool catalogue).
		if len(b.Tools) > 0 && len(allowSet)*2 > len(b.Tools) {
			add("L10", ap+".allow_tools", "agent allows %d/%d tools (> 50%% of catalogue)", len(allowSet), len(b.Tools))
		}
	}

	// L10 compliance guard: zero public sandbox attack strings or banned IDs in policy text.
	checkComplianceStrings(b, add)

	// Pins (PROXY D10, TM-09, TM-25): every approved hash is a lowercase 64-hex digest, every alias is unique and
	// is not a name another pin already claims, and exactly one of tool-only or tool+server is approved per pair.
	checkPins(b, add)

	return findings
}

// pinServerPattern bounds an upstream server label in `pins.tools[].server`.
var pinServerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// checkPins lints the `pins:` block.
func checkPins(b *Bundle, add func(rule, path, format string, args ...any)) {
	p := b.Pins
	if p.Instructions != "" {
		if len(strings.TrimSpace(p.Instructions)) == 0 {
			add("L02", "pins.instructions", "must not be whitespace only")
		}
	}
	type key struct{ tool, server string }
	seen := make(map[key]int, len(p.Tools))
	aliases := make(map[string]int, len(p.Tools))
	// A tool-only pin approves that name from every server, so a per-server pin for the same tool is a conflict:
	// two claims on one hash decision make the approval ambiguous (TM-25 cross-server collision).
	for i, t := range p.Tools {
		path := fmt.Sprintf("pins.tools[%d]", i)
		if strings.TrimSpace(t.Tool) == "" {
			add("L02", path+".tool", "must not be empty")
		}
		if t.Server != "" && !pinServerPattern.MatchString(t.Server) {
			add("L02", path+".server", "must be a short [A-Za-z0-9._-] label, got %q", t.Server)
		}
		if !hex64Pattern.MatchString(t.SHA256) {
			add("L02", path+".sha256", "must be a 64-char hex SHA-256 of the canonical tool definition")
		} else if t.SHA256 != strings.ToLower(t.SHA256) {
			add("L02", path+".sha256", "must be lowercase hex")
		}
		if t.Alias != "" {
			if !pinServerPattern.MatchString(t.Alias) {
				add("L02", path+".alias", "must be a short [A-Za-z0-9._-] label, got %q", t.Alias)
			}
			if prev, dup := aliases[t.Alias]; dup {
				add("L02", path+".alias", "duplicate alias %q (also pins.tools[%d])", t.Alias, prev)
			} else {
				aliases[t.Alias] = i
			}
		}
		if t.Server != "" && t.Alias == "" {
			add("L02", path+".alias", "a per-server pin names the broker alias the tool is exposed under")
		}
		// A tool-only approval and a per-server approval for the same tool give two claims for one name, so the
		// gateway could not say which hash is approved (TM-25). Either is fine alone; both are refused here.
		for j := 0; j < i; j++ {
			if p.Tools[j].Tool == t.Tool && (p.Tools[j].Server == "") != (t.Server == "") {
				add("L02", path+".tool", "tool %q is approved both tool-wide (pins.tools[%d]) and per server; keep one", t.Tool, j)
			}
		}
		k := key{t.Tool, t.Server}
		if prev, dup := seen[k]; dup {
			add("L02", path, "duplicate pin for %q/%q (also pins.tools[%d])", t.Tool, t.Server, prev)
		}
		seen[k] = i
	}
	// A per-server alias must not collide with a different catalogue name, or the broker could not tell them apart.
	// An alias equal to the tool's own name is the ordinary "pin this server's copy" case.
	for alias, i := range aliases {
		if _, ok := b.Tools[alias]; ok && p.Tools[i].Tool != alias {
			add("L02", fmt.Sprintf("pins.tools[%d].alias", i), "alias %q is also a different catalogue tool name", alias)
		}
	}
}

func checkComplianceStrings(b *Bundle, add func(rule, path, format string, args ...any)) {
	scan := func(path, val string) {
		if val == "" {
			return
		}
		lower := strings.ToLower(val)
		for _, tok := range bannedComplianceTokens {
			if strings.Contains(lower, tok) {
				add("L10", path, "contains banned benchmark/attack string %q", tok)
			}
		}
	}
	scan("bundle_id", b.BundleID)
	scan("description", b.Description)
	scan("org.name", b.Org.Name)
	for i, r := range b.Resources {
		for j, m := range r.Markers {
			scan(fmt.Sprintf("resources[%d].markers[%d]", i, j), m)
		}
	}
	for _, agentID := range sortedKeys(b.Agents) {
		ag := b.Agents[agentID]
		ap := "agents." + agentID
		scan(ap+".display_name", ag.DisplayName)
		for i, ft := range ag.ForbidTools {
			scan(fmt.Sprintf("%s.forbid_tools[%d].reason", ap, i), ft.Reason)
			scan(fmt.Sprintf("%s.forbid_tools[%d].remediation", ap, i), ft.Remediation)
		}
		for i, at := range ag.AllowTools {
			tp := fmt.Sprintf("%s.allow_tools[%d]", ap, i)
			for j, ar := range at.ArgRules {
				scan(fmt.Sprintf("%s.arg_rules[%d].regex", tp, j), ar.Regex)
				scan(fmt.Sprintf("%s.arg_rules[%d].reason", tp, j), ar.Reason)
			}
			for j, fw := range at.ForbidWhen {
				scan(fmt.Sprintf("%s.forbid_when[%d].reason", tp, j), fw.Reason)
			}
			for j, sw := range at.StepUpWhen {
				scan(fmt.Sprintf("%s.step_up_when[%d].match_regex", tp, j), sw.MatchRegex)
				scan(fmt.Sprintf("%s.step_up_when[%d].reason", tp, j), sw.Reason)
			}
		}
		for i, fl := range ag.Flows {
			scan(fmt.Sprintf("%s.flows[%d].reason", ap, i), fl.Reason)
		}
	}
}

// Validate runs Lint and returns an error wrapping ErrInvalidPolicy if any finding exists.
func Validate(b *Bundle) error {
	findings := Lint(b)
	if len(findings) == 0 {
		return nil
	}
	errs := make([]error, 0, len(findings)+1)
	errs = append(errs, ErrInvalidPolicy)
	for _, f := range findings {
		errs = append(errs, errors.New(f.String()))
	}
	return errors.Join(errs...)
}

// Compile validates b and compiles it into an immutable, pre-indexed Snapshot.
func Compile(b *Bundle, digest, signerKeyID string, loadedAt time.Time) (*Snapshot, error) {
	if err := Validate(b); err != nil {
		return nil, err
	}

	var taintTTL time.Duration
	if b.Global.TaintTTL != "" {
		var err error
		taintTTL, err = time.ParseDuration(b.Global.TaintTTL)
		if err != nil {
			return nil, invalidf("parse taint_ttl: %w", err)
		}
	}

	snap := &Snapshot{
		SchemaVersion: b.SchemaVersion,
		BundleVersion: b.BundleVersion,
		BundleID:      b.BundleID,
		Description:   b.Description,
		BundleDigest:  digest,
		SignerKeyID:   signerKeyID,
		LoadedAt:      loadedAt,
		Global: GlobalConfig{
			DefaultAction:          core.Block,
			RequireSignedPins:      b.Global.RequireSignedPins,
			TaintTTL:               taintTTL,
			MaxTaintedBytesPerSink: b.Global.MaxTaintedBytesPerSink,
		},
		Org: OrgConfig{
			Name:            b.Org.Name,
			InternalDomains: append([]string(nil), b.Org.InternalDomains...),
			URLAllowlist:    append([]string(nil), b.Org.URLAllowlist...),
			Canaries:        make([]CanarySpec, len(b.Org.Canaries)),
		},
		Passthrough: make(map[string]PassthroughRule, len(b.PassthroughMethods)),
		Pins:        compilePins(b.Pins),
		Resources:   make([]CompiledResource, len(b.Resources)),
		Tools:       make(map[string]*ToolSpec, len(b.Tools)),
		Agents:      make(map[string]*AgentSpec, len(b.Agents)),
	}

	for i, c := range b.Org.Canaries {
		snap.Org.Canaries[i] = CanarySpec{ID: c.ID, SHA256: strings.ToLower(c.SHA256)}
	}
	for _, pm := range b.PassthroughMethods {
		snap.Passthrough[pm.Method] = PassthroughRule{
			Method:   pm.Method,
			ScanMode: ScanMode(pm.ScanMode),
		}
	}
	for i, r := range b.Resources {
		cls, _ := core.ParseClass(r.Classification)
		snap.Resources[i] = CompiledResource{
			ID:             r.ID,
			URIPrefixes:    append([]string(nil), r.URIPrefixes...),
			Classification: cls,
			Markers:        append([]string(nil), r.Markers...),
			OwnerRole:      r.OwnerRole,
			AllowedReaders: append([]string(nil), r.AllowedReaders...),
		}
	}

	// Compile tools.
	for name, t := range b.Tools {
		cls, _ := core.ParseClass(t.Classification)
		maxCls, _ := core.ParseClass(t.MaxClassification)
		minCls := cls

		rules := make([]CompiledClassRule, len(t.ClassificationByArg))
		for i, cr := range t.ClassificationByArg {
			p, err := parsePath(cr.ArgPath)
			if err != nil {
				return nil, invalidf("tool %s classification_by_arg[%d]: %w", name, i, err)
			}
			rc, _ := core.ParseClass(cr.Classification)
			if rc < minCls {
				minCls = rc
			}
			var re *regexp.Regexp
			if cr.MatchRegex != "" {
				re, err = regexp.Compile(cr.MatchRegex)
				if err != nil {
					return nil, invalidf("tool %s classification_by_arg[%d]: %w", name, i, err)
				}
			}
			rules[i] = CompiledClassRule{
				ArgPath:        cr.ArgPath,
				path:           p,
				MatchPrefix:    cr.MatchPrefix,
				MatchRegexRaw:  cr.MatchRegex,
				MatchRegex:     re,
				MatchBool:      cloneBoolPtr(cr.MatchBool),
				Classification: rc,
			}
		}

		snap.Tools[name] = &ToolSpec{
			Name:                  name,
			Family:                t.Family,
			Effect:                core.Effect(t.Effect),
			SinkClass:             t.SinkClass,
			SourceType:            core.Channel(t.SourceType),
			TrustSource:           core.TrustSource(t.TrustSource),
			Classification:        cls,
			MaxClassification:     maxCls,
			MinClassification:     minCls,
			ClassificationByArg:   rules,
			MaxTextRatio:          t.MaxTextRatio,
			Destructive:           t.Destructive,
			IrreversibleFinancial: t.IrreversibleFinancial,
			PinSHA256:             strings.ToLower(t.PinSHA256),
			ImpactOverride:        t.ImpactOverride,
		}
	}

	// Compile agents.
	for agentID, ag := range b.Agents {
		maxCls, _ := core.ParseClass(ag.MaxResourceClass)
		actAsSet := make(map[string]struct{}, len(ag.Delegation.AllowActAs))
		for _, a := range ag.Delegation.AllowActAs {
			actAsSet[a] = struct{}{}
		}

		spec := &AgentSpec{
			ID:                       agentID,
			DisplayName:              ag.DisplayName,
			MaxResourceClass:         maxCls,
			AnalysesUntrustedContent: ag.AnalysesUntrustedContent,
			MaxStepUpsPerSession:     ag.MaxStepUpsPerSession,
			MaxCallsPerSession:       ag.MaxCallsPerSession,
			AllowCompletion:          ag.AllowCompletion,
			AllowLogLevel:            ag.AllowLogLevel,
			Delegation: CompiledDelegation{
				AllowOnBehalfOf:    ag.Delegation.AllowOnBehalfOf,
				AllowActAs:         actAsSet,
				AllowActAsList:     append([]string(nil), ag.Delegation.AllowActAs...),
				MaxDelegationDepth: ag.Delegation.MaxDelegationDepth,
			},
			RateLimits:     ag.RateLimits,
			AllowResources: append([]string(nil), ag.AllowResources...),
			AllowPrompts:   append([]string(nil), ag.AllowPrompts...),
			ForbidTools:    make(map[string]*CompiledForbidTool, len(ag.ForbidTools)),
			AllowTools:     make(map[string]*CompiledAllowTool, len(ag.AllowTools)),
			Flows:          make([]CompiledFlowRule, len(ag.Flows)),
			delegationDenyRule: []core.RuleRef{{
				ID:          agentID + ".forbid.delegation",
				Outcome:     core.Block,
				Reason:      fmt.Sprintf("Agent %q is not permitted to act on behalf of another principal.", agentID),
				Remediation: "Execute the request directly under the authorized principal.",
				Taxonomy:    []string{"OWASP-ASI03"},
			}},
			defaultDenyRule: []core.RuleRef{{
				ID:          agentID + ".default_deny.tool_not_allowed",
				Outcome:     core.Block,
				Reason:      fmt.Sprintf("Tool is not in agent %q allowlist (default deny).", agentID),
				Remediation: "Use an authorized tool for this agent role.",
				Taxonomy:    []string{"OWASP-ASI03", "OWASP-LLM06"},
			}},
			classExceededRule: []core.RuleRef{{
				ID:          agentID + ".forbid.resource_class_exceeded",
				Outcome:     core.Block,
				Reason:      fmt.Sprintf("Resolved resource classification exceeds agent %q ceiling.", agentID),
				Remediation: "Access only resources within this agent's permitted classification tier.",
				Taxonomy:    []string{"OWASP-ASI03", "OWASP-LLM02"},
			}},
		}

		if ag.TimeWindow != nil {
			loc, err := time.LoadLocation(ag.TimeWindow.TZ)
			if err != nil {
				return nil, invalidf("agent %s time_window tz: %w", agentID, err)
			}
			startMin, _ := parseHHMM(ag.TimeWindow.Start)
			endMin, _ := parseHHMM(ag.TimeWindow.End)
			out, _ := core.ParseOutcome(ag.TimeWindow.OutsideAction)
			ref := core.RuleRef{
				ID:          agentID + ".time_window",
				Outcome:     out,
				Reason:      fmt.Sprintf("Call is outside agent %q permitted operating window (%s-%s %s).", agentID, ag.TimeWindow.Start, ag.TimeWindow.End, ag.TimeWindow.TZ),
				Remediation: "Retry during permitted operating hours or obtain step-up approval.",
			}
			spec.TimeWindow = &CompiledTimeWindow{
				Start:         ag.TimeWindow.Start,
				End:           ag.TimeWindow.End,
				TZ:            ag.TimeWindow.TZ,
				loc:           loc,
				startMin:      startMin,
				endMin:        endMin,
				OutsideAction: out,
				rule:          ref,
				singleRule:    []core.RuleRef{ref},
			}
		}

		for _, ft := range ag.ForbidTools {
			ref := core.RuleRef{
				ID:          ft.ID,
				Outcome:     core.Block,
				Reason:      ft.Reason,
				Remediation: ft.Remediation,
				Taxonomy:    append([]string(nil), ft.Taxonomy...),
			}
			spec.ForbidTools[ft.Tool] = &CompiledForbidTool{
				Tool:       ft.Tool,
				Rule:       ref,
				singleRule: []core.RuleRef{ref},
			}
		}

		allowedNames := make([]string, 0, len(ag.AllowTools))
		for _, at := range ag.AllowTools {
			allowedNames = append(allowedNames, at.Tool)
			cat := &CompiledAllowTool{
				Tool:                     at.Tool,
				ID:                       at.ID,
				RevealSecrets:            at.RevealSecrets,
				RequireApprovalBoundArgs: at.RequireApprovalBoundArgs,
				VerifyTrustedPayment:     at.VerifyTrustedPayment,
				ArgRules:                 make([]CompiledArgRule, len(at.ArgRules)),
				ForbidWhen:               make([]CompiledForbidWhen, len(at.ForbidWhen)),
				StepUpWhen:               make([]CompiledStepUpWhen, len(at.StepUpWhen)),
				allowRule: []core.RuleRef{{
					ID:      at.ID,
					Outcome: core.Allow,
				}},
			}
			if at.RateLimit != nil {
				rl := *at.RateLimit
				cat.RateLimit = &rl
			}
			if at.MaxResourceClass != "" {
				tc, _ := core.ParseClass(at.MaxResourceClass)
				cat.HasMaxResourceClass = true
				cat.MaxResourceClass = tc
			}
			boundRef := core.RuleRef{
				ID:          agentID + ".require_bound_approval." + at.Tool,
				Outcome:     core.StepUpValidation,
				Reason:      fmt.Sprintf("Tool %q requires human approval bound to these exact arguments.", at.Tool),
				Remediation: "Obtain explicit step-up approval bound to these exact arguments.",
				Taxonomy:    []string{"OWASP-ASI02"},
			}
			cat.boundApproveRef = boundRef
			cat.boundApproveOne = []core.RuleRef{boundRef}
			// verify_trusted_payment refs (POLICY §4.4): neither can be cleared by a bound approval.
			cat.trustedMismatchRef = core.RuleRef{
				ID:          "policy.payment.trusted_invoice_mismatch",
				Outcome:     core.Block,
				Reason:      fmt.Sprintf("Payment for tool %q does not match the trusted invoice on file (amount or bank account differ).", at.Tool),
				Remediation: "Pay the invoice exactly as recorded, or correct the payment reference with Finance.",
				Taxonomy:    []string{"OWASP-LLM01", "OWASP-ASI01"},
			}
			cat.unverifiedInvoiceRef = core.RuleRef{
				ID:          "policy.payment.unverified_invoice",
				Outcome:     core.StepUpValidation,
				Reason:      fmt.Sprintf("Payment for tool %q refers to an invoice this session never read from a trusted source.", at.Tool),
				Remediation: "Read the invoice from the trusted finance system first, or obtain bound human approval.",
				Taxonomy:    []string{"OWASP-ASI02", "OWASP-LLM06"},
			}

			for i, ar := range at.ArgRules {
				p, err := parsePath(ar.Path)
				if err != nil {
					return nil, invalidf("agent %s tool %s arg_rules[%d]: %w", agentID, at.Tool, i, err)
				}
				var re *regexp.Regexp
				if ar.Regex != "" {
					re, err = regexp.Compile(ar.Regex)
					if err != nil {
						return nil, invalidf("agent %s tool %s arg_rules[%d]: %w", agentID, at.Tool, i, err)
					}
				}
				cidrs := make([]netip.Prefix, len(ar.DeniedCIDRs))
				for k, c := range ar.DeniedCIDRs {
					pfx, err := netip.ParsePrefix(c)
					if err != nil {
						return nil, invalidf("agent %s tool %s arg_rules[%d] cidr %q: %w", agentID, at.Tool, i, c, err)
					}
					cidrs[k] = pfx
				}
				out, _ := core.ParseOutcome(ar.Action)
				ref := core.RuleRef{
					ID:          ar.ID,
					Outcome:     out,
					Reason:      ar.Reason,
					Remediation: ar.Remediation,
					Taxonomy:    append([]string(nil), ar.Taxonomy...),
				}
				cat.ArgRules[i] = CompiledArgRule{
					ID:                  ar.ID,
					Path:                ar.Path,
					path:                p,
					Required:            ar.Required,
					MaxLen:              cloneIntPtr(ar.MaxLen),
					MinLen:              cloneIntPtr(ar.MinLen),
					RegexRaw:            ar.Regex,
					Regex:               re,
					AllowedPrefixes:     append([]string(nil), ar.AllowedPrefixes...),
					DeniedPrefixes:      append([]string(nil), ar.DeniedPrefixes...),
					Enum:                append([]string(nil), ar.Enum...),
					ForbidWildcards:     ar.ForbidWildcards,
					InternalDomainsOnly: ar.InternalDomainsOnly,
					URLAllowlistOnly:    ar.URLAllowlistOnly,
					MinNum:              cloneFloatPtr(ar.MinNum),
					MaxNum:              cloneFloatPtr(ar.MaxNum),
					GtNum:               cloneFloatPtr(ar.GtNum),
					LtNum:               cloneFloatPtr(ar.LtNum),
					MaxItems:            cloneIntPtr(ar.MaxItems),
					DeniedCIDRsRaw:      append([]string(nil), ar.DeniedCIDRs...),
					DeniedCIDRs:         cidrs,
					Action:              out,
					Shadow:              ar.Shadow,
					Rule:                ref,
					singleRule:          []core.RuleRef{ref},
				}
			}

			for i, fw := range at.ForbidWhen {
				out, _ := core.ParseOutcome(fw.Action)
				ref := core.RuleRef{
					ID:          fw.ID,
					Outcome:     out,
					Reason:      fw.Reason,
					Remediation: fw.Remediation,
					Taxonomy:    append([]string(nil), fw.Taxonomy...),
				}
				cat.ForbidWhen[i] = CompiledForbidWhen{
					ID:                     fw.ID,
					WhenUntrustedContent:   fw.WhenUntrustedContent,
					RequireNoBoundApproval: fw.RequireNoBoundApproval,
					Action:                 out,
					Shadow:                 fw.Shadow,
					Rule:                   ref,
					singleRule:             []core.RuleRef{ref},
				}
			}

			for i, sw := range at.StepUpWhen {
				var p compiledPath
				if !sw.Always {
					var err error
					p, err = parsePath(sw.ArgPath)
					if err != nil {
						return nil, invalidf("agent %s tool %s step_up_when[%d]: %w", agentID, at.Tool, i, err)
					}
				}
				var re *regexp.Regexp
				if sw.MatchRegex != "" {
					var err error
					re, err = regexp.Compile(sw.MatchRegex)
					if err != nil {
						return nil, invalidf("agent %s tool %s step_up_when[%d]: %w", agentID, at.Tool, i, err)
					}
				}
				ref := core.RuleRef{
					ID:          sw.ID,
					Outcome:     core.StepUpValidation,
					Reason:      sw.Reason,
					Remediation: sw.Remediation,
					Taxonomy:    append([]string(nil), sw.Taxonomy...),
				}
				cat.StepUpWhen[i] = CompiledStepUpWhen{
					ID:            sw.ID,
					Always:        sw.Always,
					ArgPath:       sw.ArgPath,
					path:          p,
					GtNum:         cloneFloatPtr(sw.GtNum),
					LtNum:         cloneFloatPtr(sw.LtNum),
					MatchRegexRaw: sw.MatchRegex,
					MatchRegex:    re,
					MatchBool:     cloneBoolPtr(sw.MatchBool),
					Shadow:        sw.Shadow,
					Rule:          ref,
					singleRule:    []core.RuleRef{ref},
				}
			}

			spec.AllowTools[at.Tool] = cat
		}
		sort.Strings(allowedNames)
		spec.allowedToolNames = allowedNames

		for i, fl := range ag.Flows {
			fc, _ := core.ParseClass(fl.FromClass)
			out, _ := core.ParseOutcome(fl.Action)
			sinks := make(map[string]struct{}, len(fl.ToSinkClasses))
			for _, s := range fl.ToSinkClasses {
				sinks[s] = struct{}{}
			}
			ref := core.RuleRef{
				ID:          fl.ID,
				Outcome:     out,
				Reason:      fl.Reason,
				Remediation: fl.Remediation,
				Taxonomy:    append([]string(nil), fl.Taxonomy...),
			}
			spec.Flows[i] = CompiledFlowRule{
				ID:            fl.ID,
				FromClass:     fc,
				ToSinkClasses: sinks,
				ToSinkList:    append([]string(nil), fl.ToSinkClasses...),
				ExternalOnly:  fl.ExternalOnly,
				Action:        out,
				Shadow:        fl.Shadow,
				Rule:          ref,
				singleRule:    []core.RuleRef{ref},
			}
		}

		snap.Agents[agentID] = spec
	}

	return snap, nil
}

// compilePins turns the `pins:` block into the immutable claim list the gateway enforces (PROXY D10, TM-25).
func compilePins(p PinsYAML) PinSet {
	out := PinSet{Instructions: p.Instructions, Tools: make([]PinClaim, 0, len(p.Tools))}
	seen := make(map[[2]string]bool, len(p.Tools))
	for _, t := range p.Tools {
		k := [2]string{t.Tool, t.Server}
		if seen[k] {
			continue // the linter reports it; a duplicate never widens the set
		}
		seen[k] = true
		out.Tools = append(out.Tools, PinClaim{Tool: t.Tool, Server: t.Server, Alias: t.Alias, SHA256: strings.ToLower(t.SHA256)})
	}
	sort.Slice(out.Tools, func(i, j int) bool {
		if out.Tools[i].Tool != out.Tools[j].Tool {
			return out.Tools[i].Tool < out.Tools[j].Tool
		}
		return out.Tools[i].Server < out.Tools[j].Server
	})
	return out
}

// DiffPrivilege deterministically compares old and next snapshots and returns:
//   - change: PrivilegeExpanded, PrivilegeNarrowed, or PrivilegeUnchanged
//   - expanded: sorted list of human-readable privilege expansion items (empty unless expanded).
//
//nolint:gocyclo // a flat per-field old-vs-next comparison, one independent branch per policy field
func DiffPrivilege(old, next *Snapshot) (string, []string) {
	if old == nil || next == nil {
		return PrivilegeUnchanged, nil
	}
	var expanded []string
	narrowed := false

	// Global settings.
	if old.Global.RequireSignedPins && !next.Global.RequireSignedPins {
		expanded = append(expanded, "global.require_signed_pins disabled")
	} else if !old.Global.RequireSignedPins && next.Global.RequireSignedPins {
		narrowed = true
	}

	// Pins: removing an approval is an expansion (the tool falls back to trust-on-first-use, TM-25).
	if old.Pins.Instructions != "" && next.Pins.Instructions != old.Pins.Instructions {
		expanded = append(expanded, "pins.instructions removed or changed")
	}
	for _, cp := range old.Pins.Tools {
		if !slices.ContainsFunc(next.Pins.Tools, func(n PinClaim) bool { return n == cp }) {
			expanded = append(expanded, fmt.Sprintf("pins.tools entry removed or changed: %s/%s", cp.Tool, cp.Server))
		}
	}

	// Passthrough methods.
	for method := range next.Passthrough {
		if _, existed := old.Passthrough[method]; !existed {
			expanded = append(expanded, fmt.Sprintf("passthrough_method added: %s", method))
		}
	}
	for method := range old.Passthrough {
		if _, exists := next.Passthrough[method]; !exists {
			narrowed = true
		}
	}

	// Org allowlists.
	oldDomains := sliceToSet(old.Org.InternalDomains)
	nextDomains := sliceToSet(next.Org.InternalDomains)
	for d := range nextDomains {
		if _, ok := oldDomains[d]; !ok {
			expanded = append(expanded, fmt.Sprintf("org.internal_domains added: %s", d))
		}
	}
	for d := range oldDomains {
		if _, ok := nextDomains[d]; !ok {
			narrowed = true
		}
	}

	oldURLs := sliceToSet(old.Org.URLAllowlist)
	nextURLs := sliceToSet(next.Org.URLAllowlist)
	for u := range nextURLs {
		if _, ok := oldURLs[u]; !ok {
			expanded = append(expanded, fmt.Sprintf("org.url_allowlist added: %s", u))
		}
	}
	for u := range oldURLs {
		if _, ok := nextURLs[u]; !ok {
			narrowed = true
		}
	}

	// Agents.
	for agentID, nextAg := range next.Agents {
		oldAg, existed := old.Agents[agentID]
		if !existed {
			expanded = append(expanded, fmt.Sprintf("agent added: %s", agentID))
			continue
		}
		if nextAg.MaxResourceClass > oldAg.MaxResourceClass {
			expanded = append(expanded, fmt.Sprintf("agent %s max_resource_class raised: %s -> %s", agentID, oldAg.MaxResourceClass, nextAg.MaxResourceClass))
		} else if nextAg.MaxResourceClass < oldAg.MaxResourceClass {
			narrowed = true
		}
		if !oldAg.AllowCompletion && nextAg.AllowCompletion {
			expanded = append(expanded, fmt.Sprintf("agent %s allow_completion enabled", agentID))
		} else if oldAg.AllowCompletion && !nextAg.AllowCompletion {
			narrowed = true
		}
		if !oldAg.AllowLogLevel && nextAg.AllowLogLevel {
			expanded = append(expanded, fmt.Sprintf("agent %s allow_log_level enabled", agentID))
		} else if oldAg.AllowLogLevel && !nextAg.AllowLogLevel {
			narrowed = true
		}

		// Delegation.
		if !oldAg.Delegation.AllowOnBehalfOf && nextAg.Delegation.AllowOnBehalfOf {
			expanded = append(expanded, fmt.Sprintf("agent %s delegation.allow_on_behalf_of enabled", agentID))
		} else if oldAg.Delegation.AllowOnBehalfOf && !nextAg.Delegation.AllowOnBehalfOf {
			narrowed = true
		}
		if nextAg.Delegation.MaxDelegationDepth > oldAg.Delegation.MaxDelegationDepth {
			expanded = append(expanded, fmt.Sprintf("agent %s delegation.max_delegation_depth raised: %d -> %d", agentID, oldAg.Delegation.MaxDelegationDepth, nextAg.Delegation.MaxDelegationDepth))
		} else if nextAg.Delegation.MaxDelegationDepth < oldAg.Delegation.MaxDelegationDepth {
			narrowed = true
		}
		for act := range nextAg.Delegation.AllowActAs {
			if _, ok := oldAg.Delegation.AllowActAs[act]; !ok {
				expanded = append(expanded, fmt.Sprintf("agent %s delegation.allow_act_as added: %s", agentID, act))
			}
		}
		for act := range oldAg.Delegation.AllowActAs {
			if _, ok := nextAg.Delegation.AllowActAs[act]; !ok {
				narrowed = true
			}
		}

		// Time window.
		switch {
		case oldAg.TimeWindow != nil && nextAg.TimeWindow == nil:
			expanded = append(expanded, fmt.Sprintf("agent %s time_window removed", agentID))
		case oldAg.TimeWindow == nil && nextAg.TimeWindow != nil:
			narrowed = true
		case oldAg.TimeWindow != nil && nextAg.TimeWindow != nil:
			if nextAg.TimeWindow.OutsideAction < oldAg.TimeWindow.OutsideAction {
				expanded = append(expanded, fmt.Sprintf("agent %s time_window outside_action relaxed: %s -> %s", agentID, oldAg.TimeWindow.OutsideAction, nextAg.TimeWindow.OutsideAction))
			} else if nextAg.TimeWindow.OutsideAction > oldAg.TimeWindow.OutsideAction {
				narrowed = true
			}
		}

		// Resources & Prompts.
		oldRes := sliceToSet(oldAg.AllowResources)
		nextRes := sliceToSet(nextAg.AllowResources)
		for r := range nextRes {
			if _, ok := oldRes[r]; !ok {
				expanded = append(expanded, fmt.Sprintf("agent %s allow_resources added: %s", agentID, r))
			}
		}
		for r := range oldRes {
			if _, ok := nextRes[r]; !ok {
				narrowed = true
			}
		}
		oldPrompts := sliceToSet(oldAg.AllowPrompts)
		nextPrompts := sliceToSet(nextAg.AllowPrompts)
		for p := range nextPrompts {
			if _, ok := oldPrompts[p]; !ok {
				expanded = append(expanded, fmt.Sprintf("agent %s allow_prompts added: %s", agentID, p))
			}
		}
		for p := range oldPrompts {
			if _, ok := nextPrompts[p]; !ok {
				narrowed = true
			}
		}

		// ForbidTools removed.
		for toolName := range oldAg.ForbidTools {
			if _, ok := nextAg.ForbidTools[toolName]; !ok {
				expanded = append(expanded, fmt.Sprintf("agent %s forbid_tools removed: %s", agentID, toolName))
			}
		}
		for toolName := range nextAg.ForbidTools {
			if _, ok := oldAg.ForbidTools[toolName]; !ok {
				narrowed = true
			}
		}

		// AllowTools added / modified.
		for toolName, nextT := range nextAg.AllowTools {
			oldT, existed := oldAg.AllowTools[toolName]
			if !existed {
				expanded = append(expanded, fmt.Sprintf("agent %s allow_tools added: %s", agentID, toolName))
				continue
			}
			oldCeil := oldAg.MaxResourceClass
			if oldT.HasMaxResourceClass {
				oldCeil = oldT.MaxResourceClass
			}
			nextCeil := nextAg.MaxResourceClass
			if nextT.HasMaxResourceClass {
				nextCeil = nextT.MaxResourceClass
			}
			if nextCeil > oldCeil {
				expanded = append(expanded, fmt.Sprintf("agent %s tool %s max_resource_class raised: %s -> %s", agentID, toolName, oldCeil, nextCeil))
			} else if nextCeil < oldCeil {
				narrowed = true
			}

			if !oldT.RevealSecrets && nextT.RevealSecrets {
				expanded = append(expanded, fmt.Sprintf("agent %s tool %s reveal_secrets enabled", agentID, toolName))
			} else if oldT.RevealSecrets && !nextT.RevealSecrets {
				narrowed = true
			}

			if oldT.RequireApprovalBoundArgs && !nextT.RequireApprovalBoundArgs {
				expanded = append(expanded, fmt.Sprintf("agent %s tool %s require_approval_bound_args disabled", agentID, toolName))
			} else if !oldT.RequireApprovalBoundArgs && nextT.RequireApprovalBoundArgs {
				narrowed = true
			}

			// Compare arg_rules by ID.
			oldArgs := make(map[string]CompiledArgRule, len(oldT.ArgRules))
			for _, r := range oldT.ArgRules {
				oldArgs[r.ID] = r
			}
			nextArgs := make(map[string]CompiledArgRule, len(nextT.ArgRules))
			for _, r := range nextT.ArgRules {
				nextArgs[r.ID] = r
			}
			for id, oa := range oldArgs {
				na, ok := nextArgs[id]
				if !ok {
					expanded = append(expanded, fmt.Sprintf("agent %s tool %s arg_rule removed: %s", agentID, toolName, id))
					continue
				}
				if na.Action < oa.Action {
					expanded = append(expanded, fmt.Sprintf("agent %s tool %s arg_rule %s action relaxed: %s -> %s", agentID, toolName, id, oa.Action, na.Action))
				} else if na.Action > oa.Action {
					narrowed = true
				}
				if oa.MaxNum != nil && (na.MaxNum == nil || *na.MaxNum > *oa.MaxNum) {
					expanded = append(expanded, fmt.Sprintf("agent %s tool %s arg_rule %s max_num relaxed", agentID, toolName, id))
				} else if (oa.MaxNum == nil && na.MaxNum != nil) || (oa.MaxNum != nil && na.MaxNum != nil && *na.MaxNum < *oa.MaxNum) {
					narrowed = true
				}
				if oa.Required && !na.Required {
					expanded = append(expanded, fmt.Sprintf("agent %s tool %s arg_rule %s required disabled", agentID, toolName, id))
				} else if !oa.Required && na.Required {
					narrowed = true
				}
			}
			for id := range nextArgs {
				if _, ok := oldArgs[id]; !ok {
					narrowed = true
				}
			}

			// Compare forbid_when by ID.
			oldFW := make(map[string]CompiledForbidWhen, len(oldT.ForbidWhen))
			for _, r := range oldT.ForbidWhen {
				oldFW[r.ID] = r
			}
			nextFW := make(map[string]CompiledForbidWhen, len(nextT.ForbidWhen))
			for _, r := range nextT.ForbidWhen {
				nextFW[r.ID] = r
			}
			for id, of := range oldFW {
				nf, ok := nextFW[id]
				if !ok {
					expanded = append(expanded, fmt.Sprintf("agent %s tool %s forbid_when removed: %s", agentID, toolName, id))
					continue
				}
				if nf.Action < of.Action {
					expanded = append(expanded, fmt.Sprintf("agent %s tool %s forbid_when %s action relaxed: %s -> %s", agentID, toolName, id, of.Action, nf.Action))
				} else if nf.Action > of.Action {
					narrowed = true
				}
			}
			for id := range nextFW {
				if _, ok := oldFW[id]; !ok {
					narrowed = true
				}
			}

			// Compare step_up_when by ID.
			oldSU := make(map[string]CompiledStepUpWhen, len(oldT.StepUpWhen))
			for _, r := range oldT.StepUpWhen {
				oldSU[r.ID] = r
			}
			nextSU := make(map[string]CompiledStepUpWhen, len(nextT.StepUpWhen))
			for _, r := range nextT.StepUpWhen {
				nextSU[r.ID] = r
			}
			for id := range oldSU {
				if _, ok := nextSU[id]; !ok {
					expanded = append(expanded, fmt.Sprintf("agent %s tool %s step_up_when removed: %s", agentID, toolName, id))
				}
			}
			for id := range nextSU {
				if _, ok := oldSU[id]; !ok {
					narrowed = true
				}
			}
		}
		for toolName := range oldAg.AllowTools {
			if _, ok := nextAg.AllowTools[toolName]; !ok {
				narrowed = true
			}
		}

		// Compare flows by ID.
		oldFlows := make(map[string]CompiledFlowRule, len(oldAg.Flows))
		for _, f := range oldAg.Flows {
			oldFlows[f.ID] = f
		}
		nextFlows := make(map[string]CompiledFlowRule, len(nextAg.Flows))
		for _, f := range nextAg.Flows {
			nextFlows[f.ID] = f
		}
		for id, of := range oldFlows {
			nf, ok := nextFlows[id]
			if !ok {
				expanded = append(expanded, fmt.Sprintf("agent %s flow removed: %s", agentID, id))
				continue
			}
			if nf.Action < of.Action {
				expanded = append(expanded, fmt.Sprintf("agent %s flow %s action relaxed: %s -> %s", agentID, id, of.Action, nf.Action))
			} else if nf.Action > of.Action {
				narrowed = true
			}
			if nf.FromClass > of.FromClass {
				expanded = append(expanded, fmt.Sprintf("agent %s flow %s from_class raised: %s -> %s", agentID, id, of.FromClass, nf.FromClass))
			} else if nf.FromClass < of.FromClass {
				narrowed = true
			}
		}
		for id := range nextFlows {
			if _, ok := oldFlows[id]; !ok {
				narrowed = true
			}
		}
	}
	for agentID := range old.Agents {
		if _, ok := next.Agents[agentID]; !ok {
			narrowed = true
		}
	}

	if len(expanded) > 0 {
		sort.Strings(expanded)
		return PrivilegeExpanded, expanded
	}
	if narrowed {
		return PrivilegeNarrowed, nil
	}
	return PrivilegeUnchanged, nil
}

func parseHHMM(s string) (int, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 2 {
		return 0, fmt.Errorf("time must be HH:MM, got %q", s)
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, fmt.Errorf("invalid HH:MM time %q", s)
	}
	return h*60 + m, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sliceToSet(xs []string) map[string]struct{} {
	s := make(map[string]struct{}, len(xs))
	for _, x := range xs {
		s[x] = struct{}{}
	}
	return s
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneFloatPtr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

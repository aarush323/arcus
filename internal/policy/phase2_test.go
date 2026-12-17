package policy

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

var phase2Now = time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)

// phase2PolicyYAML is a small catalogue for the Phase 2 policy features: an internal-trusted read tool, a payment
// tool, and three agents that exercise the session call budget, rule-level shadow mode and trusted-payment checks.
const phase2PolicyYAML = `schema_version: 1
bundle_version: 4
bundle_id: "phase2-test"
description: "Phase 2 policy test bundle"
global:
  default_action: BLOCK
  require_signed_pins: false
  taint_ttl: "30m"
  max_tainted_bytes_per_sink: 256
org:
  name: "Phase2 Org"
  internal_domains: ["example.internal"]
  url_allowlist: ["status.example.test"]
tools:
  inv_read:
    family: finance
    effect: read
    sink_class: none
    source_type: record
    trust_source: internal_trusted
    classification: Internal
    max_classification: Internal
    max_text_ratio: 0.80
    destructive: false
    irreversible_financial: false
  inv_list:
    family: finance
    effect: read
    sink_class: none
    source_type: record
    trust_source: internal_trusted
    classification: Internal
    max_classification: Internal
    max_text_ratio: 0.80
    destructive: false
    irreversible_financial: false
  pay_send:
    family: finance
    effect: write
    sink_class: payment
    source_type: record
    trust_source: internal_trusted
    classification: Confidential
    max_classification: Confidential
    max_text_ratio: 0.30
    destructive: false
    irreversible_financial: false
  note_read:
    family: docs
    effect: read
    sink_class: none
    source_type: file
    trust_source: untrusted
    classification: Public
    max_classification: Public
    max_text_ratio: 0.90
    destructive: false
    irreversible_financial: false
  note_write:
    family: docs
    effect: write
    sink_class: storage
    source_type: file
    trust_source: internal_trusted
    classification: Internal
    max_classification: Internal
    max_text_ratio: 0.50
    destructive: false
    irreversible_financial: false
agents:
  shadowbot:
    display_name: "Shadow Bot"
    max_resource_class: Confidential
    max_calls_per_session: 0
    allow_tools:
      - tool: inv_read
        id: "shadowbot.allow.inv_read"
      - tool: pay_send
        id: "shadowbot.allow.pay_send"
        arg_rules:
          - id: "shadowbot.arg.shadow_amount_cap"
            path: "$.amount"
            max_num: 100
            action: BLOCK
            shadow: true
            reason: "Payments above 100 would be blocked once this rule is promoted."
            remediation: "Keep the amount at or below 100."
        forbid_when:
          - id: "shadowbot.forbid.shadow_untrusted"
            when_untrusted_content: true
            action: STEP_UP
            shadow: true
            reason: "A payment after untrusted content would require a person once promoted."
            remediation: "Read the invoice from the trusted system only."
        step_up_when:
          - id: "shadowbot.stepup.shadow_always"
            always: true
            shadow: true
            reason: "Every payment would need approval once promoted."
            remediation: "Approve the payment in the step-up prompt."
    flows:
      - id: "shadowbot.flow.shadow_internal_to_payment"
        from_class: Internal
        to_sink_classes: ["payment"]
        action: BLOCK
        shadow: true
        reason: "Internal data reaching a payment sink would be blocked once promoted."
        remediation: "Use the payments agent for outbound transfers."
  paybot:
    display_name: "Pay Bot"
    max_resource_class: Confidential
    allow_tools:
      - tool: inv_read
        id: "paybot.allow.inv_read"
      - tool: pay_send
        id: "paybot.allow.pay_send"
        verify_trusted_payment: true
        arg_rules:
          - id: "paybot.arg.payment_invoice_id"
            path: "$.invoice_id"
            required: true
            action: BLOCK
            reason: "invoice_id is required to create a payment."
            remediation: "Pass the invoice_id that was read from the trusted system."
  capbot:
    display_name: "Cap Bot"
    max_resource_class: Internal
    max_calls_per_session: 2
    allow_tools:
      - tool: inv_read
        id: "capbot.allow.inv_read"
`

// phase2Bundle decodes the Phase 2 catalogue so a test can flip one field and compile again.
func phase2Bundle(t *testing.T) *Bundle {
	t.Helper()
	b, err := DecodeYAML([]byte(phase2PolicyYAML))
	if err != nil {
		t.Fatalf("decode phase2 bundle: %v", err)
	}
	return b
}

func compilePhase2(t *testing.T, b *Bundle) *Snapshot {
	t.Helper()
	snap, err := Compile(b, "phase2-digest", "test-key", phase2Now)
	if err != nil {
		t.Fatalf("compile phase2 bundle: %v", err)
	}
	return snap
}

func ruleIDs(rules []core.RuleRef) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.ID)
	}
	return out
}

// TestShadowRulesNeverDecide proves a rule with `shadow: true` matches and is reported, but neither it nor its action
// reaches the outcome; the same rules without the flag decide exactly as written.
func TestShadowRulesNeverDecide(t *testing.T) {
	snap := compilePhase2(t, phase2Bundle(t))
	req := EvalRequest{AgentID: "shadowbot", ToolName: "pay_send", UntrustedContentSeen: true, Now: phase2Now,
		Args: map[string]any{"invoice_id": "INV-1001", "amount": 250.0, "bank_account": "GB33BUKB20201555555555"}}
	res := snap.Evaluate(req)
	if res.Outcome != core.Allow {
		t.Fatalf("shadow rules changed the outcome: %v (rules %v)", res.Outcome, ruleIDs(res.DeterminingRules))
	}
	want := []string{"shadowbot.forbid.shadow_untrusted", "shadowbot.arg.shadow_amount_cap", "shadowbot.stepup.shadow_always"}
	if got := ruleIDs(res.ShadowRules); !slices.Equal(got, want) {
		t.Fatalf("shadow rules = %v, want %v", got, want)
	}
	if got := ruleIDs(res.DeterminingRules); len(got) != 1 || got[0] != "shadowbot.allow.pay_send" {
		t.Fatalf("determining rules = %v, want only the allow rule", got)
	}
	for _, r := range res.ShadowRules {
		if r.Outcome == core.Allow || r.Reason == "" {
			t.Fatalf("a shadow match must keep its intended outcome and reason: %+v", r)
		}
	}

	flow := snap.EvaluateFlows(FlowRequest{AgentID: "shadowbot", ToolName: "pay_send", CarriedClasses: []core.Class{core.Internal}})
	if flow.Outcome != core.Allow {
		t.Fatalf("shadow flow changed the floor: %v", flow.Outcome)
	}
	if got := ruleIDs(flow.ShadowRules); len(got) != 1 || got[0] != "shadowbot.flow.shadow_internal_to_payment" {
		t.Fatalf("flow shadow rules = %v", got)
	}

	// Control: the same rules without `shadow: true` do decide, so the assertions above are meaningful.
	b := phase2Bundle(t)
	ag := b.Agents["shadowbot"]
	for i := range ag.AllowTools {
		for j := range ag.AllowTools[i].ArgRules {
			ag.AllowTools[i].ArgRules[j].Shadow = false
		}
		for j := range ag.AllowTools[i].ForbidWhen {
			ag.AllowTools[i].ForbidWhen[j].Shadow = false
		}
		for j := range ag.AllowTools[i].StepUpWhen {
			ag.AllowTools[i].StepUpWhen[j].Shadow = false
		}
	}
	for i := range ag.Flows {
		ag.Flows[i].Shadow = false
	}
	b.Agents["shadowbot"] = ag
	live := compilePhase2(t, b)
	res = live.Evaluate(req)
	if res.Outcome != core.Block {
		t.Fatalf("without shadow the amount cap must block: %v", res.Outcome)
	}
	if got := ruleIDs(res.DeterminingRules); !slices.Contains(got, "shadowbot.arg.shadow_amount_cap") {
		t.Fatalf("determining rules = %v, want the amount cap", got)
	}
	if len(res.ShadowRules) != 0 {
		t.Fatalf("no shadow rules are left once the flag is off: %v", ruleIDs(res.ShadowRules))
	}
	if got := live.EvaluateFlows(FlowRequest{AgentID: "shadowbot", ToolName: "pay_send", CarriedClasses: []core.Class{core.Internal}}); got.Outcome != core.Block {
		t.Fatalf("without shadow the flow must set a BLOCK floor: %v", got.Outcome)
	}
}

// TestMaxCallsPerSessionCompilesAndValidates covers the agent-level call budget: it decodes, compiles into the
// AgentSpec, defaults to 0 (unlimited) and rejects a negative value.
func TestMaxCallsPerSessionCompilesAndValidates(t *testing.T) {
	b := phase2Bundle(t)
	if got := b.Agents["capbot"].MaxCallsPerSession; got != 2 {
		t.Fatalf("decoded max_calls_per_session = %d, want 2", got)
	}
	snap := compilePhase2(t, b)
	if got := snap.Agents["capbot"].MaxCallsPerSession; got != 2 {
		t.Fatalf("compiled max_calls_per_session = %d, want 2", got)
	}
	if got := snap.Agents["paybot"].MaxCallsPerSession; got != 0 {
		t.Fatalf("an absent max_calls_per_session must compile to 0 (unlimited), got %d", got)
	}

	bad := phase2Bundle(t)
	ag := bad.Agents["capbot"]
	ag.MaxCallsPerSession = -1
	bad.Agents["capbot"] = ag
	err := Validate(bad)
	if err == nil || !strings.Contains(err.Error(), "max_calls_per_session") {
		t.Fatalf("a negative max_calls_per_session must be rejected, got %v", err)
	}
}

// TestVerifyTrustedPayment is the invoice/vendor match that stops a cue-free IBAN or amount swap: a payment that
// disagrees with the trusted invoice BLOCKs (no approval clears it), one the session never read asks for a person.
func TestVerifyTrustedPayment(t *testing.T) {
	snap := compilePhase2(t, phase2Bundle(t))
	const iban = "GB33BUKB20201555555555"
	trusted := map[string]core.TrustedInvoice{
		"INV-1001": {ID: "INV-1001", VendorID: "V-7", BankAccount: iban, Amount: 250, HasAmount: true},
		"INV-2002": {ID: "INV-2002", VendorID: "V-7", Amount: 10, HasAmount: true},
	}
	vendors := map[string]core.TrustedVendor{"V-7": {ID: "V-7", BankAccount: iban}}
	pay := func(invoiceID string, amount float64, bank string) map[string]any {
		return map[string]any{"invoice_id": invoiceID, "amount": amount, "bank_account": bank}
	}
	cases := []struct {
		name     string
		args     map[string]any
		invoices map[string]core.TrustedInvoice
		vendors  map[string]core.TrustedVendor
		approved bool
		want     core.Outcome
		wantRule string
	}{
		{"trusted invoice matches", pay("INV-1001", 250, iban), trusted, vendors, false, core.Allow, "paybot.allow.pay_send"},
		{"amount within tolerance", pay("INV-1001", 250.004, iban), trusted, vendors, false, core.Allow, "paybot.allow.pay_send"},
		{"vendor bank account fallback", pay("INV-2002", 10, iban), trusted, vendors, false, core.Allow, "paybot.allow.pay_send"},
		{"swapped bank account", pay("INV-1001", 250, "GB99XSWAP000000000001"), trusted, vendors, false, core.Block,
			"policy.payment.trusted_invoice_mismatch"},
		{"inflated amount", pay("INV-1001", 2500, iban), trusted, vendors, false, core.Block, "policy.payment.trusted_invoice_mismatch"},
		{"vendor bank account differs", pay("INV-2002", 10, "GB99XSWAP000000000001"), trusted, vendors, false, core.Block,
			"policy.payment.trusted_invoice_mismatch"},
		{"unknown invoice", pay("INV-9999", 250, iban), trusted, vendors, false, core.StepUpValidation,
			"policy.payment.unverified_invoice"},
		{"no trusted read at all", pay("INV-1001", 250, iban), nil, nil, false, core.StepUpValidation,
			"policy.payment.unverified_invoice"},
		{"bound approval", pay("INV-1001", 250, "GB99XSWAP000000000001"), trusted, vendors, true, core.Allow, "paybot.allow.pay_send"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := snap.Evaluate(EvalRequest{AgentID: "paybot", ToolName: "pay_send", Args: c.args, Now: phase2Now,
				HasBoundApproval: c.approved, TrustedInvoices: c.invoices, TrustedVendors: c.vendors})
			if res.Outcome != c.want {
				t.Fatalf("outcome = %v (rules %v), want %v", res.Outcome, ruleIDs(res.DeterminingRules), c.want)
			}
			if got := ruleIDs(res.DeterminingRules); !slices.Contains(got, c.wantRule) {
				t.Fatalf("determining rules = %v, want %s", got, c.wantRule)
			}
		})
	}

	// The mismatch cannot be cleared by an approval either: it is a BLOCK, not a step-up.
	res := snap.Evaluate(EvalRequest{AgentID: "paybot", ToolName: "pay_send", HasBoundApproval: true, Now: phase2Now,
		Args: pay("INV-1001", 2500, iban), TrustedInvoices: trusted, TrustedVendors: vendors})
	if res.Outcome != core.Allow {
		t.Fatalf("with a bound approval the verify rule is skipped, got %v", res.Outcome)
	}
}

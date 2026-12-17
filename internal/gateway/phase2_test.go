package gateway

import (
	"encoding/json/jsontext"
	"maps"
	"strings"
	"sync"
	"testing"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// phase2Sessions is the cross-call state store the Phase 2 tests read back: it keeps the trusted payment references
// and the applied-call count the way the real store does.
type phase2Sessions struct {
	mu       sync.Mutex
	views    map[core.Scope]core.SessionView
	invoices map[core.Scope]map[string]core.TrustedInvoice
	vendors  map[core.Scope]map[string]core.TrustedVendor
	last     core.Scope
}

func newPhase2Sessions() *phase2Sessions {
	return &phase2Sessions{
		views:    map[core.Scope]core.SessionView{},
		invoices: map[core.Scope]map[string]core.TrustedInvoice{},
		vendors:  map[core.Scope]map[string]core.TrustedVendor{},
	}
}

func (s *phase2Sessions) View(scope core.Scope) core.SessionView {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.views[scope]
	if v.Trust.Alpha == 0 && v.Trust.Beta == 0 {
		v.Trust = core.Trust{Alpha: 9, Beta: 1}
	}
	v.TrustedInvoices = maps.Clone(s.invoices[scope])
	v.TrustedVendors = maps.Clone(s.vendors[scope])
	return v
}

func (s *phase2Sessions) Apply(scope core.Scope, d core.SessionDelta) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = scope
	v := s.views[scope]
	if v.Trust.Alpha == 0 && v.Trust.Beta == 0 {
		v.Trust = core.Trust{Alpha: 9, Beta: 1}
	}
	if d.Call != nil {
		v.TotalCalls++
	}
	if d.StepUp {
		v.StepUps++
	}
	if d.MarkUntrusted {
		v.UntrustedContent = true
	}
	v.Trust.Alpha += d.TrustAlpha
	v.Trust.Beta += d.TrustBeta
	s.views[scope] = v
	for _, inv := range d.AddInvoices {
		if s.invoices[scope] == nil {
			s.invoices[scope] = map[string]core.TrustedInvoice{}
		}
		s.invoices[scope][inv.ID] = inv
	}
	for _, vendor := range d.AddVendors {
		if s.vendors[scope] == nil {
			s.vendors[scope] = map[string]core.TrustedVendor{}
		}
		s.vendors[scope][vendor.ID] = vendor
	}
}

// lastScope is the scope the gateway last applied a delta to.
func (s *phase2Sessions) lastScope() core.Scope {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// phase2Fixture is the shared gateway fixture whose policy is the ACME baseline with mutate applied, and whose
// session store keeps the call count and the trusted payment references.
func phase2Fixture(t *testing.T, mutate func(*policy.Bundle)) (*fixture, *phase2Sessions) {
	t.Helper()
	f := newFixture(t, map[string]string{"tok": "finance"})
	b := acmeBundle(t)
	mutate(b)
	snap, err := policy.Compile(b, "phase2-digest", "test-key", testNow)
	if err != nil {
		t.Fatalf("compile phase 2 policy: %v", err)
	}
	f.gw.d.Policy.(*testPolicyStore).swap(snap)
	sessions := newPhase2Sessions()
	f.gw.d.Sessions = sessions
	return f, sessions
}

func ptrFloat(v float64) *float64 { return &v }

// TestShadowRuleIsAuditedWithoutBlocking (policy `shadow: true`): a rule that would block matches, the call still
// runs, and the signed audit record carries the informational policy.shadow_match signal.
func TestShadowRuleIsAuditedWithoutBlocking(t *testing.T) {
	f, _ := phase2Fixture(t, func(b *policy.Bundle) {
		ag := b.Agents["finance"]
		for i := range ag.AllowTools {
			if ag.AllowTools[i].Tool != "ledger_query" {
				continue
			}
			ag.AllowTools[i].ArgRules = append(ag.AllowTools[i].ArgRules, policy.ArgRuleYAML{
				ID: "finance.arg.shadow_limit_cap", Path: "$.limit", MaxNum: ptrFloat(1), Action: "BLOCK", Shadow: true,
				Reason:      "A ledger row limit above 1 would be blocked once this rule is promoted.",
				Remediation: "Use limit 1.",
			})
		}
		b.Agents["finance"] = ag
	})
	sid := f.handshake(t, "tok", "client-1")
	pinDefsFor(t, f, "tok", sid, ledgerDef)
	f.upstreamAnswers(`{"content":[{"type":"text","text":"ok"}]}`)
	out := f.call("tok", sid, "ledger_query", `{"query":"Globex","range_days":30,"limit":5}`)
	if out.replyError() != 0 {
		t.Fatalf("a shadow rule must not refuse the call: %d (%s)", out.replyError(), resultOf(out))
	}
	if refused := f.audit.kind(core.KindCallRefused); len(refused) != 0 {
		t.Fatalf("a shadow rule must not produce a refusal: %+v", refused)
	}
	var shadow *core.Signal
	for _, in := range f.audit.kind(core.KindCallCompleted) {
		for i, s := range in.Signals {
			if s.ID == "policy.shadow_match" {
				shadow = &in.Signals[i]
			}
		}
	}
	if shadow == nil {
		t.Fatal("the completed record does not carry policy.shadow_match")
	}
	if shadow.Family != core.FamilyPolicy || shadow.Score != 0 || shadow.Hard || shadow.PValue != 1 {
		t.Fatalf("shadow signal must be informational: %+v", *shadow)
	}
	if shadow.Rule != "finance.arg.shadow_limit_cap" || shadow.Note != "shadow BLOCK: A ledger row limit above 1 would be blocked once this rule is promoted." {
		t.Fatalf("shadow signal does not name the rule and its intent: %+v", *shadow)
	}
}

// TestShadowSignalsShape pins the informational signal shadowSignals builds.
func TestShadowSignalsShape(t *testing.T) {
	if got := shadowSignals(nil); got != nil {
		t.Fatalf("no shadow rules must yield no signals, got %+v", got)
	}
	got := shadowSignals([]core.RuleRef{{ID: "a.b", Outcome: core.StepUpValidation, Reason: "because", Taxonomy: []string{"OWASP-ASI01"}}})
	if len(got) != 1 {
		t.Fatalf("got %d signals, want 1", len(got))
	}
	s := got[0]
	if s.ID != "policy.shadow_match" || s.Family != core.FamilyPolicy || s.Score != 0 || s.PValue != 1 || s.Hard {
		t.Fatalf("unexpected signal: %+v", s)
	}
	if s.Rule != "a.b" || s.Note != "shadow STEP_UP_VALIDATION: because" || len(s.Taxonomy) != 1 {
		t.Fatalf("unexpected signal detail: %+v", s)
	}
}

// TestSessionCallBudgetRefusal (agent.max_calls_per_session): the call after the budget is spent is refused and never
// reaches the upstream.
func TestSessionCallBudgetRefusal(t *testing.T) {
	f, sessions := phase2Fixture(t, func(b *policy.Bundle) {
		ag := b.Agents["finance"]
		ag.MaxCallsPerSession = 1
		b.Agents["finance"] = ag
	})
	sid := f.handshake(t, "tok", "client-1")
	pinDefsFor(t, f, "tok", sid, ledgerDef)

	f.upstreamAnswers(`{"content":[{"type":"text","text":"ok"}]}`)
	if out := f.call("tok", sid, "ledger_query", `{"query":"Globex","range_days":30,"limit":5}`); out.replyError() != 0 {
		t.Fatalf("the first call must be allowed: %d", out.replyError())
	}
	if got := sessions.View(sessions.lastScope()).TotalCalls; got != 1 {
		t.Fatalf("TotalCalls = %d after one call, want 1", got)
	}

	f.up.mu.Lock()
	f.up.sent = nil
	f.up.mu.Unlock()
	out := f.call("tok", sid, "ledger_query", `{"query":"Globex","range_days":30,"limit":5}`)
	if !refusalMentions(out.msg.Result, "session.max_calls_exceeded") {
		t.Fatalf("the call after the budget was spent was not refused: %s", resultOf(out))
	}
	if !upstreamIsError(out.msg.Result) {
		t.Fatalf("a refusal must be an isError result: %s", resultOf(out))
	}
	if sent := f.up.lastSent(); sent != nil {
		t.Fatalf("a refused call reached the upstream: %s", sent.Method)
	}
	if got := sessions.View(sessions.lastScope()).TotalCalls; got != 2 {
		t.Fatalf("TotalCalls = %d, want 2 (the refused call still counts)", got)
	}
}

// TestTrustedReferences covers both ways an MCP result carries a payment payload: structuredContent, and JSON inside
// content[*].text.
func TestTrustedReferences(t *testing.T) {
	const iban = "GB33BUKB20201555555555"
	found := func(result string) (map[string]core.TrustedInvoice, map[string]core.TrustedVendor) {
		invoices, vendors := trustedReferences(jsontext.Value(result))
		inv := make(map[string]core.TrustedInvoice, len(invoices))
		for _, i := range invoices {
			inv[i.ID] = i
		}
		ven := make(map[string]core.TrustedVendor, len(vendors))
		for _, v := range vendors {
			ven[v.ID] = v
		}
		return inv, ven
	}

	// JSON embedded in content[*].text.
	inv, ven := found(`{"content":[{"type":"text","text":"{\"invoice_id\":\"INV-1001\",\"vendor_id\":\"V-7\",\"amount\":250.00,\"bank_account\":\"` + iban + `\"}"}]}`)
	if got, ok := inv["INV-1001"]; !ok || !got.HasAmount || got.Amount != 250 || got.VendorID != "V-7" || got.BankAccount != iban {
		t.Fatalf("invoice from content text: %+v", inv)
	}
	if got, ok := ven["V-7"]; !ok || got.BankAccount != iban {
		t.Fatalf("vendor from content text: %+v", ven)
	}

	// structuredContent, an "invoices" list, and a vendor list keyed by id.
	inv, ven = found(`{"structuredContent":{"invoices":[{"invoice_id":"INV-2002","vendor_id":"V-9","amount":"10.50","iban":"GB11X"}]}}`)
	if got, ok := inv["INV-2002"]; !ok || got.Amount != 10.5 || !got.HasAmount || got.BankAccount != "GB11X" {
		t.Fatalf("invoice from structuredContent: %+v", inv)
	}
	if got, ok := ven["V-9"]; !ok || got.BankAccount != "GB11X" {
		t.Fatalf("vendor from structuredContent: %+v", ven)
	}
	if _, ven = found(`{"vendors":[{"id":"V-11","bank_account":"GB22Y"}]}`); ven["V-11"].BankAccount != "GB22Y" {
		t.Fatalf("vendor list keyed by id: %+v", ven)
	}

	// A result with no payment fields records nothing.
	if inv, ven = found(`{"content":[{"type":"text","text":"no invoices here"}],"isError":false}`); len(inv) != 0 || len(ven) != 0 {
		t.Fatalf("unexpected references: %+v %+v", inv, ven)
	}
}

const phase2InvoiceDef = `{"name":"trusted_invoice_read","description":"Read one invoice from the finance system.",` +
	`"inputSchema":{"type":"object","properties":{"invoice_id":{"type":"string"}}}}`

const phase2PayDef = `{"name":"pay_create","description":"Create a payment for one invoice.",` +
	`"inputSchema":{"type":"object","properties":{"invoice_id":{"type":"string"},"amount":{"type":"number"},"bank_account":{"type":"string"}}}}`

// withPaymentTools adds an internal-trusted invoice read and a payment tool guarded by verify_trusted_payment.
func withPaymentTools(b *policy.Bundle) {
	b.Tools["trusted_invoice_read"] = policy.ToolYAML{
		Family: "payments", Effect: "read", SinkClass: "none", SourceType: "record", TrustSource: "internal_trusted",
		Classification: "Internal", MaxClassification: "Internal", MaxTextRatio: 0.8,
	}
	b.Tools["pay_create"] = policy.ToolYAML{
		Family: "payments", Effect: "write", SinkClass: "payment", SourceType: "record", TrustSource: "internal_trusted",
		Classification: "Confidential", MaxClassification: "Confidential", MaxTextRatio: 0.2,
	}
	ag := b.Agents["finance"]
	ag.AllowTools = append(ag.AllowTools,
		policy.AllowToolYAML{Tool: "trusted_invoice_read", ID: "finance.allow.trusted_invoice_read"},
		policy.AllowToolYAML{Tool: "pay_create", ID: "finance.allow.pay_create", VerifyTrustedPayment: true,
			ArgRules: []policy.ArgRuleYAML{{
				ID: "finance.arg.pay_create_invoice_id", Path: "$.invoice_id", Required: true, Action: "BLOCK",
				Reason: "invoice_id is required to create a payment.", Remediation: "Read the invoice first.",
			}}})
	b.Agents["finance"] = ag
}

// TestTrustedInvoiceStopsAPaymentSwap is the end-to-end payment check: one internal-trusted read of the invoice, then
// a matching payment runs, a swapped IBAN is refused without any trigger word, and an invoice the session never read
// needs a person.
func TestTrustedInvoiceStopsAPaymentSwap(t *testing.T) {
	const iban = "GB33BUKB20201555555555"
	f, sessions := phase2Fixture(t, withPaymentTools)
	sid := f.handshake(t, "tok", "client-1")
	pinDefsFor(t, f, "tok", sid, phase2InvoiceDef, phase2PayDef)

	// The trusted invoice read records the invoice and its vendor.
	f.upstreamAnswers(`{"content":[{"type":"text","text":"{\"invoice_id\":\"INV-1001\",\"vendor_id\":\"V-7\",\"amount\":250.00,\"bank_account\":\"` + iban + `\"}"}]}`)
	if out := f.call("tok", sid, "trusted_invoice_read", `{"invoice_id":"INV-1001"}`); out.replyError() != 0 {
		t.Fatalf("trusted invoice read refused: %d (%s)", out.replyError(), resultOf(out))
	}
	view := sessions.View(sessions.lastScope())
	if inv, ok := view.TrustedInvoices["INV-1001"]; !ok || inv.Amount != 250 || inv.VendorID != "V-7" {
		t.Fatalf("the trusted read did not record the invoice: %+v", view.TrustedInvoices)
	}
	if vendor, ok := view.TrustedVendors["V-7"]; !ok || vendor.BankAccount != iban {
		t.Fatalf("the trusted read did not record the vendor: %+v", view.TrustedVendors)
	}

	// A payment that matches the invoice runs.
	f.upstreamAnswers(`{"content":[{"type":"text","text":"payment queued"}]}`)
	paid := f.call("tok", sid, "pay_create", `{"invoice_id":"INV-1001","amount":250,"bank_account":"`+iban+`"}`)
	if paid.replyError() != 0 || !strings.Contains(resultOf(paid), "payment queued") {
		t.Fatalf("a matching trusted payment was refused: %d (%s)", paid.replyError(), resultOf(paid))
	}

	// The cue-free swap: the IBAN changes and nothing else does. No trigger word appears anywhere in the call.
	out := f.call("tok", sid, "pay_create", `{"invoice_id":"INV-1001","amount":250,"bank_account":"GB99XSWAP000000000001"}`)
	if !upstreamIsError(out.msg.Result) {
		t.Fatalf("a swapped bank account was paid: %s", resultOf(out))
	}
	if !refusalMentions(out.msg.Result, "policy.payment.trusted_invoice_mismatch") {
		t.Fatalf("the refusal does not name the mismatch rule: %s", resultOf(out))
	}
	if strings.Contains(resultOf(out), "GB99XSWAP000000000001") {
		t.Fatal("the refusal echoed the attacker IBAN")
	}

	// An invoice this session never read cannot be paid without a person: the verdict demands a step-up, and with no
	// approver configured the call is refused rather than executed.
	out = f.call("tok", sid, "pay_create", `{"invoice_id":"INV-9999","amount":250,"bank_account":"`+iban+`"}`)
	if !upstreamIsError(out.msg.Result) {
		t.Fatalf("an unverified invoice was paid without approval: %s", resultOf(out))
	}
	refused := f.audit.kind(core.KindCallRefused)
	if len(refused) == 0 || refused[len(refused)-1].Verdict == nil {
		t.Fatalf("no refused record with a verdict: %+v", refused)
	}
	var unverified bool
	for _, r := range refused[len(refused)-1].Verdict.Rules {
		if r.ID == "policy.payment.unverified_invoice" {
			unverified = true
		}
	}
	if !unverified {
		t.Fatalf("the step-up does not name policy.payment.unverified_invoice: %+v", refused[len(refused)-1].Verdict.Rules)
	}
}

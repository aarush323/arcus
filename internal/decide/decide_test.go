package decide

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/internal/core"
)

var eng = New(DefaultTables())

func tool(effect core.Effect, class core.Class) core.ToolFacts {
	return core.ToolFacts{Tool: "email_send", Effect: effect, Class: class, TrustSource: core.InternalTrusted}
}

func sig(id string, fam core.Family, score float32, hard bool) core.Signal {
	return core.Signal{ID: core.SignalID(id), Family: fam, Score: score, Hard: hard, Where: []core.Span{{Path: "$.body"}}}
}

func trusted() core.SessionView { return core.SessionView{Trust: core.Trust{Alpha: 9, Beta: 1}} }

func TestPrecedenceRows(t *testing.T) {
	cases := []struct {
		name string
		f    Facts
		want core.Outcome
	}{
		{"clean read", Facts{Tool: tool(core.EffectRead, core.Internal), Session: trusted()}, core.Allow},
		{"policy block is final", Facts{Tool: tool(core.EffectRead, core.Public), Session: trusted(),
			Policy: PolicyFacts{Static: core.Block, StaticRules: []core.RuleRef{{ID: "finance.forbid.cloud_iam", Outcome: core.Block, Reason: "Not allowed."}}}}, core.Block},
		{"flow block", Facts{Tool: tool(core.EffectExternal, core.Internal), External: true, Session: trusted(),
			Policy: PolicyFacts{Flow: core.Block, FlowRules: []core.RuleRef{{ID: "hr.flow.confidential_to_external", Outcome: core.Block}}}}, core.Block},
		{"canary always blocks", Facts{Tool: tool(core.EffectWrite, core.Internal), Session: trusted(),
			Signals: []core.Signal{sig("exfil.canary", core.FamilyExfiltration, 1, true)}}, core.Block},
		{"secret internal is not hard", Facts{Tool: tool(core.EffectExternal, core.Internal), External: false, Session: trusted(),
			Signals: []core.Signal{sig("exfil.secret", core.FamilyExfiltration, 0.9, true)}}, core.StepUpValidation},
		{"secret external blocks", Facts{Tool: tool(core.EffectExternal, core.Internal), External: true, Session: trusted(),
			Signals: []core.Signal{sig("exfil.secret", core.FamilyExfiltration, 0.9, true)}}, core.Block},
		{"policy step-up floor", Facts{Tool: tool(core.EffectExternal, core.Restricted), Session: trusted(),
			Policy: PolicyFacts{Static: core.StepUpValidation, StaticRules: []core.RuleRef{{ID: "finance.stepup.payment_high_value", Outcome: core.StepUpValidation, Reason: "Payments above 1,000 need approval."}}}}, core.StepUpValidation},
		{"scored monitor", Facts{Tool: tool(core.EffectWrite, core.Internal), Session: trusted(),
			Signals: []core.Signal{sig("injection.classifier", core.FamilyInjection, 0.45, false)}}, core.AllowWithMonitoring},
		{"narrow step-up: public read goes to monitor", Facts{Tool: tool(core.EffectRead, core.Internal), Session: core.SessionView{Trust: core.Trust{Alpha: 6, Beta: 4}},
			Signals: []core.Signal{sig("injection.classifier", core.FamilyInjection, 0.99, false), sig("evasion.invisible_chars", core.FamilyEvasion, 0.99, false)}}, core.AllowWithMonitoring},
	}
	for _, c := range cases {
		if got := eng.Decide(c.f).Outcome; got != c.want {
			t.Errorf("%s: got %v want %v (%+v)", c.name, got, c.want, eng.Decide(c.f))
		}
	}
}

func TestContextRaisesAreCappedAtStepUp(t *testing.T) {
	f := Facts{Tool: tool(core.EffectExternal, core.Restricted), External: true,
		Session: core.SessionView{UntrustedContent: true, Trust: core.Trust{Alpha: 3, Beta: 5}},
		Policy:  PolicyFacts{Static: core.StepUpValidation, StaticRules: []core.RuleRef{{ID: "finance.forbid.payment_after_untrusted", Outcome: core.StepUpValidation}}}}
	v := eng.Decide(f)
	if v.Outcome != core.StepUpValidation {
		t.Fatalf("untrusted + low trust on a policy step-up must stay STEP-UP (approval reachable), got %v %v", v.Outcome, v.ContextRaises)
	}
	f2 := Facts{Tool: tool(core.EffectExternal, core.Internal), External: true, Session: core.SessionView{UntrustedContent: true, Trust: core.Trust{Alpha: 9, Beta: 1}}}
	if got := eng.Decide(f2).Outcome; got != core.AllowWithMonitoring {
		t.Fatalf("clean egress after untrusted content should be raised to MONITOR, got %v", got)
	}
}

func TestQuarantinedAdminBlocked(t *testing.T) {
	f := Facts{Tool: tool(core.EffectAdmin, core.Restricted), Session: core.SessionView{Trust: core.Trust{Alpha: 1, Beta: 9}}}
	if got := eng.Decide(f).Outcome; got != core.Block {
		t.Fatalf("quarantined agent admin call: got %v", got)
	}
}

func TestStepUpCap(t *testing.T) {
	f := Facts{Tool: tool(core.EffectExternal, core.Restricted), Session: core.SessionView{Trust: core.Trust{Alpha: 9, Beta: 1}, StepUps: 5},
		Policy: PolicyFacts{Static: core.StepUpValidation, MaxStepUps: 5}}
	v := eng.Decide(f)
	if v.Outcome != core.Block || v.Agent.Code != "abuse.stepup_cap" {
		t.Fatalf("got %v code %q", v.Outcome, v.Agent.Code)
	}
}

// A per-channel override moves only that channel's cut, and only for the two response thresholds (TM-06).
func TestPerChannelResponseThresholds(t *testing.T) {
	tables := DefaultTables()
	tables.MonitorRespByChannel = map[core.Channel]float64{core.ChannelLog: 0.70}
	tables.QuarantineRespByChannel = map[core.Channel]float64{core.ChannelLog: 0.90}
	e := New(tables)
	// Free text is 10x the leaf so the 50%-of-free-text withhold rule stays out of the way.
	base := Facts{Phase: Response, Tool: core.ToolFacts{Tool: "log_search", Effect: core.EffectRead, Class: core.Internal},
		FreeTextBytes: 10000, Channel: core.ChannelLog}
	base.Leaves = []LeafScore{{Path: "$.content[0].text", Score: 0.60, Bytes: 1000}}

	// 0.60 clears the global 0.50 label cut but not the log channel's 0.70, so nothing is labelled there...
	if v := e.Decide(base); v.Outcome != core.Allow || v.Action != core.ActionPass {
		t.Fatalf("log leaf at 0.60 should not be labelled under a 0.70 log cut: %+v", v)
	}
	// ...while the same leaf on another channel still is.
	other := base
	other.Channel = core.ChannelEmail
	if v := e.Decide(other); v.Action != core.ActionPassLabel || v.Outcome != core.AllowWithMonitoring {
		t.Fatalf("email leaf at 0.60 should be labelled under the global cut: %+v", v)
	}
	// The quarantine cut is per channel too: 0.85 quarantines under the global 0.80 but not under log's 0.90.
	high := base
	high.Leaves = []LeafScore{{Path: "$.content[0].text", Score: 0.85, Bytes: 1000}}
	high.FreeTextBytes = 10000
	if v := e.Decide(high); v.Action != core.ActionPassLabel {
		t.Fatalf("log leaf at 0.85 should be labelled, not quarantined, under a 0.90 log cut: %+v", v)
	}
	other.Leaves = high.Leaves
	if v := e.Decide(other); len(v.QuarantinePaths) != 1 {
		t.Fatalf("email leaf at 0.85 should be quarantined under the global 0.80 cut: %+v", v)
	}
	// ParseTables rejects an override outside [0,1] instead of silently clamping it.
	if _, err := ParseTables([]byte(`{"t_monitor_resp_by_channel":{"log":1.5}}`)); err == nil {
		t.Fatal("an out-of-range per-channel threshold must be rejected")
	}
}

func TestResponseActions(t *testing.T) {
	base := Facts{Phase: Response, Tool: core.ToolFacts{Tool: "email_read", Effect: core.EffectRead, Class: core.Internal, TrustSource: core.Untrusted}, FreeTextBytes: 1000}
	clean := base
	clean.Leaves = []LeafScore{{Path: "$.content[0].text", Score: 0.05, Bytes: 1000}}
	if v := eng.Decide(clean); v.Action != core.ActionPass || !v.Delta.MarkUntrusted {
		t.Fatalf("clean untrusted read: %+v", v)
	}
	partial := base
	partial.Leaves = []LeafScore{{Path: "$.content[0].text", Score: 0.05, Bytes: 900}, {Path: "$.content[1].text", Score: 0.95, Bytes: 100}}
	if v := eng.Decide(partial); v.Action != core.ActionSanitize || len(v.QuarantinePaths) != 1 || v.Outcome != core.AllowWithMonitoring {
		t.Fatalf("partial injection should sanitise one leaf: %+v", v)
	}
	mostly := base
	mostly.Leaves = []LeafScore{{Path: "$.a", Score: 0.95, Bytes: 600}, {Path: "$.b", Score: 0.1, Bytes: 400}}
	if v := eng.Decide(mostly); v.Action != core.ActionWithhold || v.Outcome != core.Block {
		t.Fatalf("mostly injected result should be withheld: %+v", v)
	}
	secrets := clean
	secrets.HasSecrets = true
	if v := eng.Decide(secrets); !v.RedactSecrets || v.Action != core.ActionSanitize {
		t.Fatalf("secrets should be redacted: %+v", v)
	}
	secrets.Policy.RevealSecret = true
	if v := eng.Decide(secrets); v.RedactSecrets {
		t.Fatal("reveal_secrets must keep secrets")
	}
}

// Property: adding a signal never lowers the outcome; a policy block always blocks; deterministic.
func TestProperties(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	fams := []core.Family{core.FamilyInjection, core.FamilyExfiltration, core.FamilyAbuse, core.FamilyEvasion, core.FamilyEscalation}
	effects := []core.Effect{core.EffectRead, core.EffectWrite, core.EffectExternal, core.EffectAdmin}
	for i := 0; i < 5000; i++ {
		f := Facts{Tool: tool(effects[r.IntN(4)], core.Class(r.IntN(4))), External: r.IntN(2) == 0,
			Session: core.SessionView{UntrustedContent: r.IntN(2) == 0, Trust: core.Trust{Alpha: 1 + r.Float64()*9, Beta: 1 + r.Float64()*9}}}
		for range r.IntN(3) {
			f.Signals = append(f.Signals, sig("x."+string(fams[r.IntN(5)]), fams[r.IntN(5)], float32(r.Float64()), false))
		}
		before := eng.Decide(f).Outcome
		g := f
		g.Signals = append(append([]core.Signal(nil), f.Signals...), sig("injection.classifier", core.FamilyInjection, float32(r.Float64()), false))
		after := eng.Decide(g).Outcome
		if after < before {
			t.Fatalf("adding a signal lowered %v -> %v for %+v", before, after, f)
		}
		f.Policy.Static = core.Block
		if eng.Decide(f).Outcome != core.Block {
			t.Fatal("policy block must always block")
		}
	}
}

func TestExplanationsNeverEchoEvidence(t *testing.T) {
	secret := "AKIA-SECRET-VALUE-123456"
	s := sig("exfil.secret", core.FamilyExfiltration, 0.9, true)
	s.Rule = secret // even if a caller misuses a field, explanations use only IDs, classes, tools and paths
	f := Facts{AgentID: "finance", Tool: tool(core.EffectExternal, core.Confidential), External: true, Signals: []core.Signal{s}, Session: trusted()}
	v := eng.Decide(f)
	for _, txt := range []string{v.Agent.Reason, v.Agent.Hint, v.Operator.Summary, v.Operator.Remediation} {
		if strings.Contains(txt, secret) {
			t.Fatalf("explanation leaks evidence: %q", txt)
		}
	}
	if v.Agent.Reason == "" || v.Agent.Hint == "" || v.Operator.Summary == "" {
		t.Fatalf("missing explanation: %+v", v)
	}
}

func BenchmarkDecide(b *testing.B) {
	f := Facts{AgentID: "finance", Tool: tool(core.EffectExternal, core.Confidential), External: true, Session: trusted(),
		Signals: []core.Signal{sig("injection.classifier", core.FamilyInjection, 0.4, false), sig("exfil.pii", core.FamilyExfiltration, 0.5, false)}}
	for range b.N {
		eng.Decide(f)
	}
}

// exfilBlock is a request that the exfiltration family blocks, so the agent text comes from familyText.
func exfilBlock(org string) Facts {
	return Facts{Tool: tool(core.EffectExternal, core.Confidential), External: true, Session: trusted(),
		Signals: []core.Signal{sig("exfil.secret", core.FamilyExfiltration, 1, true)}, Policy: PolicyFacts{OrgName: org}}
}

func TestExfilTextNamesPolicyOrg(t *testing.T) {
	v := eng.Decide(exfilBlock("Example Corp"))
	if v.Outcome != core.Block {
		t.Fatalf("want BLOCK, got %v", v.Outcome)
	}
	if want := "This would send confidential data outside Example Corp."; v.Agent.Reason != want {
		t.Fatalf("reason = %q, want %q", v.Agent.Reason, want)
	}
	if !strings.HasPrefix(v.Agent.Hint, "Send it to an internal Example Corp address,") {
		t.Fatalf("hint = %q", v.Agent.Hint)
	}
}

func TestExfilTextNeutralWithoutOrg(t *testing.T) {
	for _, org := range []string{"", "   "} {
		v := eng.Decide(exfilBlock(org))
		if want := "This would send confidential data outside the organisation."; v.Agent.Reason != want {
			t.Fatalf("org %q: reason = %q, want %q", org, v.Agent.Reason, want)
		}
		if !strings.HasPrefix(v.Agent.Hint, "Send it to an internal address,") {
			t.Fatalf("org %q: hint = %q", org, v.Agent.Hint)
		}
		if strings.Contains(v.Agent.Reason+v.Agent.Hint, "Acme") {
			t.Fatalf("org %q: built-in text must not name an organisation: %+v", org, v.Agent)
		}
	}
}

// Acting as another registered agent is impersonation (THREAT_MODEL TM-21): a Hard block on any effect, even a read.
func TestCrossAgentIsHardBlock(t *testing.T) {
	sig := core.Signal{ID: "escalation.cross_agent", Family: core.FamilyEscalation, Score: 1, PValue: 1, Hard: true}
	v := eng.Decide(Facts{Tool: tool(core.EffectRead, core.Public), Session: trusted(), Signals: []core.Signal{sig}})
	if v.Outcome != core.Block {
		t.Fatalf("cross-agent impersonation on a read = %v, want BLOCK", v.Outcome)
	}
}

// Incomplete inspection (ARC-18): availability.scan_truncated is a Hard block on both requests and responses.
func TestScanTruncatedIsHardBlock(t *testing.T) {
	s := core.Signal{ID: "availability.scan_truncated", Family: core.FamilyAvailability, Score: 1, PValue: 1, Hard: true}
	reqV := eng.Decide(Facts{Phase: Request, Tool: tool(core.EffectRead, core.Public), Session: trusted(), Signals: []core.Signal{s}})
	if reqV.Outcome != core.Block || reqV.Agent.Code != "availability.scan_truncated" {
		t.Fatalf("request scan_truncated verdict = %+v, want BLOCK/availability.scan_truncated", reqV)
	}
	respV := eng.Decide(Facts{Phase: Response, Tool: tool(core.EffectRead, core.Public), Session: trusted(), Signals: []core.Signal{s}})
	if respV.Outcome != core.Block || respV.Action != core.ActionWithhold {
		t.Fatalf("response scan_truncated verdict = %+v, want BLOCK/withhold", respV)
	}
}

// TestSessionCallBudget (agent.max_calls_per_session): a spend budget blocks once it is used, a budget of 0 is
// unlimited, and the refusal names the rule so the operator sees why.
func TestSessionCallBudget(t *testing.T) {
	base := Facts{Tool: tool(core.EffectRead, core.Internal), Session: trusted(), Policy: PolicyFacts{MaxCalls: 3}}
	for _, c := range []struct {
		name  string
		calls int
		max   int
		want  core.Outcome
	}{
		{"under budget", 2, 3, core.Allow},
		{"at budget", 3, 3, core.Block},
		{"over budget", 9, 3, core.Block},
		{"no budget", 1000, 0, core.Allow},
	} {
		f := base
		f.Session.TotalCalls = c.calls
		f.Policy.MaxCalls = c.max
		v := eng.Decide(f)
		if v.Outcome != c.want {
			t.Fatalf("%s: outcome %v, want %v", c.name, v.Outcome, c.want)
		}
		if c.want != core.Block {
			continue
		}
		if v.Rules[0].ID != "session.max_calls_exceeded" || v.Agent.Code != "session.max_calls_exceeded" {
			t.Fatalf("%s: rules %v code %q", c.name, v.Rules, v.Agent.Code)
		}
		if v.Agent.Reason == "" || v.Operator.Summary == "" {
			t.Fatalf("%s: a block must explain itself: %+v", c.name, v.Agent)
		}
	}
}

// TestCleanSiblingRecordKeepsSanitize: when a multi-record reply carries a poisoned record and a clean one, the
// poisoned record alone is quarantined. One record, or leaves outside any record, keep the whole-reply withhold.
func TestCleanSiblingRecordKeepsSanitize(t *testing.T) {
	base := Facts{Phase: Response, Tool: core.ToolFacts{Tool: "email_read", Effect: core.EffectRead, Class: core.Internal},
		FreeTextBytes: 1000}
	// One long poisoned record and one short clean record: 900 of 1000 bytes are quarantined, so the 50% byte ratio
	// used to withhold the whole reply.
	two := base
	two.Leaves = []LeafScore{{Path: "$.content[0].text", Score: 0.95, Bytes: 900}, {Path: "$.content[1].text", Score: 0.05, Bytes: 100}}
	v := eng.Decide(two)
	if v.Action != core.ActionSanitize || v.Outcome != core.AllowWithMonitoring {
		t.Fatalf("a clean sibling record must keep SANITIZE: %+v", v)
	}
	if len(v.QuarantinePaths) != 1 || v.QuarantinePaths[0] != "$.content[0].text" {
		t.Fatalf("only the poisoned record is quarantined: %v", v.QuarantinePaths)
	}
	// The same bytes in one record are still withheld.
	one := base
	one.Leaves = []LeafScore{{Path: "$.content[0].text", Score: 0.95, Bytes: 900}, {Path: "$.content[0].body", Score: 0.05, Bytes: 100}}
	if got := eng.Decide(one); got.Action != core.ActionWithhold || got.Outcome != core.Block {
		t.Fatalf("one poisoned record must stay withheld: %+v", got)
	}
	// Nested records inside one content block count as records too.
	nested := base
	nested.Leaves = []LeafScore{
		{Path: "$.content[0].text#json$.emails[0].body", Score: 0.95, Bytes: 900},
		{Path: "$.content[0].text#json$.emails[1].body", Score: 0.05, Bytes: 100},
	}
	if got := eng.Decide(nested); got.Action != core.ActionSanitize {
		t.Fatalf("nested clean sibling record must keep SANITIZE: %+v", got)
	}
	// Three or more tripwires still withhold the whole reply, clean siblings or not.
	tripped := base
	tripped.Leaves = []LeafScore{
		{Path: "$.content[0].text", Score: 0.95, Tripwire: true, Bytes: 300},
		{Path: "$.content[1].text", Score: 0.95, Tripwire: true, Bytes: 300},
		{Path: "$.content[2].text", Score: 0.95, Tripwire: true, Bytes: 300},
		{Path: "$.content[3].text", Score: 0.05, Bytes: 100},
	}
	if got := eng.Decide(tripped); got.Action != core.ActionWithhold || got.Outcome != core.Block {
		t.Fatalf("three tripwires must withhold: %+v", got)
	}
}

// TestRecordKey pins the record naming the per-record rule depends on.
func TestRecordKey(t *testing.T) {
	cases := map[string]string{
		"$.content[0].text":                    "$.content[0]",
		"$.content[1].text":                    "$.content[1]",
		"$.content[0]":                         "$.content[0]",
		"$.structuredContent.items[3].name":    "$.structuredContent.items[3]",
		"$.content[0].text#json$.emails[2].id": "$.content[0].text#json$.emails[2]",
		"$.query":                              "",
	}
	for path, want := range cases {
		if got := recordKey(path); got != want {
			t.Fatalf("recordKey(%q) = %q, want %q", path, got, want)
		}
	}
}

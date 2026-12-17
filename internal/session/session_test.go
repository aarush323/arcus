package session

import (
	"crypto/sha256"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func newStore() (*Store, *clock) {
	c := &clock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	return New(Params{TaintTTL: 30 * time.Minute, UntrustedTTL: 10 * time.Minute, UntrustedCleanCalls: 10,
		PriorAlpha: 9, PriorBeta: 1, Forget: 0.98}, c.now), c
}

var scope = core.Scope{AgentID: "finance", Key: "task-1"}

func TestUntrustedFlagLifetimes(t *testing.T) {
	s, c := newStore()
	s.Apply(scope, core.SessionDelta{MarkUntrusted: true})
	if !s.View(scope).UntrustedContent {
		t.Fatal("flag not set")
	}
	c.add(11 * time.Minute)
	if s.View(scope).UntrustedContent {
		t.Fatal("flag should clear after the TTL")
	}
	s.Apply(scope, core.SessionDelta{MarkUntrusted: true})
	for range 10 {
		s.Apply(scope, core.SessionDelta{CleanCall: true})
	}
	if s.View(scope).UntrustedContent {
		t.Fatal("flag should clear after 10 clean calls")
	}
	other := core.Scope{AgentID: "finance", Key: "task-2"}
	s.Apply(scope, core.SessionDelta{MarkUntrusted: true})
	if s.View(other).UntrustedContent {
		t.Fatal("a new task scope must start clean")
	}
}

func TestIdleScopeExpires(t *testing.T) {
	s, c := newStore()
	h := sha256.Sum256([]byte("v"))
	s.Apply(scope, core.SessionDelta{AddTaint: []core.TaintEntry{{SourceTool: "hr_employee_read", Class: core.Restricted, ValueHashes: [][32]byte{h}}}})
	if _, ok := s.View(scope).Taint.ValueClass(h); !ok {
		t.Fatal("taint not stored")
	}
	c.add(31 * time.Minute)
	if _, ok := s.View(scope).Taint.ValueClass(h); ok {
		t.Fatal("idle scope should expire after taint_ttl")
	}
}

func TestTaintIndex(t *testing.T) {
	s, _ := newStore()
	s.Apply(scope, core.SessionDelta{
		AddTaint:    []core.TaintEntry{{SourceTool: "ledger_query", Class: core.Confidential, Fingerprints: []uint64{1, 2, 3, 4}, Vectors: [][]float32{{1, 0}}}},
		SentTainted: map[string]int{"email": 120},
	})
	v := s.View(scope)
	hits := v.Taint.CopiedFrom([]uint64{2, 3, 4, 9})
	if len(hits) != 1 || hits[0].Matches != 3 || hits[0].SourceTool != "ledger_query" {
		t.Fatalf("hits %+v", hits)
	}
	if sim, cls, ok := v.Taint.NearestSemantic([]float32{0.9, 0.1}); !ok || sim < 0.9 || cls != core.Confidential {
		t.Fatalf("semantic %v %v %v", sim, cls, ok)
	}
	if v.Taint.SentBytes("email") != 120 {
		t.Fatal("sent bytes")
	}
}

func TestTrustGainCapAndBaseline(t *testing.T) {
	s, c := newStore()
	s.Apply(scope, core.SessionDelta{TrustBeta: 6}) // a hard signal
	low := s.View(scope).Trust.Score()
	if low > 0.7 {
		t.Fatalf("hard signal barely moved trust: %.2f", low)
	}
	for range 200 { // farming with clean calls inside one window
		s.Apply(scope, core.SessionDelta{TrustAlpha: 0.25, CleanCall: true})
	}
	if got := s.View(scope).Trust.Score(); got > low+MaxGainPerWin+1e-9 {
		t.Fatalf("trust gain not capped: %.3f -> %.3f", low, got)
	}
	// A new task for the same agent starts from the (lowered) baseline, not the full prior.
	c.add(time.Minute)
	if got := s.View(core.Scope{AgentID: "finance", Key: "task-9"}).Trust.Score(); got >= 0.9 {
		t.Fatalf("baseline not carried: %.3f", got)
	}
	if got := s.View(core.Scope{AgentID: "hr", Key: "x"}).Trust.Score(); got < 0.89 {
		t.Fatalf("other agents unaffected: %.3f", got)
	}
}

func TestStoreIdleEvictsScopesAndBaselines(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	s := New(Params{TaintTTL: time.Hour, UntrustedTTL: time.Hour, UntrustedCleanCalls: 10,
		PriorAlpha: 9, PriorBeta: 1, Forget: 0.98, IdleTTL: 10 * time.Minute}, c.now)
	sc1 := core.Scope{AgentID: "finance", Key: "task-1"}
	sc2 := core.Scope{AgentID: "hr", Key: "task-2"}
	s.Apply(sc1, core.SessionDelta{TrustBeta: 6})
	s.Apply(sc2, core.SessionDelta{TrustBeta: 6})
	c.add(11 * time.Minute)
	sc3 := core.Scope{AgentID: "legal", Key: "task-3"}
	s.Apply(sc3, core.SessionDelta{CleanCall: true})

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.scopes[sc1]; ok {
		t.Fatal("idle scope finance/task-1 not evicted")
	}
	if _, ok := s.scopes[sc2]; ok {
		t.Fatal("idle scope hr/task-2 not evicted")
	}
	if _, ok := s.scopes[sc3]; !ok {
		t.Fatal("live scope legal/task-3 missing")
	}
	if _, ok := s.baselines["finance"]; ok {
		t.Fatal("baseline for evicted finance scope retained")
	}
	if _, ok := s.baselines["hr"]; ok {
		t.Fatal("baseline for evicted hr scope retained")
	}
}

func TestStoreMaxScopesBoundsScopesAndBaselines(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	s := New(Params{TaintTTL: time.Hour, UntrustedTTL: time.Hour, UntrustedCleanCalls: 10,
		PriorAlpha: 9, PriorBeta: 1, Forget: 0.98, MaxScopes: 2, IdleTTL: time.Hour}, c.now)
	a := core.Scope{AgentID: "finance", Key: "task-1"}
	b := core.Scope{AgentID: "hr", Key: "task-2"}
	d := core.Scope{AgentID: "legal", Key: "task-3"}
	s.Apply(a, core.SessionDelta{TrustBeta: 6})
	c.add(time.Second)
	s.Apply(b, core.SessionDelta{TrustBeta: 6})
	c.add(time.Second)
	s.Apply(d, core.SessionDelta{TrustBeta: 6})

	s.mu.Lock()
	if len(s.scopes) != 2 || len(s.baselines) != 2 {
		s.mu.Unlock()
		t.Fatalf("scopes=%d baselines=%d, want both capped at 2", len(s.scopes), len(s.baselines))
	}
	if _, ok := s.scopes[a]; ok {
		s.mu.Unlock()
		t.Fatal("oldest scope finance/task-1 not evicted")
	}
	if _, ok := s.scopes[b]; !ok {
		s.mu.Unlock()
		t.Fatal("second scope hr/task-2 should remain")
	}
	if _, ok := s.scopes[d]; !ok {
		s.mu.Unlock()
		t.Fatal("newest scope legal/task-3 missing")
	}
	if _, ok := s.baselines["finance"]; ok {
		s.mu.Unlock()
		t.Fatal("orphaned finance baseline retained")
	}
	if _, ok := s.baselines["hr"]; !ok {
		s.mu.Unlock()
		t.Fatal("live hr baseline missing")
	}
	s.mu.Unlock()

	// Two live scopes of the same agent keep one shared baseline until the last scope is evicted.
	c2 := &clock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	s2 := New(Params{TaintTTL: time.Hour, UntrustedTTL: time.Hour, PriorAlpha: 9, PriorBeta: 1, Forget: 0.98,
		MaxScopes: 2, IdleTTL: time.Hour}, c2.now)
	x := core.Scope{AgentID: "finance", Key: "task-x"}
	y := core.Scope{AgentID: "finance", Key: "task-y"}
	z := core.Scope{AgentID: "finance", Key: "task-z"}
	s2.Apply(x, core.SessionDelta{TrustBeta: 6})
	c2.add(time.Second)
	s2.Apply(y, core.SessionDelta{TrustAlpha: 1})
	c2.add(time.Second)
	s2.Apply(z, core.SessionDelta{TrustAlpha: 1})
	s2.mu.Lock()
	defer s2.mu.Unlock()
	if len(s2.scopes) != 2 || len(s2.baselines) != 1 {
		t.Fatalf("scopes=%d baselines=%d, want 2 scopes and 1 shared baseline", len(s2.scopes), len(s2.baselines))
	}
	if _, ok := s2.baselines["finance"]; !ok {
		t.Fatal("shared baseline deleted while same-agent scopes remain")
	}
}

func TestStoreDefaultsBounds(t *testing.T) {
	s := New(Params{TaintTTL: 30 * time.Minute, UntrustedTTL: 10 * time.Minute}, time.Now)
	if s.p.MaxScopes != DefaultMaxScopes || s.p.MaxScopes <= 0 {
		t.Fatalf("default MaxScopes = %d, want %d", s.p.MaxScopes, DefaultMaxScopes)
	}
	if s.p.IdleTTL < time.Hour || s.p.IdleTTL < 2*s.p.TaintTTL || s.p.IdleTTL < 2*s.p.UntrustedTTL {
		t.Fatalf("default IdleTTL = %v, want >= max(2*TaintTTL, 2*UntrustedTTL, 1h)", s.p.IdleTTL)
	}
}

func TestConcurrentUse(t *testing.T) {
	s, _ := newStore()
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sc := core.Scope{AgentID: "finance", Key: string(rune('a' + i%4))}
			for j := range 100 {
				s.Apply(sc, core.SessionDelta{CleanCall: true, TrustAlpha: 0.25, Call: &core.RecentCall{Tool: "kb_search"},
					AddTaint: []core.TaintEntry{{Fingerprints: []uint64{uint64(j)}}}})
				v := s.View(sc)
				v.Taint.CopiedFrom([]uint64{1, 2})
			}
		}(i)
	}
	wg.Wait()
	if n := len(s.View(core.Scope{AgentID: "finance", Key: "a"}).RecentCalls); n != MaxRecent {
		t.Fatalf("recent window %d", n)
	}
}

// TestCallBudgetAndTrustedReferences: every applied call counts towards the agent's session call budget, and the
// invoices and vendors read from internal-trusted sources are remembered per scope with a cap.
func TestCallBudgetAndTrustedReferences(t *testing.T) {
	s, _ := newStore()
	if got := s.View(scope).TotalCalls; got != 0 {
		t.Fatalf("a fresh scope has made %d calls", got)
	}
	call := core.RecentCall{Tool: "inv_read", Outcome: core.Allow}
	for range 3 {
		s.Apply(scope, core.SessionDelta{Call: &call})
	}
	if got := s.View(scope).TotalCalls; got != 3 {
		t.Fatalf("TotalCalls = %d, want 3", got)
	}
	s.Apply(scope, core.SessionDelta{CleanCall: true, StepUp: true}) // not a call: the budget must not move
	if got := s.View(scope).TotalCalls; got != 3 {
		t.Fatalf("TotalCalls = %d after a call-less delta, want 3", got)
	}

	s.Apply(scope, core.SessionDelta{
		AddInvoices: []core.TrustedInvoice{{ID: "INV-1001", VendorID: "V-7", BankAccount: "GB33BUKB20201555555555", Amount: 250, HasAmount: true}},
		AddVendors:  []core.TrustedVendor{{ID: "V-7", BankAccount: "GB33BUKB20201555555555"}},
	})
	v := s.View(scope)
	if inv, ok := v.TrustedInvoices["INV-1001"]; !ok || inv.Amount != 250 || !inv.HasAmount || inv.VendorID != "V-7" {
		t.Fatalf("trusted invoice not stored: %+v", v.TrustedInvoices)
	}
	if vendor, ok := v.TrustedVendors["V-7"]; !ok || vendor.BankAccount != "GB33BUKB20201555555555" {
		t.Fatalf("trusted vendor not stored: %+v", v.TrustedVendors)
	}
	other := core.Scope{AgentID: "finance", Key: "task-2"}
	if len(s.View(other).TrustedInvoices) != 0 || len(s.View(other).TrustedVendors) != 0 {
		t.Fatal("trusted references must not leak across scopes")
	}

	many := make([]core.TrustedInvoice, 0, MaxTrustedRefs+10)
	for i := range MaxTrustedRefs + 10 {
		many = append(many, core.TrustedInvoice{ID: fmt.Sprintf("INV-%d", i)})
	}
	s.Apply(other, core.SessionDelta{AddInvoices: many})
	if got := len(s.View(other).TrustedInvoices); got != MaxTrustedRefs {
		t.Fatalf("trusted invoice map grew to %d, want the %d cap", got, MaxTrustedRefs)
	}
}

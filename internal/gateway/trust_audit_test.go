package gateway

import (
	"sync"
	"testing"

	"github.com/aarush323/zscalerthon/internal/core"
)

// fileWriteDef is the pinned definition of file_write, the non-read tool these tests dispatch.
const fileWriteDef = `{"name":"file_write","description":"Write a report file.",` +
	`"inputSchema":{"type":"object","properties":{"path":{"type":"string"},"body":{"type":"string"}},"required":["path"]}}`

// trustStore is a session store that keeps one trust score per scope and moves it with the deltas the gateway
// applies, so a test can assert that an audit record carries the score its own session update produced.
type trustStore struct {
	mu      sync.Mutex
	initial float64
	scores  map[core.Scope]float64
	last    core.Scope // the scope of the most recent update, for current()
}

func newTrustStore(score float64) *trustStore {
	return &trustStore{initial: score, scores: map[core.Scope]float64{}}
}

// scoreLocked is the scope's score: every scope starts at the store's initial score.
func (s *trustStore) scoreLocked(scope core.Scope) float64 {
	if v, ok := s.scores[scope]; ok {
		return v
	}
	return s.initial
}

// View answers with the current score as an alpha/beta pair whose ratio is the score.
func (s *trustStore) View(scope core.Scope) core.SessionView {
	s.mu.Lock()
	defer s.mu.Unlock()
	score := s.scoreLocked(scope)
	return core.SessionView{Scope: scope, Trust: core.Trust{Alpha: score, Beta: 1 - score}}
}

// Apply moves the score: alpha evidence adds, beta evidence subtracts, clamped to a usable ratio.
func (s *trustStore) Apply(scope core.Scope, d core.SessionDelta) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = scope
	s.scores[scope] = min(max(s.scoreLocked(scope)+0.1*d.TrustAlpha-0.2*d.TrustBeta, 0.01), 0.99)
}

// current is the scope's score as the last update left it.
func (s *trustStore) current() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scoreLocked(s.last)
}

// TestAuditRecordsCarryPostUpdateTrust: every decision record reports the trust score its own session update
// produced, so a live audit line never says "trust_milli: 0" while the session store holds a real score.
func TestAuditRecordsCarryPostUpdateTrust(t *testing.T) {
	f := newFixture(t, map[string]string{"tok": "finance"})
	sess := newTrustStore(0.8)
	f.gw.d.Sessions = sess

	sid := f.handshake(t, "tok", "client-1")
	if sid == "" {
		t.Fatal("initialize refused")
	}
	f.upstreamAnswers(`{"tools":[` + ledgerDef + `,` + fileWriteDef + `]}`)
	if out := f.request("tok", sid, "tools/list", `{}`); out.replyError() != 0 {
		t.Fatalf("tools/list: %d", out.replyError())
	}
	if _, ok := f.pins.Tool("file_write"); !ok {
		t.Fatal("file_write was not pinned")
	}

	// A clean read is allowed and raises trust: the completion carries the raised score.
	f.upstreamAnswers(`{"content":[{"type":"text","text":"row 1"}]}`)
	if out := f.call("tok", sid, "ledger_query", `{"query":"Globex","range_days":30,"limit":5}`); out.replyError() != 0 {
		t.Fatalf("clean call: %d", out.replyError())
	}
	completed := f.audit.kind(core.KindCallCompleted)
	if len(completed) != 1 {
		t.Fatalf("got %d call_completed records, want 1", len(completed))
	}
	clean := completed[0]
	if clean.TrustAfter == 0 {
		t.Fatal("call_completed wrote trust_milli 0: the record must carry the session's post-update score")
	}
	if clean.TrustAfter <= clean.TrustBefore {
		t.Fatalf("clean allow did not raise trust: before=%v after=%v", clean.TrustBefore, clean.TrustAfter)
	}
	if clean.TrustAfter != sess.current() {
		t.Fatalf("call_completed trust_after = %v, session holds %v", clean.TrustAfter, sess.current())
	}

	// A dispatched non-read call does not move trust, but it still records the current score in both fields.
	f.upstreamAnswers(`{"content":[{"type":"text","text":"ok"}]}`)
	if out := f.call("tok", sid, "file_write", `{"path":"/finance/reports/q1.txt","body":"ok"}`); out.replyError() != 0 {
		t.Fatalf("write call: %d", out.replyError())
	}
	dispatched := f.audit.kind(core.KindCallDispatched)
	if len(dispatched) != 1 {
		t.Fatalf("got %d call_dispatched records, want 1", len(dispatched))
	}
	if dispatched[0].TrustAfter == 0 || dispatched[0].TrustAfter != dispatched[0].TrustBefore {
		t.Fatalf("dispatch trust = %v -> %v, want the unchanged non-zero score",
			dispatched[0].TrustBefore, dispatched[0].TrustAfter)
	}

	// A definition that changes mid-session is refused, and the refusal carries the dropped score.
	f.upstreamAnswers(`{"tools":[` + ledgerPoisonedDef + `,` + fileWriteDef + `]}`)
	if out := f.request("tok", sid, "tools/list", `{}`); out.replyError() != 0 {
		t.Fatalf("second tools/list: %d", out.replyError())
	}
	before := sess.current()
	if out := f.call("tok", sid, "ledger_query", `{"query":"Globex","range_days":30,"limit":5}`); out.replyError() != 0 {
		t.Fatalf("refused call must answer with a result, not a protocol error: %d", out.replyError())
	}
	refusals := f.audit.kind(core.KindCallRefused)
	if len(refusals) != 1 {
		t.Fatalf("got %d call_refused records, want 1", len(refusals))
	}
	refused := refusals[0]
	if refused.TrustAfter == 0 {
		t.Fatal("call_refused wrote trust_milli 0: the record must carry the session's post-update score")
	}
	if refused.TrustAfter >= refused.TrustBefore {
		t.Fatalf("refusal did not drop trust: before=%v after=%v", refused.TrustBefore, refused.TrustAfter)
	}
	if refused.TrustBefore != before {
		t.Fatalf("call_refused trust_before = %v, session held %v", refused.TrustBefore, before)
	}
	if refused.TrustAfter != sess.current() {
		t.Fatalf("call_refused trust_after = %v, session holds %v", refused.TrustAfter, sess.current())
	}
	if !hasSignal(refused.Signals, "integrity.tool_changed") {
		t.Fatalf("refusal carries %v, want integrity.tool_changed", signalIDs(refused.Signals))
	}
}

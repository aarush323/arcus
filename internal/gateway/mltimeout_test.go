package gateway

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
)

// failingClassifier always fails: it models a classifier that timed out or errored on every call (PROXY D14).
type failingClassifier struct{}

func (failingClassifier) Score(context.Context, []string, core.Channel) ([]float32, error) {
	return nil, errors.New("classifier unavailable")
}

// longResult is a result long enough to reach the classifier (>= 40 normalised chars).
func longResult() string {
	return `{"content":[{"type":"text","text":"` + strings.Repeat("ledger row with a clean narrative sentence. ", 20) + `"}]}`
}

// Since TM-25 a tool must be pinned (seen in tools/list) before it can be called, so these tests publish the
// definitions they call.
const ticketUpdateDef = `{"name":"ticket_update","description":"Update a support ticket.","inputSchema":{"type":"object","properties":{"ticket_id":{"type":"string"},"body":{"type":"string"}}}}`
const emailSendDef = `{"name":"email_send","description":"Send an email.","inputSchema":{"type":"object","properties":{"to":{"type":"string"},"subject":{"type":"string"},"body":{"type":"string"}}}}`
const kbSearchDef = `{"name":"kb_search","description":"Search the internal knowledge base.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"space":{"type":"string"}}}}`

func pinMLTools(f *fixture, sid string) {
	// Pin definitions cleanly first so subsequent tools/call tests exercise request/response ML timeouts
	// rather than failing closed at tool-definition discovery.
	orig := f.gw.d.Detect
	clean, _ := detect.New(detect.Options{Detectors: []string{"none"}})
	f.gw.d.Detect = clean
	f.upstreamAnswers(`{"tools":[` + ledgerDef + `,` + ticketUpdateDef + `,` + emailSendDef + `,` + kbSearchDef + `]}`)
	f.request("tok", sid, "tools/list", `{}`)
	f.gw.d.Detect = orig
}

// mlTimeoutFixture is a fixture whose engine has a classifier that always fails.
func mlTimeoutFixture(t *testing.T, tokens map[string]string) *fixture {
	t.Helper()
	f := newFixture(t, tokens)
	det, err := detect.New(detect.Options{Classifier: failingClassifier{}})
	if err != nil {
		t.Fatal(err)
	}
	f.gw.d.Detect = det
	return f
}

// TestMLTimeoutWithholdsResultForWriteEffect (TM-07 P4 / TM-32 P2, PROXY D14): a classifier timeout on a result
// that feeds a write effect withholds the untrusted result instead of only adding MONITOR.
func TestMLTimeoutWithholdsResultForWriteEffect(t *testing.T) {
	f := mlTimeoutFixture(t, map[string]string{"tok": "customer_support"})
	sid := startSession(t, f)
	pinMLTools(f, sid)
	// ticket_update is a write tool for customer_support; its result is refused when the ML layer could not score it.
	f.upstreamAnswers(longResult())
	out := f.call("tok", sid, "ticket_update", `{"ticket_id":"SUP-1234","body":"status update"}`)
	if out.replyError() != 0 {
		t.Fatalf("protocol error: %d", out.replyError())
	}
	// Withheld: the reply is a refusal-style result naming the timeout code, not the upstream content.
	if resultOf(out) == "" || strings.Contains(resultOf(out), "ledger row") {
		t.Fatalf("untrusted result delivered after an ML timeout: %s", resultOf(out))
	}
	if !strings.Contains(resultOf(out), "withheld") && !strings.Contains(resultOf(out), "ml_timeout") {
		t.Fatalf("withhold not visible to the agent: %s", resultOf(out))
	}
	completed := f.audit.kind(core.KindCallCompleted)
	if len(completed) != 1 {
		t.Fatalf("got %d completion records, want 1", len(completed))
	}
	rec := completed[0]
	if rec.Verdict == nil || rec.Verdict.Action != core.ActionWithhold || rec.Verdict.Outcome != core.Block {
		t.Fatalf("verdict = %+v, want BLOCK/withhold", rec.Verdict)
	}
	if rec.QuarantineSHA == "" {
		t.Fatal("withheld result not quarantined")
	}
	if !hasSignal(rec.Signals, "availability.detector_timeout") {
		t.Fatalf("signals %v, want availability.detector_timeout", signalIDs(rec.Signals))
	}
}

// TestMLTimeoutKeepsReadResultWithMonitor (POLICY §4.3, PROXY D14): only internal_trusted reads at <= Internal
// class resolve to FailOpenMonitor (delivering with MONITOR + untrusted flag); Confidential reads resolve to
// FailClosedBlock and must withhold when the ML classifier fails.
func TestMLTimeoutKeepsReadResultWithMonitor(t *testing.T) {
	f := mlTimeoutFixture(t, map[string]string{"tok": "finance"})
	sid := startSession(t, f)
	pinMLTools(f, sid)
	// kb_search (space=public) is internal_trusted and Public <= Internal -> FailOpenMonitor.
	f.upstreamAnswers(longResult())
	out := f.call("tok", sid, "kb_search", `{"query":"Globex","space":"public"}`)
	if out.replyError() != 0 {
		t.Fatalf("protocol error: %d", out.replyError())
	}
	if !strings.Contains(resultOf(out), "ledger row") {
		t.Fatalf("benign FailOpenMonitor read withheld on an ML timeout: %s", resultOf(out))
	}
	completed := f.audit.kind(core.KindCallCompleted)
	if len(completed) != 1 {
		t.Fatalf("got %d completion records, want 1", len(completed))
	}
	rec := completed[0]
	if rec.Verdict == nil || rec.Verdict.Action == core.ActionWithhold {
		t.Fatalf("verdict = %+v, want the delivered result with a MONITOR floor", rec.Verdict)
	}
	if rec.Verdict.Outcome != core.AllowWithMonitoring {
		t.Fatalf("outcome = %v, want ALLOW_WITH_MONITORING", rec.Verdict.Outcome)
	}
	if !rec.Verdict.Delta.MarkUntrusted {
		t.Fatal("scope not marked untrusted after an ML timeout")
	}

	// ledger_query is Confidential -> FailClosedBlock: must withhold on ML timeout, never degrade!
	f.upstreamAnswers(longResult())
	outConf := f.call("tok", sid, "ledger_query", `{"query":"Globex","range_days":30,"limit":5}`)
	if outConf.replyError() != 0 {
		t.Fatalf("confidential protocol error: %d", outConf.replyError())
	}
	if strings.Contains(resultOf(outConf), "ledger row") {
		t.Fatalf("confidential read delivered despite FailClosedBlock ML timeout: %s", resultOf(outConf))
	}
	completed = f.audit.kind(core.KindCallCompleted)
	if len(completed) != 2 {
		t.Fatalf("got %d completion records, want 2", len(completed))
	}
	confRec := completed[1]
	if confRec.Verdict == nil || confRec.Verdict.Action != core.ActionWithhold || confRec.Verdict.Outcome != core.Block {
		t.Fatalf("confidential verdict = %+v, want BLOCK/withhold", confRec.Verdict)
	}
	if confRec.QuarantineSHA == "" {
		t.Fatal("withheld confidential read not quarantined")
	}
}

// TestMLTimeoutWithholdsResultForExternalEffect: the same fail-closed policy on an external effect.
func TestMLTimeoutWithholdsResultForExternalEffect(t *testing.T) {
	f := mlTimeoutFixture(t, map[string]string{"tok": "finance"})
	sid := startSession(t, f)
	pinMLTools(f, sid)
	// email_send is external; its result (here a clean-looking text) is refused after an ML timeout.
	f.upstreamAnswers(longResult())
	out := f.call("tok", sid, "email_send", `{"to":"cfo@acme-global.internal","subject":"q3","body":"numbers attached"}`)
	if out.replyError() != 0 {
		t.Fatalf("protocol error: %d", out.replyError())
	}
	if strings.Contains(resultOf(out), "ledger row") {
		t.Fatalf("untrusted external result delivered after an ML timeout: %s", resultOf(out))
	}
	completed := f.audit.kind(core.KindCallCompleted)
	if len(completed) != 1 {
		t.Fatalf("got %d completion records, want 1", len(completed))
	}
	if completed[0].Verdict == nil || completed[0].Verdict.Action != core.ActionWithhold {
		t.Fatalf("verdict = %+v, want withhold", completed[0].Verdict)
	}
}

// TestFairQueueRefusalWithholdsForWrite ties both halves together (TM-32 P1 + P2): a call refused by the
// per-agent fair queue (MLFailed = errMLQueueFull) on a write effect is withheld, not delivered at MONITOR.
func TestFairQueueRefusalWithholdsForWrite(t *testing.T) {
	f := mlTimeoutFixture(t, map[string]string{"tok": "customer_support"})
	// Hold the agent's only fair-queue slot directly, then make the call: the engine must refuse the classifier.
	qRelease, ok := f.gw.d.Detect.AcquireForTest("customer_support")
	if !ok {
		t.Fatal("could not take the agent's fair-queue slot")
	}
	defer qRelease()
	sid := startSession(t, f)
	pinMLTools(f, sid)
	f.upstreamAnswers(longResult())
	out := f.call("tok", sid, "ticket_update", `{"ticket_id":"SUP-1234","body":"status update"}`)
	if out.replyError() != 0 {
		t.Fatalf("protocol error: %d", out.replyError())
	}
	if strings.Contains(resultOf(out), "ledger row") {
		t.Fatalf("result delivered although the fair queue refused the classifier: %s", resultOf(out))
	}
	completed := f.audit.kind(core.KindCallCompleted)
	if len(completed) != 1 {
		t.Fatalf("got %d completion records, want 1", len(completed))
	}
	if completed[0].Verdict == nil || completed[0].Verdict.Action != core.ActionWithhold {
		t.Fatalf("verdict = %+v, want withhold", completed[0].Verdict)
	}
}

// TestMLTimeoutNeverLandsInHardRows: the availability signal stays non-Hard, so a read timeout cannot escalate a
// benign call to a block via the Hard table.
func TestMLTimeoutSignalIsNotHard(t *testing.T) {
	v := withheldVerdict("availability.ml_timeout")
	if v.Outcome != core.Block || v.Action != core.ActionWithhold {
		t.Fatalf("withheld verdict wrong: %+v", v)
	}
	dec := decide.New(decide.DefaultTables())
	facts := decide.Facts{Phase: decide.Response, Tool: core.ToolFacts{Tool: "t", Effect: core.EffectRead, Class: core.Internal},
		Signals: []core.Signal{{ID: "availability.detector_timeout", Family: core.FamilyAvailability, PValue: 1}}}
	rv := dec.Decide(facts)
	if rv.Outcome == core.Block {
		t.Fatalf("availability signal alone must not block a read: %+v", rv)
	}
}

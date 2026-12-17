package soc

import (
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/core"
)

// storeRecord builds the parts of an audit record the summary reads.
func storeRecord(seq int64, kind, agent, decision string, before, after int) audit.Record {
	return audit.Record{
		Seq:              seq,
		TS:               time.Now().UTC().Format(time.RFC3339),
		TimeMS:           time.Now().UnixMilli(),
		Kind:             kind,
		Principal:        audit.PrincipalRef{AgentID: agent},
		Decision:         decision,
		TrustBeforeMilli: before,
		TrustMilli:       after,
	}
}

// TestSummarySkipsRecordsWithoutAgent: a record that names no agent (a startup policy_reload) must not invent a
// phantom "unknown" agent at trust 0.00 in the trust chart or the outcome windows, but must stay in the feed.
func TestSummarySkipsRecordsWithoutAgent(t *testing.T) {
	s := newStore()
	s.add(storeRecord(1, string(core.KindPolicyReload), "", "", 0, 0))
	s.add(storeRecord(2, string(core.KindCallCompleted), "finance", "ALLOW", 800, 850))

	sum := s.summary(IntegrityStatus{}, LatencyStatus{})
	if len(sum.Trust.Agents) != 1 || sum.Trust.Agents[0] != "finance" {
		t.Fatalf("trust agents = %v, want only finance", sum.Trust.Agents)
	}
	if _, ok := sum.Trust.Series[unknownAgent]; ok {
		t.Fatalf("phantom %q trust series at %+v", unknownAgent, sum.Trust.Series[unknownAgent])
	}
	for _, w := range sum.Windows {
		if _, ok := w.Agents[unknownAgent]; ok {
			t.Fatalf("window %s counts a phantom %q agent", w.Label, unknownAgent)
		}
		if len(w.Agents) != 1 {
			t.Fatalf("window %s agents = %v, want only finance", w.Label, w.Agents)
		}
	}
	if sum.Windows[0].Total.Allow != 1 {
		t.Fatalf("5m total allow = %d, want 1", sum.Windows[0].Total.Allow)
	}
	// The record still reaches the feed, so protocol/WAL inspection sees it.
	if len(sum.Feed) != 2 || sum.Feed[0].Kind != string(core.KindPolicyReload) {
		t.Fatalf("feed = %+v, want the policy_reload record kept", sum.Feed)
	}
}

// TestSummaryCountsDispatchAndCompletionOnce: call_dispatched is the intent record of a call that call_completed
// finishes, so the outcome window, the trust timeline and the completion both count the call exactly once, while
// the dispatch stays in the feed for protocol inspection.
func TestSummaryCountsDispatchAndCompletionOnce(t *testing.T) {
	s := newStore()
	s.add(storeRecord(1, string(core.KindCallDispatched), "finance", "ALLOW", 800, 800))
	s.add(storeRecord(2, string(core.KindCallCompleted), "finance", "ALLOW", 800, 850))

	sum := s.summary(IntegrityStatus{}, LatencyStatus{})
	for _, w := range sum.Windows {
		if got := w.Agents["finance"].Allow; got != 1 {
			t.Fatalf("window %s counts the call %d times, want 1", w.Label, got)
		}
		if got := w.Total.Allow; got != 1 {
			t.Fatalf("window %s total counts the call %d times, want 1", w.Label, got)
		}
	}
	points := sum.Trust.Series["finance"]
	if len(points) != 1 {
		t.Fatalf("trust points = %d, want 1 (the completion only): %+v", len(points), points)
	}
	if points[0].Seq != 2 || points[0].After != 850 {
		t.Fatalf("trust point = %+v, want the completed record's final score", points[0])
	}
	if len(sum.Feed) != 2 || sum.Feed[0].Kind != string(core.KindCallDispatched) {
		t.Fatalf("feed = %+v, want call_dispatched kept for protocol inspection", sum.Feed)
	}
}

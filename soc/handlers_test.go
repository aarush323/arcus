package soc

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

func waitForSeq(t *testing.T, srv *Server, seq int64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := srv.store.record(seq); ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("record %d never reached the store", seq)
}

func waitForIntegrity(t *testing.T, srv *Server) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.integrity.snapshot().Status != "UNVERIFIED" {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("integrity checker never produced a status")
}

func getJSON(t *testing.T, url string, out any) *http.Response {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET %s = %d: %s", url, resp.StatusCode, body)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		t.Fatalf("decode %s: %v", url, err)
	}
	return resp
}

func TestPageAndAPIFixtures(t *testing.T) {
	w, logPath, pubPath, ckptDir := fixtureLog(t, 12)
	srv := startFixtureServer(t, logPath, pubPath, ckptDir)
	waitForSeq(t, srv, 12)
	waitForIntegrity(t, srv)

	// Both pages are self-contained: one HTML document each, assets only from this server (no CDN; no internet).
	for path, want := range map[string]string{"/console": "Event log", "/": "/console"} {
		pageReq := httptest.NewRequest(http.MethodGet, path, nil)
		pageRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(pageRec, pageReq)
		if pageRec.Code != http.StatusOK {
			t.Fatalf("%s = %d", path, pageRec.Code)
		}
		page := pageRec.Body.String()
		if !strings.Contains(page, "ZeroTrust SOC") && path == "/console" || !strings.Contains(page, want) {
			t.Fatalf("%s is missing %q", path, want)
		}
		if strings.Contains(page, "<script src") || strings.Contains(page, "<link rel=\"stylesheet\"") || strings.Contains(page, "https://fonts.") {
			t.Fatalf("%s references external assets", path)
		}
	}
	for _, a := range []string{"/assets/mona-sans.woff2", "/assets/hero.jpg", "/assets/console.jpg"} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, a, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d", a, rec.Code)
		}
	}
	for _, bad := range []string{"/assets/../server.go", "/assets/DESIGN.md", "/nope"} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, bad, nil))
		if rec.Code == http.StatusOK {
			t.Fatalf("%s served", bad)
		}
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	var sum Summary
	getJSON(t, ts.URL+"/api/summary", &sum)
	if sum.HeadSeq != 12 || sum.RecordCount != 12 {
		t.Fatalf("summary head=%d count=%d", sum.HeadSeq, sum.RecordCount)
	}
	if len(sum.Feed) != 12 || len(sum.Windows) != 2 {
		t.Fatalf("feed=%d windows=%d", len(sum.Feed), len(sum.Windows))
	}
	if sum.Windows[0].Label != "5m" || sum.Windows[1].Label != "60m" {
		t.Fatalf("unexpected windows: %+v", sum.Windows)
	}
	if len(sum.Windows[0].Agents) != 3 || sum.Windows[0].Total.Allow+sum.Windows[0].Total.Monitor+sum.Windows[0].Total.StepUp+sum.Windows[0].Total.Block == 0 {
		t.Fatalf("outcome mix is empty: %+v", sum.Windows[0])
	}
	if len(sum.Trust.Agents) != 3 || len(sum.Trust.Series[sum.Trust.Agents[0]]) == 0 {
		t.Fatalf("trust series is empty: %+v", sum.Trust)
	}
	if sum.Trust.Bands["high"] != BandHigh || sum.Trust.Bands["normal"] != BandNormal || sum.Trust.Bands["low"] != BandLow {
		t.Fatalf("trust bands: %+v", sum.Trust.Bands)
	}
	if sum.ThreatMap.Total == 0 || len(sum.ThreatMap.Families) == 0 || len(sum.ThreatMap.Counts) != len(sum.ThreatMap.Families) {
		t.Fatalf("threat map is empty: %+v", sum.ThreatMap)
	}
	if sum.Policy.Version == 0 || len(sum.Policy.History) != 1 || sum.Policy.History[0].NewVersion != 2 {
		t.Fatalf("policy panel: %+v", sum.Policy)
	}
	if len(sum.Quarantine) == 0 {
		t.Fatal("quarantine panel is empty")
	}
	if sum.Integrity.Status != "OK" || sum.Integrity.VerifiedSeq != 12 || sum.Integrity.LatestSigner == "" {
		t.Fatalf("integrity panel: %+v", sum.Integrity)
	}
	if len(sum.Integrity.Classes) != 0 {
		t.Fatalf("unexpected tamper classes: %v", sum.Integrity.Classes)
	}

	var detail RecordDetail
	getJSON(t, ts.URL+"/api/record/3", &detail)
	if detail.Seq != 3 || detail.PolicyReload == nil || detail.PolicyReload.NewVersion != 2 {
		t.Fatalf("detail: %+v", detail)
	}
	if detail.Agent == "" || detail.TrustBeforeMilli == 0 || len(detail.Policy.MatchedRules) != 0 {
		t.Fatalf("detail projection: %+v", detail)
	}

	var detail2 RecordDetail
	getJSON(t, ts.URL+"/api/record/5", &detail2)
	if detail2.Tool == nil || len(detail2.Tool.ArgsShape) != 2 {
		t.Fatalf("tool view: %+v", detail2.Tool)
	}
	if len(detail2.Signals) != 1 || len(detail2.Signals[0].FieldPaths) != 2 {
		t.Fatalf("signal field paths: %+v", detail2.Signals)
	}

	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api/record/999999", http.StatusNotFound},
		{"/api/record/not-a-number", http.StatusBadRequest},
		{"/missing", http.StatusNotFound},
	} {
		resp, err := http.Get(ts.URL + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("GET %s = %d, want %d", tc.path, resp.StatusCode, tc.want)
		}
	}

	// A new record must appear on the SSE stream.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/event-stream") {
		t.Fatalf("SSE content type = %q", got)
	}
	reader := bufio.NewReader(resp.Body)
	// Consume the initial comment frame.
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("SSE connect: %v", err)
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}
	if _, err := w.Append(context.Background(), liveInput("finance-agent", 13)); err != nil {
		t.Fatal(err)
	}
	var got Event
	found := false
	for !found {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("SSE read: %v", err)
		}
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "data: ") {
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &got); err != nil {
				t.Fatalf("SSE data: %v", err)
			}
			found = true
		}
	}
	if got.Seq != 13 || got.Agent != "finance-agent" {
		t.Fatalf("SSE event: %+v", got)
	}
}

func TestLatencyFallbackFromAuditStages(t *testing.T) {
	_, logPath, pubPath, ckptDir := fixtureLog(t, 6)
	srv, err := New(Options{
		AuditPath: logPath, PubkeyPath: pubPath, CheckpointDir: ckptDir,
		MetricsURL: "http://127.0.0.1:1/metrics", // unreachable on purpose
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv.Start(ctx)
	waitForSeq(t, srv, 6)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	var sum Summary
	getJSON(t, ts.URL+"/api/summary", &sum)
	if !sum.Latency.Available || len(sum.Latency.Stages) == 0 {
		t.Fatalf("latency fallback: %+v", sum.Latency)
	}
	if sum.Latency.Stages[0].P50US > sum.Latency.Stages[0].P99US {
		t.Fatalf("p50 > p99: %+v", sum.Latency.Stages[0])
	}
}

// liveInput makes one more record for live-stream tests.
func liveInput(agent string, i int) core.AuditInput {
	return core.AuditInput{
		Kind:      core.KindCallCompleted,
		At:        time.Now(),
		Principal: core.Principal{AgentID: agent, Scope: core.Scope{AgentID: agent, Key: "sess-live"}},
		MCPMethod: "tools/call",
		Verdict: &core.Verdict{
			Outcome:  core.Allow,
			Operator: core.OperatorExplanation{Summary: "live fixture decision"},
		},
		Outcome:     core.OutcomeExecuted,
		TrustBefore: 0.7,
		TrustAfter:  0.75,
		LatencyUS:   1000,
	}
}

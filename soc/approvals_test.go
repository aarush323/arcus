package soc

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/approve"
	"github.com/aarush323/zscalerthon/internal/gateway"
)

func newApproverServer(t *testing.T, withSignKey bool) (*Server, string) {
	t.Helper()
	_, logPath, pubPath, ckptDir := fixtureLog(t, 1)
	opts := Options{
		AuditPath:            logPath,
		PubkeyPath:           pubPath,
		CheckpointDir:        ckptDir,
		EnableApprover:       true,
		FourEyesTools:        []string{"create_payment", "update_vendor_bank"},
		FourEyesMinRiskMilli: 700,
	}
	pubPathOut := ""
	if withSignKey {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(t.TempDir(), "approver.key")
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		opts.ApproverSignKeyPath = keyPath
		opts.ApproverKeyID = "soc-test-k1"
		pubPathOut = filepath.Join(t.TempDir(), "approver.pub")
		pubDER, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pubPathOut, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.Start(ctx)
	return srv, pubPathOut
}

func postJSON(t *testing.T, h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func getPending(t *testing.T, h http.Handler) approvalsPendingResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/approvals/pending", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/approvals/pending = %d: %s", rec.Code, rec.Body.String())
	}
	var out approvalsPendingResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func waitPending(t *testing.T, h http.Handler, want int) approvalsPendingResponse {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		p := getPending(t, h)
		if len(p.Pending) == want {
			return p
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("pending approvals never reached %d", want)
	return approvalsPendingResponse{}
}

func approvalRequest(decisionID, tool string, risk int, expires time.Time) gateway.ApprovalRequest {
	return gateway.ApprovalRequest{
		DecisionID:    decisionID,
		Nonce:         "nonce-" + decisionID,
		AgentID:       "finance-agent",
		Tool:          tool,
		ArgsSHA256:    strings.Repeat("a", 64),
		ArgsShape:     map[string]string{"amount": "<number>", "to": "<string:len=8>"},
		PolicyDigest:  strings.Repeat("b", 64),
		ResourceClass: "Restricted",
		RiskMilli:     risk,
		Reason:        "high value operation",
		Rules:         []string{"step-up-payment"},
		ExpiresAt:     expires,
	}
}

// postApproveAsync fires POST /api/approve in a goroutine and returns a channel with
// the recorder once the handler returns.
func postApproveAsync(h http.Handler, req gateway.ApprovalRequest) chan *httptest.ResponseRecorder {
	ch := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		raw, _ := json.Marshal(req)
		r := httptest.NewRequest(http.MethodPost, "/api/approve", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		ch <- rec
	}()
	return ch
}

func TestApprovalsDisabledByDefault(t *testing.T) {
	_, logPath, pubPath, ckptDir := fixtureLog(t, 1)
	srv, err := New(Options{AuditPath: logPath, PubkeyPath: pubPath, CheckpointDir: ckptDir})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	rec := postJSON(t, h, http.MethodPost, "/api/approve", approvalRequest("dec_x", "create_payment", 900, time.Now().Add(time.Minute)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /api/approve while disabled = %d, want 503", rec.Code)
	}
	rec = postJSON(t, h, http.MethodPost, "/api/approvals/dec_x/decide", decideRequest{ApproverID: "alice", Approved: true})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("decide while disabled = %d, want 503", rec.Code)
	}
	p := getPending(t, h)
	if p.Enabled {
		t.Fatal("pending response reports enabled=true without EnableApprover")
	}
	if len(p.Pending) != 0 || len(p.Recent) != 0 {
		t.Fatalf("pending/recent not empty: %+v", p)
	}
}

func TestApprovalFourEyesFlowWithSignedReceipt(t *testing.T) {
	srv, pubPath := newApproverServer(t, true)
	h := srv.Handler()

	req := approvalRequest("dec_fe1", "create_payment", 900, time.Now().Add(30*time.Second))
	answerCh := postApproveAsync(h, req)

	p := waitPending(t, h, 1)
	if p.Enabled != true {
		t.Fatal("enabled=false")
	}
	item := p.Pending[0]
	if item.Tool != "create_payment" || item.AgentID != "finance-agent" || item.RiskMilli != 900 {
		t.Fatalf("pending item = %+v", item)
	}
	if item.RequiredApprovers != 2 {
		t.Fatalf("four-eyes tool must require 2 approvers, got %d", item.RequiredApprovers)
	}
	if item.ResourceClass != "Restricted" || len(item.Rules) != 1 || len(item.Approvals) != 0 {
		t.Fatalf("pending item projection = %+v", item)
	}

	// First approval: 202 awaiting second approver.
	rec := postJSON(t, h, http.MethodPost, "/api/approvals/dec_fe1/decide", decideRequest{ApproverID: "alice", Approved: true, Reason: "looks fine"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("first decide = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st["status"] != "awaiting_second_approver" {
		t.Fatalf("status = %v", st["status"])
	}
	if apprs, _ := st["approvals"].([]any); len(apprs) != 1 || apprs[0] != "alice" {
		t.Fatalf("approvals = %v", st["approvals"])
	}

	// Duplicate approver: 409.
	rec = postJSON(t, h, http.MethodPost, "/api/approvals/dec_fe1/decide", decideRequest{ApproverID: "alice", Approved: true})
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate approver = %d, want 409", rec.Code)
	}

	// Second distinct approver resolves with the combined id and a signed receipt.
	rec = postJSON(t, h, http.MethodPost, "/api/approvals/dec_fe1/decide", decideRequest{ApproverID: "bob", Approved: true})
	if rec.Code != http.StatusOK {
		t.Fatalf("second decide = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var ans gateway.ApprovalAnswer
	if err := json.Unmarshal(rec.Body.Bytes(), &ans); err != nil {
		t.Fatal(err)
	}
	if !ans.Approved || ans.ApproverID != "alice+bob" {
		t.Fatalf("answer = %+v, want approved by alice+bob", ans)
	}
	if ans.Receipt == nil || ans.Receipt.KeyID != "soc-test-k1" || ans.Receipt.Signature == "" {
		t.Fatalf("signed receipt missing: %+v", ans.Receipt)
	}
	if ans.Receipt.ApproverID != "alice+bob" || !ans.Receipt.Approved {
		t.Fatalf("receipt = %+v", ans.Receipt)
	}

	// The blocked POST /api/approve wakes with the same answer.
	select {
	case rec := <-answerCh:
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/approve = %d: %s", rec.Code, rec.Body.String())
		}
		var got gateway.ApprovalAnswer
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if !got.Approved || got.ApproverID != "alice+bob" || got.Receipt == nil {
			t.Fatalf("POST /api/approve answer = %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("POST /api/approve never returned after the second approval")
	}

	// Pending is drained; recent carries the resolved item.
	p = getPending(t, h)
	if len(p.Pending) != 0 || len(p.Recent) != 1 {
		t.Fatalf("pending=%d recent=%d", len(p.Pending), len(p.Recent))
	}
	if p.Recent[0].Status != "approved" || p.Recent[0].ApproverID != "alice+bob" || p.Recent[0].ResolvedAt == "" {
		t.Fatalf("recent = %+v", p.Recent[0])
	}

	// End-to-end: the receipt must pass the broker-side signed verification.
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ans)
	}))
	defer stub.Close()
	client, err := approve.NewHTTPWithConfig(approve.HTTPConfig{URL: stub.URL, PubkeyPath: pubPath})
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Approve(context.Background(), req)
	if err != nil {
		t.Fatalf("signed receipt from the SOC console failed broker verification: %v", err)
	}
	if !got.Approved || got.ApproverID != "alice+bob" {
		t.Fatalf("verified answer = %+v", got)
	}
}

func TestApprovalRiskThresholdTriggersFourEyes(t *testing.T) {
	srv, _ := newApproverServer(t, false)
	h := srv.Handler()

	// Tool not in the four-eyes list, but risk 750 >= 700 -> two approvers required.
	req := approvalRequest("dec_risk", "wire_transfer", 750, time.Now().Add(30*time.Second))
	answerCh := postApproveAsync(h, req)
	p := waitPending(t, h, 1)
	if p.Pending[0].RequiredApprovers != 2 {
		t.Fatalf("risk>=min must require 2 approvers, got %d", p.Pending[0].RequiredApprovers)
	}
	postJSON(t, h, http.MethodPost, "/api/approvals/dec_risk/decide", decideRequest{ApproverID: "alice", Approved: true})
	rec := postJSON(t, h, http.MethodPost, "/api/approvals/dec_risk/decide", decideRequest{ApproverID: "bob", Approved: true})
	if rec.Code != http.StatusOK {
		t.Fatalf("second decide = %d", rec.Code)
	}
	select {
	case rec := <-answerCh:
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/approve = %d", rec.Code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("POST /api/approve never returned")
	}

	// Below the threshold a single approver is enough.
	req2 := approvalRequest("dec_low", "email_send", 100, time.Now().Add(30*time.Second))
	answerCh2 := postApproveAsync(h, req2)
	p = waitPending(t, h, 1)
	if p.Pending[0].RequiredApprovers != 1 {
		t.Fatalf("low-risk tool must require 1 approver, got %d", p.Pending[0].RequiredApprovers)
	}
	rec = postJSON(t, h, http.MethodPost, "/api/approvals/dec_low/decide", decideRequest{ApproverID: "carol", Approved: true})
	if rec.Code != http.StatusOK {
		t.Fatalf("single decide = %d, want 200 (resolves immediately): %s", rec.Code, rec.Body.String())
	}
	var ans gateway.ApprovalAnswer
	if err := json.Unmarshal(rec.Body.Bytes(), &ans); err != nil {
		t.Fatal(err)
	}
	if !ans.Approved || ans.ApproverID != "carol" {
		t.Fatalf("answer = %+v", ans)
	}
	// No sign key configured -> no receipt.
	if ans.Receipt != nil {
		t.Fatalf("receipt must be nil without a sign key: %+v", ans.Receipt)
	}
	select {
	case rec := <-answerCh2:
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/approve = %d", rec.Code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("POST /api/approve never returned")
	}
}

func TestApprovalDenyAndDeadline(t *testing.T) {
	srv, _ := newApproverServer(t, false)
	h := srv.Handler()

	// Deny resolves immediately, even for a four-eyes item.
	req := approvalRequest("dec_deny", "update_vendor_bank", 950, time.Now().Add(30*time.Second))
	answerCh := postApproveAsync(h, req)
	waitPending(t, h, 1)
	rec := postJSON(t, h, http.MethodPost, "/api/approvals/dec_deny/decide", decideRequest{ApproverID: "alice", Approved: false, Reason: "out of policy"})
	if rec.Code != http.StatusOK {
		t.Fatalf("deny = %d, want 200", rec.Code)
	}
	var ans gateway.ApprovalAnswer
	if err := json.Unmarshal(rec.Body.Bytes(), &ans); err != nil {
		t.Fatal(err)
	}
	if ans.Approved || ans.ApproverID != "alice" || ans.Reason != "out of policy" {
		t.Fatalf("deny answer = %+v", ans)
	}
	select {
	case rec := <-answerCh:
		var got gateway.ApprovalAnswer
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if rec.Code != http.StatusOK || got.Approved || got.Reason != "out of policy" {
			t.Fatalf("POST /api/approve = %d %+v", rec.Code, got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("POST /api/approve never returned after deny")
	}
	p := getPending(t, h)
	if len(p.Pending) != 0 || len(p.Recent) != 1 || p.Recent[0].Status != "denied" {
		t.Fatalf("after deny: %+v", p)
	}

	// Deadline: nobody decides, the blocked POST returns a denial after expires_at.
	start := time.Now()
	req2 := approvalRequest("dec_to", "email_send", 100, time.Now().Add(400*time.Millisecond))
	answerCh2 := postApproveAsync(h, req2)
	select {
	case rec := <-answerCh2:
		if rec.Code != http.StatusOK {
			t.Fatalf("timeout POST = %d", rec.Code)
		}
		var got gateway.ApprovalAnswer
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if got.Approved || !strings.Contains(got.Reason, "deadline") {
			t.Fatalf("timeout answer = %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("POST /api/approve did not return at the deadline")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("deadline handling took %v", elapsed)
	}
	p = getPending(t, h)
	if len(p.Pending) != 0 || p.Recent[0].Status != "expired" {
		t.Fatalf("after deadline: %+v", p)
	}

	// Decide on an unknown id -> 404; missing approver_id -> 400; duplicate POST -> 409.
	if rec := postJSON(t, h, http.MethodPost, "/api/approvals/dec_nope/decide", decideRequest{ApproverID: "alice", Approved: true}); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown decide = %d, want 404", rec.Code)
	}
	req3 := approvalRequest("dec_dup", "email_send", 100, time.Now().Add(30*time.Second))
	answerCh3 := postApproveAsync(h, req3)
	waitPending(t, h, 1)
	rec = postJSON(t, h, http.MethodPost, "/api/approve", req3)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /api/approve = %d, want 409", rec.Code)
	}
	if rec := postJSON(t, h, http.MethodPost, "/api/approvals/dec_dup/decide", decideRequest{Approved: true}); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing approver_id = %d, want 400", rec.Code)
	}
	// Clean up the pending item.
	postJSON(t, h, http.MethodPost, "/api/approvals/dec_dup/decide", decideRequest{ApproverID: "alice", Approved: false})
	<-answerCh3
}

func TestApprovalsSSEEvent(t *testing.T) {
	srv, _ := newApproverServer(t, false)
	h := srv.Handler()
	ts := httptest.NewServer(h)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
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

	answerCh := postApproveAsync(h, approvalRequest("dec_sse", "create_payment", 900, time.Now().Add(30*time.Second)))

	// The queueing of the approval must arrive as "event: approvals".
	sawApprovals := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !sawApprovals {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("SSE read: %v", err)
		}
		if strings.HasPrefix(line, "event: approvals") {
			sawApprovals = true
			// Next non-empty line is the data payload.
			for {
				dl, err := reader.ReadString('\n')
				if err != nil {
					t.Fatalf("SSE data read: %v", err)
				}
				if strings.HasPrefix(dl, "data: ") {
					var p approvalsPendingResponse
					if err := json.Unmarshal([]byte(strings.TrimPrefix(dl, "data: ")), &p); err != nil {
						t.Fatalf("approvals SSE payload: %v", err)
					}
					if !p.Enabled || len(p.Pending) != 1 || p.Pending[0].DecisionID != "dec_sse" {
						t.Fatalf("approvals SSE payload = %+v", p)
					}
					break
				}
				if strings.TrimSpace(dl) == "" {
					break
				}
			}
		}
	}
	if !sawApprovals {
		t.Fatal("no 'event: approvals' frame on /events")
	}

	// Resolve it so the POST returns.
	postJSON(t, h, http.MethodPost, "/api/approvals/dec_sse/decide", decideRequest{ApproverID: "alice", Approved: true})
	postJSON(t, h, http.MethodPost, "/api/approvals/dec_sse/decide", decideRequest{ApproverID: "bob", Approved: true})
	select {
	case <-answerCh:
	case <-time.After(3 * time.Second):
		t.Fatal("POST /api/approve never returned")
	}
}

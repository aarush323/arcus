package gateway

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
)

// capturingUpstream wraps configurable responses/errors and captures the full UpstreamRequest.
type capturingUpstream struct {
	mu       sync.Mutex
	reqs     []UpstreamRequest
	resp     *jsonrpc.Message
	respBody jsontext.Value
	err      error
	session  string
}

func (u *capturingUpstream) Send(_ context.Context, req UpstreamRequest, _ func(*jsonrpc.Message) error) (UpstreamResponse, error) {
	u.mu.Lock()
	u.reqs = append(u.reqs, req)
	err := u.err
	respMsg := u.resp
	respBody := u.respBody
	sess := u.session
	u.mu.Unlock()
	if err != nil {
		return UpstreamResponse{}, err
	}
	if respMsg != nil {
		cp := *respMsg
		cp.ID = req.Msg.ID
		return UpstreamResponse{Msg: &cp, SessionID: sess}, nil
	}
	if respBody == nil {
		respBody = jsontext.Value(`{"content":[{"type":"text","text":"ok"}]}`)
	}
	return UpstreamResponse{
		Msg:       &jsonrpc.Message{Kind: jsonrpc.KindResult, ID: req.Msg.ID, Result: respBody},
		SessionID: sess,
	}, nil
}

func (u *capturingUpstream) Notify(context.Context, core.Principal, core.Era, string, *jsonrpc.Message) error {
	return nil
}

func (u *capturingUpstream) CloseSession(context.Context, core.Principal, string) error { return nil }

func (u *capturingUpstream) lastReq() (UpstreamRequest, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.reqs) == 0 {
		return UpstreamRequest{}, false
	}
	return u.reqs[len(u.reqs)-1], true
}

// failingAuditor delegates to testAuditor but fails Append for specified kinds.
type failingAuditor struct {
	base     *testAuditor
	failKind map[core.AuditKind]error
}

func (a *failingAuditor) Append(ctx context.Context, in core.AuditInput) (core.AuditReceipt, error) {
	if err, ok := a.failKind[in.Kind]; ok && err != nil {
		return core.AuditReceipt{}, err
	}
	return a.base.Append(ctx, in)
}

func (a *failingAuditor) Healthy() bool { return a.base.Healthy() }

// parseMCPTextPayload decodes an MCP tools/call result's text JSON body and _meta["io.zerotrust/verdict"].
func parseMCPTextPayload(t *testing.T, raw jsontext.Value) (isErr bool, payload map[string]any, metaVerdict map[string]any, rawText string) {
	t.Helper()
	var env struct {
		IsError bool `json:"isError"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Meta map[string]jsontext.Value `json:"_meta"`
	}
	if err := unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal MCP result %s: %v", string(raw), err)
	}
	if len(env.Content) > 0 {
		rawText = env.Content[0].Text
		_ = unmarshal([]byte(rawText), &payload)
	}
	if vmRaw, ok := env.Meta[jsonrpc.ReservedMetaPrefix+"verdict"]; ok {
		_ = unmarshal(vmRaw, &metaVerdict)
	}
	return env.IsError, payload, metaVerdict, rawText
}

// TestGloballyUniqueDecisionAndOperationIDsAcrossRestarts (ARC-16): decision and operation IDs use CSPRNG
// entropy so fresh Gateway instances with the same BrokerID never collide after restarts.
func TestGloballyUniqueDecisionAndOperationIDsAcrossRestarts(t *testing.T) {
	g1 := New(Deps{BrokerID: "broker-a"})
	g2 := New(Deps{BrokerID: "broker-a"})

	seenDec := map[string]bool{}
	seenOp := map[string]bool{}
	const n = 64
	for i := 0; i < n; i++ {
		for _, g := range []*Gateway{g1, g2} {
			d := g.newDecisionID()
			if !strings.HasPrefix(d, "dec_broker-a_") || len(d) != len("dec_broker-a_")+32 {
				t.Fatalf("unexpected decision ID format: %q", d)
			}
			if seenDec[d] {
				t.Fatalf("duplicate decision ID across gateways: %q", d)
			}
			seenDec[d] = true

			op := g.newOperationID()
			if !strings.HasPrefix(op, "op_broker-a_") || len(op) != len("op_broker-a_")+32 {
				t.Fatalf("unexpected operation ID format: %q", op)
			}
			if seenOp[op] {
				t.Fatalf("duplicate operation ID across gateways: %q", op)
			}
			seenOp[op] = true
		}
	}
}

// TestOperationIDForwardedOnlyForNonReadCalls (ARC-16): non-read calls generate an operation ID and forward it
// via both UpstreamRequest.OperationID and params._meta["io.zerotrust/operation_id"]; reads omit it.
func TestOperationIDForwardedOnlyForNonReadCalls(t *testing.T) {
	f := newFixture(t, map[string]string{"sup": "customer_support", "fin": "finance"})
	up := &capturingUpstream{session: "up-sess-1"}
	f.gw.d.Upstream = up

	// Initialize and pin tools for customer_support.
	up.respBody = jsontext.Value(`{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"acme","version":"1"}}`)
	initOut := f.request("sup", "c1", "initialize", `{"protocolVersion":"2025-11-25","capabilities":{}}`)
	sidSup := initOut.headers["Mcp-Session-Id"]
	up.respBody = jsontext.Value(`{"tools":[` + ledgerDef + `,` + ticketUpdateDef + `]}`)
	origDet := f.gw.d.Detect
	cleanDet, _ := detect.New(detect.Options{Detectors: []string{"none"}})
	f.gw.d.Detect = cleanDet
	f.request("sup", sidSup, "tools/list", `{}`)
	f.gw.d.Detect = origDet

	// Initialize for finance.
	up.session = "up-sess-2"
	up.respBody = jsontext.Value(`{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"acme","version":"1"}}`)
	initFin := f.request("fin", "c2", "initialize", `{"protocolVersion":"2025-11-25","capabilities":{}}`)
	sidFin := initFin.headers["Mcp-Session-Id"]

	// 1. Read call (ledger_query): OperationID must be empty and not injected into _meta.
	up.respBody = jsontext.Value(`{"content":[{"type":"text","text":"rows"}]}`)
	if out := f.call("fin", sidFin, "ledger_query", `{"query":"Globex","range_days":30,"limit":5}`); out.replyError() != 0 {
		t.Fatalf("read call protocol error: %d", out.replyError())
	}
	readReq, ok := up.lastReq()
	if !ok {
		t.Fatal("read request not captured")
	}
	if readReq.OperationID != "" {
		t.Fatalf("read call got non-empty OperationID %q", readReq.OperationID)
	}
	if strings.Contains(string(readReq.Msg.Params), "io.zerotrust/operation_id") {
		t.Fatalf("read call unexpectedly injected operation_id into params: %s", readReq.Msg.Params)
	}

	// 2. Write call (ticket_update): OperationID must be generated and forwarded in both places.
	up.respBody = jsontext.Value(`{"content":[{"type":"text","text":"updated"}]}`)
	if out := f.call("sup", sidSup, "ticket_update", `{"ticket_id":"SUP-0001","body":"closed"}`); out.replyError() != 0 {
		t.Fatalf("write call protocol error: %d", out.replyError())
	}
	writeReq, ok := up.lastReq()
	if !ok {
		t.Fatal("write request not captured")
	}
	if !strings.HasPrefix(writeReq.OperationID, "op_test_") {
		t.Fatalf("write call OperationID = %q, want op_test_ prefix", writeReq.OperationID)
	}
	var p struct {
		Meta map[string]string `json:"_meta"`
	}
	if err := unmarshal(writeReq.Msg.Params, &p); err != nil {
		t.Fatalf("unmarshal forwarded params: %v", err)
	}
	if got := p.Meta["io.zerotrust/operation_id"]; got != writeReq.OperationID {
		t.Fatalf("params._meta[io.zerotrust/operation_id] = %q, want %q", got, writeReq.OperationID)
	}
}

// TestPostDispatchWriteTimeoutReturnsOutcomeUnknown (ARC-16): when a dispatched non-read call times out
// upstream, the audit record classifies it as timeout and the response tells the agent outcome=unknown
// with operation_id and do_not_retry=true.
func TestPostDispatchWriteTimeoutReturnsOutcomeUnknown(t *testing.T) {
	f := newFixture(t, map[string]string{"sup": "customer_support", "fin": "finance"})
	up := &capturingUpstream{session: "up-sess-1"}
	f.gw.d.Upstream = up

	up.respBody = jsontext.Value(`{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"acme","version":"1"}}`)
	sidSup := f.request("sup", "c1", "initialize", `{"protocolVersion":"2025-11-25","capabilities":{}}`).headers["Mcp-Session-Id"]
	up.respBody = jsontext.Value(`{"tools":[` + ledgerDef + `,` + ticketUpdateDef + `]}`)
	origDet := f.gw.d.Detect
	cleanDet, _ := detect.New(detect.Options{Detectors: []string{"none"}})
	f.gw.d.Detect = cleanDet
	f.request("sup", sidSup, "tools/list", `{}`)
	f.gw.d.Detect = origDet

	// Simulate an HTTP upstream timeout wrapping both ErrUpstreamUnavailable and context.DeadlineExceeded.
	up.err = fmt.Errorf("%w: %w", ErrUpstreamUnavailable, context.DeadlineExceeded)
	out := f.call("sup", sidSup, "ticket_update", `{"ticket_id":"SUP-0001","body":"closing"}`)
	if out.replyError() != 0 {
		t.Fatalf("expected MCP tool result, got JSON-RPC error %d", out.replyError())
	}
	writeReq, _ := up.lastReq()
	if writeReq.OperationID == "" {
		t.Fatal("write call had no OperationID")
	}

	completed := f.audit.kind(core.KindCallCompleted)
	if len(completed) != 1 {
		t.Fatalf("got %d call_completed records, want 1", len(completed))
	}
	if completed[0].Outcome != core.OutcomeTimeout {
		t.Fatalf("audit outcome = %q, want %q", completed[0].Outcome, core.OutcomeTimeout)
	}

	isErr, body, vm, _ := parseMCPTextPayload(t, out.msg.Result)
	if !isErr {
		t.Fatal("expected isError=true")
	}
	if body["status"] != "outcome_unknown" || body["outcome"] != "unknown" {
		t.Fatalf("unexpected body status/outcome: %+v", body)
	}
	if body["code"] != "upstream_timeout" {
		t.Fatalf("code = %v, want upstream_timeout", body["code"])
	}
	if body["operation_id"] != writeReq.OperationID {
		t.Fatalf("operation_id = %v, want %q", body["operation_id"], writeReq.OperationID)
	}
	if body["decision_id"] != completed[0].DecisionID {
		t.Fatalf("decision_id = %v, want %q", body["decision_id"], completed[0].DecisionID)
	}
	if body["do_not_retry"] != true {
		t.Fatalf("do_not_retry = %v, want true", body["do_not_retry"])
	}
	if vm["outcome"] != "unknown" || vm["operation_id"] != writeReq.OperationID {
		t.Fatalf("unexpected _meta verdict: %+v", vm)
	}

	// Contrast: a read call timing out keeps a clean plain-text error (not outcome_unknown).
	up.err = nil
	up.session = "up-sess-2"
	up.respBody = jsontext.Value(`{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"acme","version":"1"}}`)
	sidFin := f.request("fin", "c2", "initialize", `{"protocolVersion":"2025-11-25","capabilities":{}}`).headers["Mcp-Session-Id"]
	up.err = fmt.Errorf("%w: %w", ErrUpstreamUnavailable, context.DeadlineExceeded)
	readOut := f.call("fin", sidFin, "ledger_query", `{"query":"Globex","range_days":30,"limit":5}`)
	isErrRead, readBody, _, readText := parseMCPTextPayload(t, readOut.msg.Result)
	if !isErrRead {
		t.Fatal("expected read timeout isError=true")
	}
	if readBody != nil || !strings.Contains(readText, "did not answer in time") {
		t.Fatalf("expected plain-text timeout error for read, got %q", readText)
	}
	completed = f.audit.kind(core.KindCallCompleted)
	if len(completed) != 2 || completed[1].Outcome != core.OutcomeTimeout {
		t.Fatalf("read timeout audit outcome = %+v, want timeout", completed)
	}
}

// TestPostExecutionWriteWithholdReturnsExecutedWithheld (ARC-16): withholding the response of an already-executed
// non-read call returns executed_output_withheld (NEVER status:"blocked" / verdict:"BLOCK").
func TestPostExecutionWriteWithholdReturnsExecutedWithheld(t *testing.T) {
	f := mlTimeoutFixture(t, map[string]string{"sup": "customer_support", "fin": "finance"})
	up := &capturingUpstream{session: "up-sess-1"}
	f.gw.d.Upstream = up

	up.respBody = jsontext.Value(`{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"acme","version":"1"}}`)
	sidSup := f.request("sup", "c1", "initialize", `{"protocolVersion":"2025-11-25","capabilities":{}}`).headers["Mcp-Session-Id"]
	up.respBody = jsontext.Value(`{"tools":[` + ledgerDef + `,` + ticketUpdateDef + `]}`)
	origDet := f.gw.d.Detect
	cleanDet, _ := detect.New(detect.Options{Detectors: []string{"none"}})
	f.gw.d.Detect = cleanDet
	f.request("sup", sidSup, "tools/list", `{}`)
	f.gw.d.Detect = origDet

	// Long upstream result triggers ML timeout withhold on write effect.
	up.respBody = jsontext.Value(longResult())
	out := f.call("sup", sidSup, "ticket_update", `{"ticket_id":"SUP-0001","body":"status update"}`)
	if out.replyError() != 0 {
		t.Fatalf("protocol error: %d", out.replyError())
	}
	writeReq, _ := up.lastReq()
	isErr, body, vm, rawText := parseMCPTextPayload(t, out.msg.Result)
	if !isErr {
		t.Fatal("expected isError=true")
	}
	if strings.Contains(rawText, `"status":"blocked"`) || strings.Contains(rawText, `"verdict":"BLOCK"`) {
		t.Fatalf("executed write withhold falsely reported BLOCK: %s", rawText)
	}
	if body["status"] != "executed_output_withheld" || body["outcome"] != "executed_withheld" {
		t.Fatalf("unexpected body: %+v", body)
	}
	if body["operation_id"] != writeReq.OperationID || writeReq.OperationID == "" {
		t.Fatalf("operation_id = %v, want %q", body["operation_id"], writeReq.OperationID)
	}
	if body["decision_id"] == "" || body["do_not_retry"] != true {
		t.Fatalf("missing decision_id or do_not_retry in %+v", body)
	}
	if vm["outcome"] != "executed_withheld" || vm["operation_id"] != writeReq.OperationID {
		t.Fatalf("unexpected _meta verdict: %+v", vm)
	}

	// Contrast: a read call whose response is withheld (via truncation) still returns refusal (status:"blocked").
	fRead := newFixture(t, map[string]string{"fin": "finance"})
	det, err := detect.New(detect.Options{})
	if err != nil {
		t.Fatal(err)
	}
	fRead.gw.d.Detect = det
	sidFin := fRead.handshake(t, "fin", "c1")
	fRead.upstreamAnswers(`{"tools":[` + permissiveLedgerDef + `]}`)
	fRead.request("fin", sidFin, "tools/list", `{}`)
	fRead.upstreamAnswers(largeResult())
	readOut := fRead.call("fin", sidFin, "ledger_query", `{"query":"Globex"}`)
	_, readBody, _, _ := parseMCPTextPayload(t, readOut.msg.Result)
	if readBody["status"] != "blocked" || readBody["verdict"] != "BLOCK" {
		t.Fatalf("read withhold should keep refusal status=blocked/verdict=BLOCK, got %+v", readBody)
	}
}

// TestCompletionAuditFailureHandling (ARC-17):
// - Read completion audit failure fails closed and withholds data.
// - Write completion audit failure returns outcome_unknown / audit_incomplete with do_not_retry=true.
// - Non-tool read completion audit failure fails closed (-33003).
// - Non-tool upstream JSON-RPC error is audited as call_completed with upstream_error.
func TestCompletionAuditFailureHandling(t *testing.T) {
	t.Run("read_fails_closed", func(t *testing.T) {
		f := newFixture(t, map[string]string{"fin": "finance"})
		f.gw.d.Audit = &failingAuditor{
			base:     f.audit,
			failKind: map[core.AuditKind]error{core.KindCallCompleted: errors.New("disk full")},
		}
		sid := f.handshake(t, "fin", "c1")
		f.upstreamAnswers(`{"tools":[` + ledgerDef + `]}`)
		f.request("fin", sid, "tools/list", `{}`)

		f.upstreamAnswers(`{"content":[{"type":"text","text":"SECRET-LEDGER-ROW-42"}]}`)
		out := f.call("fin", sid, "ledger_query", `{"query":"Globex","range_days":30,"limit":5}`)
		if out.replyError() != 0 {
			t.Fatalf("expected MCP refusal result, got JSON-RPC error %d", out.replyError())
		}
		if strings.Contains(resultOf(out), "SECRET-LEDGER-ROW-42") {
			t.Fatalf("un-audited read data leaked to agent: %s", resultOf(out))
		}
		isErr, body, _, _ := parseMCPTextPayload(t, out.msg.Result)
		if !isErr || body["status"] != "blocked" || body["code"] != "audit_unavailable" {
			t.Fatalf("expected audit_unavailable refusal, got isErr=%v body=%+v", isErr, body)
		}
	})

	t.Run("write_returns_outcome_unknown_audit_incomplete", func(t *testing.T) {
		f := newFixture(t, map[string]string{"sup": "customer_support"})
		up := &capturingUpstream{session: "up-sess-1"}
		f.gw.d.Upstream = up
		f.gw.d.Audit = &failingAuditor{
			base:     f.audit,
			failKind: map[core.AuditKind]error{core.KindCallCompleted: errors.New("wal write error")},
		}

		up.respBody = jsontext.Value(`{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"acme","version":"1"}}`)
		sid := f.request("sup", "c1", "initialize", `{"protocolVersion":"2025-11-25","capabilities":{}}`).headers["Mcp-Session-Id"]
		up.respBody = jsontext.Value(`{"tools":[` + ticketUpdateDef + `]}`)
		f.request("sup", sid, "tools/list", `{}`)

		up.respBody = jsontext.Value(`{"content":[{"type":"text","text":"ticket updated ok"}]}`)
		out := f.call("sup", sid, "ticket_update", `{"ticket_id":"SUP-0001","body":"closed"}`)
		if out.replyError() != 0 {
			t.Fatalf("expected MCP result, got JSON-RPC error %d", out.replyError())
		}
		if strings.Contains(resultOf(out), "ticket updated ok") {
			t.Fatalf("un-audited write result leaked: %s", resultOf(out))
		}
		writeReq, _ := up.lastReq()
		isErr, body, vm, _ := parseMCPTextPayload(t, out.msg.Result)
		if !isErr {
			t.Fatal("expected isError=true")
		}
		if body["status"] != "outcome_unknown" || body["outcome"] != "unknown" || body["code"] != "audit_incomplete" {
			t.Fatalf("unexpected body: %+v", body)
		}
		if body["operation_id"] != writeReq.OperationID || writeReq.OperationID == "" {
			t.Fatalf("operation_id = %v, want %q", body["operation_id"], writeReq.OperationID)
		}
		if body["do_not_retry"] != true {
			t.Fatalf("do_not_retry = %v, want true", body["do_not_retry"])
		}
		if vm["outcome"] != "unknown" || vm["operation_id"] != writeReq.OperationID {
			t.Fatalf("unexpected _meta verdict: %+v", vm)
		}
		// Pre-dispatch intent was recorded before upstream call.
		if got := len(f.audit.kind(core.KindCallDispatched)); got != 1 {
			t.Fatalf("got %d call_dispatched records, want 1", got)
		}
	})

	t.Run("nontool_read_completion_audit_failure_fails_closed", func(t *testing.T) {
		f := promptFixture(t)
		f.gw.d.Audit = &failingAuditor{
			base:     f.audit,
			failKind: map[core.AuditKind]error{core.KindCallCompleted: errors.New("audit io err")},
		}
		sid := f.handshake(t, "tok", "c1")
		f.upstreamAnswers(`{"messages":[{"role":"user","content":{"type":"text","text":"SECRET-PROMPT-DATA"}}]}`)
		out := f.request("tok", sid, "prompts/get", `{"name":"ledger_summary","arguments":{"account":"Globex"}}`)
		if out.replyError() != jsonrpc.CodeRefused {
			t.Fatalf("expected -33003 refusal on non-tool completion audit failure, got %d (result=%s)", out.replyError(), resultOf(out))
		}
		if strings.Contains(string(out.msg.Encode()), "SECRET-PROMPT-DATA") {
			t.Fatalf("un-audited non-tool read data leaked: %s", out.msg.Encode())
		}
	})

	t.Run("nontool_upstream_error_is_audited", func(t *testing.T) {
		f := promptFixture(t)
		up := &capturingUpstream{session: "up-sess-1"}
		f.gw.d.Upstream = up

		up.respBody = jsontext.Value(`{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"acme","version":"1"}}`)
		sid := f.request("tok", "c1", "initialize", `{"protocolVersion":"2025-11-25","capabilities":{}}`).headers["Mcp-Session-Id"]

		up.resp = &jsonrpc.Message{
			Kind:  jsonrpc.KindError,
			Error: jsonrpc.NewError(jsonrpc.CodeInternalError, "prompt backend failed"),
		}
		out := f.request("tok", sid, "prompts/get", `{"name":"ledger_summary","arguments":{"account":"Globex"}}`)
		if out.replyError() != jsonrpc.CodeInternalError {
			t.Fatalf("expected upstream JSON-RPC error forwarded, got %d", out.replyError())
		}
		if out.msg.Error.Message != "upstream tool returned an error" || len(out.msg.Error.Data) != 0 {
			t.Fatalf("expected sanitized upstream error, got msg=%q data=%s", out.msg.Error.Message, string(out.msg.Error.Data))
		}
		completed := f.audit.kind(core.KindCallCompleted)
		if len(completed) != 1 {
			t.Fatalf("got %d call_completed records for non-tool upstream error, want 1", len(completed))
		}
		if completed[0].Outcome != core.OutcomeUpstreamError || !completed[0].UpstreamIsError {
			t.Fatalf("non-tool upstream error audit = %+v, want outcome=upstream_error upstream_is_error=true", completed[0])
		}
		if completed[0].At.IsZero() {
			t.Fatal("audit record timestamp missing")
		}
		_ = time.Second
	})
}

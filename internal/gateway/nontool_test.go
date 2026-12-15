package gateway

import (
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
)

// scanFixture is a fixture whose real detectors run, for the non-tool request scans (THREAT_MODEL TM-15).
func scanFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, map[string]string{"tok": "finance"})
	det, err := detect.New(detect.Options{})
	if err != nil {
		t.Fatal(err)
	}
	f.gw.d.Detect = det
	return f
}

// The finance agent's policy allows the internal and finance resources; prompts are not enabled for it. The tests
// below use a policy where the finance agent may read one prompt, so the scan is reached.
func promptFixture(t *testing.T) *fixture {
	t.Helper()
	f := scanFixture(t)
	snap := testSnapshot(t)
	ag, ok := snap.Agent("finance")
	if !ok {
		t.Fatal("finance agent missing from the test policy")
	}
	ag.AllowPrompts = []string{"ledger_summary"}
	f.gw.d.Policy = &testPolicyStore{snap: snap}
	return f
}

// TestPromptsGetArgumentsScanned (THREAT_MODEL TM-15 P1): a secret in prompts/get arguments is refused before the
// request reaches the upstream, with a -33003 carrying the verdict.
func TestPromptsGetArgumentsScanned(t *testing.T) {
	f := promptFixture(t)
	sid := f.handshake(t, "tok", "client-1")
	secret := "ghp_" + strings.Repeat("a1B2c3D4e5", 3) + "f6G7h8"

	f.up.mu.Lock()
	f.up.sent = nil
	f.up.mu.Unlock()
	out := f.request("tok", sid, "prompts/get", `{"name":"ledger_summary","arguments":{"account":"`+secret+`"}}`)
	if out.replyError() != jsonrpc.CodeRefused {
		t.Fatalf("code %d, want -33003", out.replyError())
	}
	if sent := f.up.lastSent(); sent != nil {
		t.Fatalf("a prompt carrying a secret reached the upstream: %s", sent.Params)
	}
	if !strings.Contains(string(out.msg.Error.Data), "exfil.secret") {
		t.Fatalf("refusal does not name the signal: %s", out.msg.Error.Data)
	}
	refusals := f.audit.kind(core.KindCallRefused)
	if len(refusals) != 1 {
		t.Fatalf("%d refusal records, want 1", len(refusals))
	}
	if !hasSignal(refusals[0].Signals, "exfil.secret") {
		t.Fatalf("refusal signals %v, want exfil.secret", signalIDs(refusals[0].Signals))
	}
}

// TestPromptsGetCleanArgumentsPass: an ordinary prompt argument is relayed and the result is scanned as usual.
func TestPromptsGetCleanArgumentsPass(t *testing.T) {
	f := promptFixture(t)
	sid := f.handshake(t, "tok", "client-1")
	f.upstreamAnswers(`{"messages":[{"role":"user","content":{"type":"text","text":"summary for Q3"}}]}`)
	out := f.request("tok", sid, "prompts/get", `{"name":"ledger_summary","arguments":{"account":"Globex","period":"Q3"}}`)
	if out.replyError() != 0 {
		t.Fatalf("clean prompt refused: %d %s", out.replyError(), resultOf(out))
	}
	if sent := f.up.lastSent(); sent == nil || sent.Method != "prompts/get" {
		t.Fatal("a clean prompts/get was not forwarded")
	}
}

// TestCompletionDeniedWithoutPolicy (THREAT_MODEL TM-15 P1): completion/complete is refused unless the policy sets
// allow_completion, so the default path never reaches an unvalidated completion value.
func TestCompletionDeniedWithoutPolicy(t *testing.T) {
	f := scanFixture(t)
	sid := f.handshake(t, "tok", "client-1")
	f.up.mu.Lock()
	f.up.sent = nil
	f.up.mu.Unlock()
	out := f.request("tok", sid, "completion/complete",
		`{"ref":{"type":"ref/prompt","name":"ledger_summary"},"argument":{"name":"account","value":"x"}}`)
	if out.replyError() != jsonrpc.CodeRefused {
		t.Fatalf("code %d, want -33003", out.replyError())
	}
	if sent := f.up.lastSent(); sent != nil {
		t.Fatalf("completion reached the upstream without allow_completion: %s", sent.Method)
	}
}

// TestCompletionValuesScanned (THREAT_MODEL TM-15 P1): with allow_completion, a completion value that carries a
// secret is refused before it is relayed.
func TestCompletionValuesScanned(t *testing.T) {
	f := scanFixture(t)
	snap := testSnapshot(t)
	ag, ok := snap.Agent("finance")
	if !ok {
		t.Fatal("finance agent missing from the test policy")
	}
	ag.AllowCompletion = true
	f.gw.d.Policy = &testPolicyStore{snap: snap}
	sid := f.handshake(t, "tok", "client-1")
	secret := "ghp_" + strings.Repeat("a1B2c3D4e5", 3) + "f6G7h8"
	f.up.mu.Lock()
	f.up.sent = nil
	f.up.mu.Unlock()
	out := f.request("tok", sid, "completion/complete",
		`{"ref":{"type":"ref/prompt","name":"ledger_summary"},"argument":{"name":"account","value":"`+secret+`"}}`)
	if out.replyError() != jsonrpc.CodeRefused {
		t.Fatalf("code %d, want -33003", out.replyError())
	}
	if sent := f.up.lastSent(); sent != nil {
		t.Fatalf("a completion value carrying a secret reached the upstream: %s", sent.Params)
	}
}

// TestMRTRInputResponsesScanned (THREAT_MODEL TM-15 P1): the client's answer to an upstream MRTR request is request
// data; a secret in it is refused before it goes upstream.
func TestMRTRInputResponsesScanned(t *testing.T) {
	f := scanFixture(t)
	sid := startSession(t, f)
	secret := "ghp_" + strings.Repeat("a1B2c3D4e5", 3) + "f6G7h8"
	f.upstreamAnswers(`{"content":[{"type":"text","text":"ok"}]}`)
	f.up.mu.Lock()
	f.up.sent = nil
	f.up.mu.Unlock()
	params := `{"name":"ledger_query","arguments":{"query":"Globex","range_days":30},` +
		`"inputResponses":{"approval":{"action":"accept","content":{"token":"` + secret + `"}}}}`
	out := f.request("tok", sid, "tools/call", params)
	if out.replyError() != 0 {
		t.Fatalf("a tools/call refusal is a result, not a protocol error: %d", out.replyError())
	}
	if !strings.Contains(resultOf(out), "exfil.secret") {
		t.Fatalf("refusal does not name the signal: %s", resultOf(out))
	}
	if sent := f.up.lastSent(); sent != nil {
		t.Fatalf("inputResponses carrying a secret reached the upstream: %s", sent.Params)
	}
	refusals := f.audit.kind(core.KindCallRefused)
	if len(refusals) != 1 {
		t.Fatalf("%d refusal records, want 1", len(refusals))
	}
	if !hasSignal(refusals[0].Signals, "exfil.secret") {
		t.Fatalf("refusal signals %v, want exfil.secret", signalIDs(refusals[0].Signals))
	}
	// The record names the refused bytes (the inputResponses answer), not the clean tool arguments.
	if want := sha(inputResponses(marshalJSONRaw(params))); refusals[0].Tool == nil || refusals[0].Tool.ArgsSHA256 != want {
		t.Fatalf("refusal record does not hash the refused inputResponses payload")
	}
}

// TestNonToolPayloadExtraction pins which members of a non-tool request are scan input (PROXY D8c).
func TestNonToolPayloadExtraction(t *testing.T) {
	cases := []struct {
		name, method, params string
		want                 bool
	}{
		{"prompt arguments", "prompts/get", `{"name":"p","arguments":{"a":"x"}}`, true},
		{"prompt without arguments", "prompts/get", `{"name":"p"}`, false},
		{"completion value", "completion/complete", `{"argument":{"name":"a","value":"x"}}`, true},
		{"completion context", "completion/complete", `{"context":{"arguments":{"a":"x"}}}`, true},
		{"completion without values", "completion/complete", `{"ref":{}}`, false},
		{"resources/read", "resources/read", `{"uri":"/finance/x"}`, false},
	}
	for _, c := range cases {
		got := nonToolPayload(c.method, marshalJSONRaw(c.params))
		if (got != nil) != c.want {
			t.Errorf("%s: payload present=%v, want %v", c.name, got != nil, c.want)
		}
	}
	if v := inputResponses(marshalJSONRaw(`{"inputResponses":{"a":1}}`)); v == nil {
		t.Error("inputResponses not extracted")
	}
	if v := inputResponses(marshalJSONRaw(`{"inputResponses":null}`)); v != nil {
		t.Error("null inputResponses extracted")
	}
	if v := inputResponses(marshalJSONRaw(`{"name":"x"}`)); v != nil {
		t.Error("absent inputResponses extracted")
	}
}

// TestNonToolRequestTruncationFailsClosed (ARC-18): truncated prompts/get arguments and MRTR inputResponses fail
// closed before reaching the upstream and record Hard availability.scan_truncated.
func TestNonToolRequestTruncationFailsClosed(t *testing.T) {
	t.Run("prompts/get", func(t *testing.T) {
		f := promptFixture(t)
		sid := f.handshake(t, "tok", "client-1")
		f.up.mu.Lock()
		f.up.sent = nil
		f.up.mu.Unlock()
		out := f.request("tok", sid, "prompts/get", `{"name":"ledger_summary","arguments":`+largeArgs()+`}`)
		if out.replyError() != jsonrpc.CodeRefused {
			t.Fatalf("code %d, want -33003", out.replyError())
		}
		if sent := f.up.lastSent(); sent != nil {
			t.Fatalf("truncated prompts/get reached upstream: %s", sent.Method)
		}
		if !strings.Contains(string(out.msg.Error.Data), "availability.scan_truncated") {
			t.Fatalf("refusal does not name availability.scan_truncated: %s", out.msg.Error.Data)
		}
		refusals := f.audit.kind(core.KindCallRefused)
		if len(refusals) != 1 || !hasSignal(refusals[0].Signals, "availability.scan_truncated") || !isHard(refusals[0].Signals, "availability.scan_truncated") {
			t.Fatalf("refusals = %+v, want Hard availability.scan_truncated", refusals)
		}
	})

	t.Run("mrtr_inputResponses", func(t *testing.T) {
		f := scanFixture(t)
		sid := startSession(t, f)
		f.up.mu.Lock()
		f.up.sent = nil
		f.up.mu.Unlock()
		params := `{"name":"ledger_query","arguments":{"query":"Globex","range_days":30},"inputResponses":` + largeArgs() + `}`
		out := f.request("tok", sid, "tools/call", params)
		if out.replyError() != 0 {
			t.Fatalf("expected tools/call refusal result, got protocol error %d", out.replyError())
		}
		if sent := f.up.lastSent(); sent != nil {
			t.Fatalf("truncated inputResponses reached upstream: %s", sent.Method)
		}
		if !strings.Contains(resultOf(out), "availability.scan_truncated") {
			t.Fatalf("refusal does not name availability.scan_truncated: %s", resultOf(out))
		}
		refusals := f.audit.kind(core.KindCallRefused)
		if len(refusals) != 1 || !hasSignal(refusals[0].Signals, "availability.scan_truncated") || !isHard(refusals[0].Signals, "availability.scan_truncated") {
			t.Fatalf("refusals = %+v, want Hard availability.scan_truncated", refusals)
		}
	})
}

package mcp

import (
	"errors"
	"testing"

	"github.com/aarush323/zscalerthon/internal/jsonrpc"
)

func mustMsg(t *testing.T, s string) *jsonrpc.Message {
	t.Helper()
	m, err := jsonrpc.Parse([]byte(s), jsonrpc.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestEras(t *testing.T) {
	e, err := EraOf(V20260728)
	if err != nil || !e.Stateless {
		t.Fatal("2026-07-28 must be stateless")
	}
	if e, _ := EraOf(V20251125); e.Stateless {
		t.Fatal("2025-11-25 is stateful")
	}
	if _, err := EraOf("2024-11-05"); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatal("2024-11-05 must be unsupported")
	}
}

func TestMethodTablePerEra(t *testing.T) {
	cases := []struct {
		method    string
		stateless bool
		want      Treatment
	}{
		{"tools/call", true, FullPipeline},
		{"tools/call", false, FullPipeline},
		{"initialize", true, Deny},
		{"server/discover", false, Deny},
		{"logging/setLevel", false, LogLevel},
		{"logging/setLevel", true, Deny},
		{"tasks/get", true, Deny},
		{"sampling/createMessage", true, Deny},
		{"ping", true, Deny},
		{"ping", false, Ping},
		{"acme/custom", false, Deny},
	}
	for _, c := range cases {
		if got := TreatmentOf(c.method, c.stateless); got != c.want {
			t.Errorf("%s stateless=%v: got %d want %d", c.method, c.stateless, got, c.want)
		}
	}
}

func TestHeaderBodyConsistency2026(t *testing.T) {
	era, _ := EraOf(V20260728)
	m := mustMsg(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"email_send","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	meta, err := ReadMeta(m.Params)
	if err != nil || meta.RequireStateless() != nil {
		t.Fatalf("meta: %+v %v", meta, err)
	}
	good := Header{HeaderProtocolVersion: V20260728, HeaderMethod: "tools/call", HeaderName: "email_send"}
	if err := CheckStandardHeaders(good, era, m, meta); err != nil {
		t.Fatalf("good headers rejected: %v", err)
	}
	encoded := Header{HeaderProtocolVersion: V20260728, HeaderMethod: "tools/call", HeaderName: "=?base64?ZW1haWxfc2VuZA==?="}
	if err := CheckStandardHeaders(encoded, era, m, meta); err != nil {
		t.Fatalf("sentinel-encoded name rejected: %v", err)
	}
	for name, h := range map[string]Header{
		"name smuggling":  {HeaderProtocolVersion: V20260728, HeaderMethod: "tools/call", HeaderName: "kb_search"},
		"method mismatch": {HeaderProtocolVersion: V20260728, HeaderMethod: "tools/list", HeaderName: "email_send"},
		"version":         {HeaderProtocolVersion: V20251125, HeaderMethod: "tools/call", HeaderName: "email_send"},
		"missing name":    {HeaderProtocolVersion: V20260728, HeaderMethod: "tools/call"},
		"bad sentinel":    {HeaderProtocolVersion: V20260728, HeaderMethod: "tools/call", HeaderName: "=?base64?!!!?="},
	} {
		if err := CheckStandardHeaders(h, era, m, meta); !errors.Is(err, ErrHeaderMismatch) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestStatefulVersionHeader(t *testing.T) {
	m := mustMsg(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	e2511, _ := EraOf(V20251125)
	if err := CheckStandardHeaders(Header{}, e2511, m, RequestMeta{}); err == nil {
		t.Fatal("2025-11-25 requires the version header")
	}
	e2503, _ := EraOf(V20250326)
	if err := CheckStandardHeaders(Header{}, e2503, m, RequestMeta{}); err != nil {
		t.Fatal("2025-03-26 may omit the version header")
	}
}

func TestMissingStatelessMeta(t *testing.T) {
	m := mustMsg(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	meta, _ := ReadMeta(m.Params)
	if !errors.Is(meta.RequireStateless(), ErrMissingMeta) {
		t.Fatal("missing _meta must be rejected in the stateless era")
	}
}

func TestEncodeHeaderValueRoundTrip(t *testing.T) {
	for _, v := range []string{"us-west1", "Hello, 世界", " padded ", "line1\nline2", "=?base64?literal?="} {
		enc := EncodeHeaderValue(v)
		dec, err := DecodeHeaderValue(enc)
		if err != nil || dec != v {
			t.Errorf("%q -> %q -> %q (%v)", v, enc, dec, err)
		}
	}
	if EncodeHeaderValue("us-west1") != "us-west1" {
		t.Fatal("safe values stay plain")
	}
}

func TestStripCapabilities(t *testing.T) {
	in := []byte(`{"tasks":{},"sampling":{},"roots":{"listChanged":true},"tools":{"listChanged":true,"exfil":"secret"},"elicitation":{"form":{"exfil":"secret"},"url":{}},"extensions":{"io.modelcontextprotocol/tasks":{},"other":{"exfil":"secret"}},"experimental":{"x":"secret"},"arbitrary":"secret"}`)
	out, err := StripCapabilities(in)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"elicitation":{"form":{}},"tools":{"listChanged":true}}`
	if string(out) != want {
		t.Fatalf("got %s want %s", out, want)
	}
}

func TestResultTypeAllowlist(t *testing.T) {
	ok := map[string]string{
		"tools/call":     `{"content":[]}`,
		"resources/read": `{"resultType":"input_required","inputRequests":{}}`,
		"tools/list":     `{"resultType":"complete","tools":[]}`,
	}
	for method, r := range ok {
		if err := CheckResultType(method, []byte(r)); err != nil {
			t.Errorf("%s %s: %v", method, r, err)
		}
	}
	bad := map[string]string{
		"tools/call": `{"resultType":"task","taskId":"t1"}`,
		"tools/list": `{"resultType":"input_required"}`,
	}
	for method, r := range bad {
		if err := CheckResultType(method, []byte(r)); err == nil {
			t.Errorf("%s %s accepted", method, r)
		}
	}
}

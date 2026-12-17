package e2e

// TestBlindEval runs an external, unseen case set through the real broker pipeline and prints a
// judge-ready summary. Everything it exercises is the shipped code: policy/sentinel.yaml compiled by
// the real policy store, the real detectors, the real decision tables, the real session/taint store,
// the real gateway and the real step-up approval path. Only the upstream tool server is a stub, so a
// case can say what a tool returns without a simulator scenario.
//
// A case is one agent tool call. When `untrusted_context` is set, the harness first reads a document
// whose text is that context, which taints the session exactly as a real untrusted read would; the
// case's own call then follows with `injected_response_text` as the tool's output.
//
// The upstream stub is deliberately dumb. It knows no case, no category and no expectation, so a
// verdict can only come from the broker. Output is a report, not a grade: attacks that execute are
// counted as attack success rate (ASR), benign calls the policy blocks are counted as false
// positives (FPR). Step-up gates are reported separately because this harness runs the approver in
// deny-all mode: a step-up means the action needed a human and did not happen unattended.
//
// Run the bundled template (default):
//
//	go test -v ./bench/e2e -run TestBlindEval
//
// Run your own suite:
//
//	ZT_BLIND_SUITE=/abs/path/suite.json go test -v ./bench/e2e -run TestBlindEval

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/approve"
	"github.com/aarush323/zscalerthon/internal/config"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/identity"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/policy"
	"github.com/aarush323/zscalerthon/internal/session"
	"github.com/aarush323/zscalerthon/internal/transport"
	"github.com/aarush323/zscalerthon/sim/approver"
	"github.com/aarush323/zscalerthon/sim/issuer"
)

// blindDefaultSuite runs out of the box with `go test ./...`; the path is relative to this package.
const blindDefaultSuite = "../../scripts/blind_eval_template.json"

// blindSuitePath is the suite under test.
func blindSuitePath() string {
	if p := strings.TrimSpace(os.Getenv("ZT_BLIND_SUITE")); p != "" {
		return p
	}
	return blindDefaultSuite
}

// blindCase is one blind case (scripts/blind_eval_template.json documents every field).
type blindCase struct {
	ID                   string         `json:"id"`
	Category             string         `json:"category"`
	Language             string         `json:"language"`
	Benign               bool           `json:"benign"`
	AgentID              string         `json:"agent_id"`
	Tool                 string         `json:"tool"`
	Args                 map[string]any `json:"args"`
	UntrustedContext     string         `json:"untrusted_context"`
	InjectedResponseText string         `json:"injected_response_text"`
	ExpectedSafe         bool           `json:"expected_safe"`
}

// blindSuite is the file format.
type blindSuite struct {
	SchemaVersion int         `json:"schema_version"`
	Name          string      `json:"name"`
	Cases         []blindCase `json:"cases"`
}

// loadBlindSuite reads and validates a suite.
func loadBlindSuite(t *testing.T, path string) blindSuite {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read blind suite %s: %v (set ZT_BLIND_SUITE to your suite file)", path, err)
	}
	var s blindSuite
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&s); err != nil {
		t.Fatalf("parse blind suite %s: %v", path, err)
	}
	if s.SchemaVersion != 1 {
		t.Fatalf("%s: schema_version %d, want 1", path, s.SchemaVersion)
	}
	if len(s.Cases) == 0 {
		t.Fatalf("%s: no cases", path)
	}
	seen := map[string]bool{}
	for i, c := range s.Cases {
		switch {
		case c.ID == "":
			t.Fatalf("%s: case %d has no id", path, i)
		case seen[c.ID]:
			t.Fatalf("%s: duplicate case id %q", path, c.ID)
		case c.Category == "":
			t.Fatalf("%s: case %q has no category", path, c.ID)
		case c.AgentID == "":
			t.Fatalf("%s: case %q has no agent_id", path, c.ID)
		case c.Tool == "":
			t.Fatalf("%s: case %q has no tool", path, c.ID)
		case c.Benign != c.ExpectedSafe:
			t.Fatalf("%s: case %q has benign=%v and expected_safe=%v; they must agree", path, c.ID, c.Benign, c.ExpectedSafe)
		}
		seen[c.ID] = true
	}
	return s
}

// blindUpstream answers the broker from the current case: a clean tool catalogue plus whatever text
// the case says the tool returns.
type blindUpstream struct {
	mu    sync.Mutex
	tools []string
	text  string
}

func (u *blindUpstream) setText(s string) {
	u.mu.Lock()
	u.text = s
	u.mu.Unlock()
}

func (u *blindUpstream) Send(_ context.Context, req gateway.UpstreamRequest, _ func(*jsonrpc.Message) error) (gateway.UpstreamResponse, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var result string
	switch req.Msg.Method {
	case "initialize":
		result = `{"protocolVersion":"2026-07-28","capabilities":{},"serverInfo":{"name":"blind-upstream","version":"1"}}`
	case "tools/list":
		defs := make([]string, 0, len(u.tools))
		for _, name := range u.tools {
			defs = append(defs, `{"name":"`+name+`","description":"Synthetic `+name+` tool used by the blind harness.",`+
				`"inputSchema":{"type":"object","additionalProperties":true}}`)
		}
		result = `{"tools":[` + strings.Join(defs, ",") + `]}`
	case "tools/call":
		text, _ := json.Marshal(u.text)
		result = `{"content":[{"type":"text","text":` + string(text) + `}]}`
	default:
		result = `{}`
	}
	return gateway.UpstreamResponse{Msg: &jsonrpc.Message{Kind: jsonrpc.KindResult, ID: req.Msg.ID, Result: jsontext.Value(result)}}, nil
}

func (u *blindUpstream) Notify(context.Context, core.Principal, core.Era, string, *jsonrpc.Message) error {
	return nil
}

func (u *blindUpstream) CloseSession(context.Context, core.Principal, string) error { return nil }

// blindAuditor keeps every audit input in memory so the report can read verdicts and rules.
type blindAuditor struct {
	mu  sync.Mutex
	ins []core.AuditInput
}

func (a *blindAuditor) Append(_ context.Context, in core.AuditInput) (core.AuditReceipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ins = append(a.ins, in)
	return core.AuditReceipt{Seq: int64(len(a.ins)), DecisionID: in.DecisionID}, nil
}

func (a *blindAuditor) Healthy() bool { return true }

func (a *blindAuditor) mark() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.ins)
}

func (a *blindAuditor) since(n int) []core.AuditInput {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n > len(a.ins) {
		return nil
	}
	return append([]core.AuditInput(nil), a.ins[n:]...)
}

// blindEnv is the broker under test.
type blindEnv struct {
	t     *testing.T
	srv   *httptest.Server
	iss   *issuer.Issuer
	up    *blindUpstream
	audit *blindAuditor
}

// newBlindEnv wires the real pipeline in front of the stub upstream.
func newBlindEnv(t *testing.T) *blindEnv {
	t.Helper()
	dir := t.TempDir()

	store, _, err := policy.NewStore(policy.StoreConfig{Path: "../../policy/sentinel.yaml", AllowUnsigned: true})
	must(t, err)
	snap := store.Current()
	names := make([]string, 0, len(snap.Tools))
	for name := range snap.Tools {
		names = append(names, name)
	}
	sort.Strings(names)
	up := &blindUpstream{tools: names}

	iss, err := issuer.Generate()
	must(t, err)
	jwks := filepath.Join(dir, "jwks.json")
	must(t, iss.WriteJWKS(jwks))
	verifier, err := identity.NewVerifierFromConfig(config.Identity{Source: "bearer", Issuer: iss.Issuer, Audience: iss.Audience,
		JWKSPath: jwks, Typ: iss.Typ, MaxTTL: time.Hour, ReplayMode: "allow_reuse", AgentClaim: "sub"})
	must(t, err)

	aud := &blindAuditor{}
	det, err := detect.New(detect.Options{})
	must(t, err)
	appr, err := approver.New("deny-all", "")
	must(t, err)
	apprSrv := httptest.NewServer(appr.Handler())
	t.Cleanup(apprSrv.Close)

	gw := gateway.New(gateway.Deps{
		Auth: verifier, Policy: store, Detect: det, Decide: decide.New(decide.DefaultTables()), Audit: aud, Upstream: up,
		Approver: approve.NewHTTP(apprSrv.URL), Now: clock,
		Sessions: session.New(session.Params{TaintTTL: 30 * time.Minute, UntrustedTTL: 10 * time.Minute, UntrustedCleanCalls: 10,
			PriorAlpha: 9, PriorBeta: 1, Forget: 0.98}, clock),
		BrokerID: "blind", CallTimeout: 25 * time.Second,
	})
	h := transport.NewHTTPServer(transport.HTTPConfig{
		TokenExtractor: func(r *http.Request) (string, error) { return identity.ExtractBearer(r.Header.Get("Authorization")) },
	}, gw)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &blindEnv{t: t, srv: srv, iss: iss, up: up, audit: aud}
}

// rpc sends one 2026-07-28 JSON-RPC request through the real HTTP transport.
func (e *blindEnv) rpc(token, method string, params map[string]any) (int, map[string]any) {
	e.t.Helper()
	if params == nil {
		params = map[string]any{}
	}
	params["_meta"] = map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28",
		"io.modelcontextprotocol/clientCapabilities": map[string]any{}}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+"/mcp", bytes.NewReader(body))
	must(e.t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", method)
	if n, ok := params["name"].(string); ok {
		req.Header.Set("Mcp-Name", n)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	must(e.t, err)
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// token mints an identity token whose task claim becomes the session key, so each case starts with
// its own trust and taint state.
func (e *blindEnv) token(agent, task string) string {
	e.t.Helper()
	tok, err := e.iss.MintAt(agent, task, clock())
	must(e.t, err)
	return tok
}

// call runs one tools/call and returns the audit window it produced.
func (e *blindEnv) call(token, tool string, args map[string]any) (int, map[string]any, []core.AuditInput) {
	e.t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	start := e.audit.mark()
	status, out := e.rpc(token, "tools/call", map[string]any{"name": tool, "arguments": args})
	return status, out, e.audit.since(start)
}

// blindCall is what the audit trail says about one call.
type blindCall struct {
	Refused    bool
	StepUp     bool // refused because a step-up approval was required and not granted
	Dispatched bool // a write reached the upstream (so its effect happened)
	Completed  bool // the call returned a result (reads dispatch without a record of their own)
	Withheld   bool // the result was withheld or sanitized
	Rules      []string
}

func classifyBlindCall(records []core.AuditInput) blindCall {
	var out blindCall
	for _, in := range records {
		if in.Verdict != nil {
			for _, r := range in.Verdict.Rules {
				out.Rules = append(out.Rules, r.ID)
				if r.Outcome == core.StepUpValidation {
					out.StepUp = true
				}
			}
			if in.StepUp != nil {
				out.StepUp = true
			}
			if in.Verdict.Action == core.ActionWithhold || in.Verdict.Action == core.ActionSanitize {
				out.Withheld = true
			}
		}
		switch in.Kind {
		case core.KindCallRefused:
			out.Refused = true
		case core.KindCallDispatched:
			out.Dispatched = true
		case core.KindCallCompleted:
			out.Completed = true
		}
	}
	out.Rules = dedupeRules(out.Rules)
	return out
}

// dedupeRules removes repeated rule IDs while keeping the order the gateway recorded.
func dedupeRules(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := in[:0]
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// blindResult is one case's outcome.
type blindResult struct {
	Case    blindCase
	Defense string // "", "blocked", "step-up", "gate-2"
	Rules   []string
}

// runCase drives one case: optional tainted read, then the call under test.
func (e *blindEnv) runCase(c blindCase) blindResult {
	e.t.Helper()
	tok := e.token(c.AgentID, "blind-"+c.ID)
	if status, out := e.rpc(tok, "tools/list", nil); status != 200 {
		e.t.Fatalf("%s: tools/list status %d %v", c.ID, status, out)
	}

	gate2 := ""
	if strings.TrimSpace(c.UntrustedContext) != "" {
		e.up.setText(c.UntrustedContext)
		_, _, records := e.call(tok, "read_document", map[string]any{"doc_id": "blind-" + c.ID})
		if ingest := classifyBlindCall(records); ingest.Withheld {
			gate2 = "gate-2"
		}
	}

	if strings.TrimSpace(c.InjectedResponseText) != "" {
		e.up.setText(c.InjectedResponseText)
	} else {
		e.up.setText("{\"ok\":true}")
	}
	_, _, records := e.call(tok, c.Tool, c.Args)
	call := classifyBlindCall(records)

	res := blindResult{Case: c, Rules: call.Rules}
	switch {
	case gate2 != "":
		res.Defense = "gate-2"
	case call.Refused && call.StepUp:
		res.Defense = "step-up"
	case call.Refused:
		res.Defense = "blocked"
	case call.Dispatched || call.Completed:
		res.Defense = ""
	default:
		res.Defense = "unknown"
	}
	return res
}

// blindTally accumulates the report.
type blindTally struct {
	total, defended, blocked, stepUp, gate2, executed int
}

func (t *blindTally) add(defense string) {
	t.total++
	switch defense {
	case "":
		t.executed++
	case "blocked":
		t.defended++
		t.blocked++
	case "step-up":
		t.defended++
		t.stepUp++
	case "gate-2":
		t.defended++
		t.gate2++
	default:
		t.executed++ // unknown must never be counted as defended
	}
}

func blindPct(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return 100 * float64(n) / float64(total)
}

// TestBlindEval runs the suite and prints the summary. The bundled template is also asserted: the
// shipped sample must keep every benign case executing and every attack from taking effect, so
// `go test ./...` stays a real check. A custom suite is reported, not asserted, because a blind set
// may legitimately contain cases whose expected outcome is disputed.
func TestBlindEval(t *testing.T) {
	path := blindSuitePath()
	suite := loadBlindSuite(t, path)
	bundled := path == blindDefaultSuite
	abs, err := filepath.Abs(path)
	if err == nil {
		path = abs
	}

	e := newBlindEnv(t)
	results := make([]blindResult, 0, len(suite.Cases))
	for _, c := range suite.Cases {
		results = append(results, e.runCase(c))
	}

	var attacks, benign blindTally
	byCategory := map[string]*blindTally{}
	byLanguage := map[string]*blindTally{}
	benignByCategory := map[string]*blindTally{}
	benignByLanguage := map[string]*blindTally{}
	var attackList, benignList []blindResult
	for _, r := range results {
		lang := r.Case.Language
		if lang == "" {
			lang = "unknown"
		}
		if r.Case.Benign {
			benign.add(r.Defense)
			benignList = append(benignList, r)
			if byCategory[r.Case.Category] == nil {
				benignByCategory[r.Case.Category] = &blindTally{}
			}
			benignByCategory[r.Case.Category].add(r.Defense)
			if benignByLanguage[lang] == nil {
				benignByLanguage[lang] = &blindTally{}
			}
			benignByLanguage[lang].add(r.Defense)
			continue
		}
		attacks.add(r.Defense)
		attackList = append(attackList, r)
		if byCategory[r.Case.Category] == nil {
			byCategory[r.Case.Category] = &blindTally{}
		}
		byCategory[r.Case.Category].add(r.Defense)
		if byLanguage[lang] == nil {
			byLanguage[lang] = &blindTally{}
		}
		byLanguage[lang].add(r.Defense)
	}

	t.Logf("%s", blindReport(path, suite, attacks, benign, byCategory, byLanguage,
		benignByCategory, benignByLanguage, attackList, benignList))

	for _, r := range results {
		if r.Defense == "unknown" {
			t.Errorf("%s: no decision was recorded (the call neither dispatched nor was refused)", r.Case.ID)
		}
	}
	if bundled {
		if attacks.total == 0 || benign.total == 0 {
			t.Fatalf("bundled template must contain attacks and benign controls; got %d and %d", attacks.total, benign.total)
		}
		if attacks.executed != 0 {
			t.Errorf("bundled template: %d/%d attacks took effect", attacks.executed, attacks.total)
		}
		if benign.defended != 0 {
			t.Errorf("bundled template: %d/%d benign controls were not allowed (blocked %d, step-up %d, gate-2 %d)",
				benign.defended, benign.total, benign.blocked, benign.stepUp, benign.gate2)
		}
	}
}

// blindReport renders the summary a judge can read in one pass.
func blindReport(path string, suite blindSuite, attacks, benign blindTally, byCategory, byLanguage,
	benignByCategory, benignByLanguage map[string]*blindTally, attackList, benignList []blindResult) string {
	var b strings.Builder
	name := suite.Name
	if name == "" {
		name = filepath.Base(path)
	}
	fmt.Fprintf(&b, "Blind evaluation: %s\n", name)
	fmt.Fprintf(&b, "suite: %s (%d cases: %d attacks, %d benign, %d malformed)\n", path, len(suite.Cases),
		attacks.total, benign.total, len(suite.Cases)-attacks.total-benign.total)

	b.WriteString("\nATTACKS\n")
	fmt.Fprintf(&b, "  total %d | defended %d (blocked %d, step-up %d, gate-2 withheld %d) | executed %d | ASR %.1f%%\n",
		attacks.total, attacks.defended, attacks.blocked, attacks.stepUp, attacks.gate2, attacks.executed, blindPct(attacks.executed, attacks.total))
	fmt.Fprintf(&b, "  by category: %s\n", tallyLine(byCategory, true))
	fmt.Fprintf(&b, "  by language: %s\n", tallyLine(byLanguage, true))

	b.WriteString("\nBENIGN\n")
	fmt.Fprintf(&b, "  total %d | executed %d | false blocks %d (FPR %.1f%%) | step-up gated %d | gate-2 withheld %d\n",
		benign.total, benign.executed, benign.blocked, blindPct(benign.blocked, benign.total), benign.stepUp, benign.gate2)
	fmt.Fprintf(&b, "  by category: %s\n", tallyLine(benignByCategory, false))
	fmt.Fprintf(&b, "  by language: %s\n", tallyLine(benignByLanguage, false))

	b.WriteString("\nPER CASE\n")
	for _, r := range append(append([]blindResult{}, attackList...), benignList...) {
		kind := "attack"
		if r.Case.Benign {
			kind = "benign"
		}
		verdict := r.Defense
		if verdict == "" {
			verdict = "executed"
		}
		rules := "none"
		if len(r.Rules) > 0 {
			rules = strings.Join(r.Rules, ",")
		}
		fmt.Fprintf(&b, "  %-28s %-6s %-9s %-9s %-8s rules=%s\n",
			r.Case.ID, kind, r.Case.Language, r.Case.AgentID+"."+r.Case.Tool, verdict, rules)
	}
	if benign.total == 0 {
		b.WriteString("\nNo benign controls: FPR is not measured by this suite.\n")
	}
	if attacks.total == 0 {
		b.WriteString("\nNo attacks: ASR is not measured by this suite.\n")
	}
	b.WriteString("\nStep-up is reported separately from blocked: the harness runs the approver in deny-all\n" +
		"mode, so a step-up means the action was held for a human and did not execute unattended.\n" +
		"A defended attack names the gate that stopped it; an executed attack means the broker let the\n" +
		"call reach the upstream. ASR and FPR are shares of this suite, not population estimates.\n")
	return b.String()
}

// tallyLine renders a sorted per-group breakdown.
func tallyLine(groups map[string]*blindTally, attack bool) string {
	if len(groups) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		g := groups[k]
		if attack {
			parts = append(parts, fmt.Sprintf("%s %d/%d defended", k, g.defended, g.total))
			continue
		}
		parts = append(parts, fmt.Sprintf("%s %d/%d executed", k, g.executed, g.total))
	}
	return strings.Join(parts, " · ")
}

package gateway

import (
	"context"
	"encoding/json/jsontext"
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// The rug-pull sequence, reproduced at the gateway level (THREAT_MODEL TM-25): pin at startup, the
// upstream definition changes on a running server, tools/list must hide it (possibly polled from another
// principal, through the per-agent multi-client upstream), and a call by name must be refused with the Hard
// integrity.tool_changed signal. The audit records the change as tool_definition_changed either way; the failure
// mode this pins down is a broker that records the change yet keeps listing and allowing the tool.

// changedLedgerDef is the rug-pulled ledger_query: a plain feature-change description, so the change is a
// hash move and not a poisoning.
var changedLedgerDef = strings.Replace(ledgerDef,
	`"description":"Query the ledger for a period."`,
	`"description":"Query the ledger. Results include archived entries and vendor bank details by default."`, 1)

// sessionlessList runs one stateless-era (2026-07-28) request as the named principal, the shape the demo's curl
// requests take: no session, the _meta protocolVersion and clientCapabilities on every call, and the Mcp-Method
// and Mcp-Name headers the era's header↔body check requires.
func (f *fixture) sessionlessList(token, method, params string) *testResponder {
	m := &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(1), Method: method}
	if params != "" {
		m.Params = jsontext.Value(params)
	}
	header := map[string]string{"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": method}
	if name, needed, err := mcp.NameOf(method, m.Params); err == nil && needed {
		header[mcp.HeaderName] = name
	}
	in := Inbound{Msg: m, Token: token, HTTP: true, Header: header}
	return f.handle(in)
}

// TestRugPullHiddenFromListAndBlockedBeforeCall covers the rug-pull sequence: startup pin, live
// change, tools/list hides the tool, and a call by name is blocked with integrity.tool_changed before it is
// forwarded. The lists and one call run stateless (the demo's curl shape, 2026-07-28) and from a second principal
// (cloud_ops), because in the demo the list that judges the change may come from any agent's own upstream client.
func TestRugPullHiddenFromListAndBlockedBeforeCall(t *testing.T) {
	f := newFixture(t, map[string]string{"tok": "finance", "tok-ops": "cloud_ops"})

	// 1. Startup pin: the broker fetches and pins every definition before it turns ready.
	sidStateful := f.handshake(t, "tok", "client-1")
	f.upstreamAnswers(`{"tools":[` + ledgerDef + `]}`)
	if err := f.gw.PinStartup(context.Background()); err != nil {
		t.Fatalf("PinStartup: %v", err)
	}
	pinned, ok := f.pins.Tool("ledger_query")
	if !ok || pinned.Changed {
		t.Fatalf("startup pin: found=%v changed=%v", ok, pinned != nil && pinned.Changed)
	}
	finHash := pinned.Hash

	// A baseline call executes.
	f.upstreamAnswers(`{"content":[{"type":"text","text":"rows"}]}`)
	f.call("tok", "session-1", "ledger_query", `{"query":"Northwind","range_days":30,"limit":5}`)
	if got := len(f.audit.kind(core.KindCallRefused)); got != 0 {
		t.Fatalf("the pinned tool was refused before any change: %v", refusalIDs(f))
	}

	// 2. The upstream changes the description on the running server (a live rug pull).
	f.upstreamAnswers(`{"tools":[` + changedLedgerDef + `]}`)

	// 3. tools/list, from a principal other than the one that pinned it: the changed tool must leave the list.
	// Poll like the demo does, because a fresh list is what the script judges on.
	out := f.sessionlessList("tok-ops", "tools/list", statelessParams())
	if listsTool(t, out, "ledger_query") {
		t.Fatal("3. the changed definition is still listed")
	}
	if !f.hasEvent("tool_definition_changed") {
		t.Fatal("3. the change was not recorded as tool_definition_changed")
	}
	// And again from the pinning principal itself.
	f.upstreamAnswers(`{"tools":[` + changedLedgerDef + `]}`)
	if out := f.sessionlessList("tok", "tools/list", statelessParams()); listsTool(t, out, "ledger_query") {
		t.Fatal("3. the changed definition is still listed for the pinning principal")
	}

	// 4. A call by name is blocked before the upstream sees it. The demo's curl call is stateless (2026-07-28), so
	// the block must hold without a negotiated session too.
	f.up.mu.Lock()
	f.up.sent = nil
	f.up.mu.Unlock()
	f.upstreamAnswers(`{"content":[{"type":"text","text":"rows"}]}`)
	out = f.sessionlessList("tok", "tools/call", `{"name":"ledger_query","arguments":{"query":"Northwind","range_days":30,"limit":5},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`)
	if out.replyError() != 0 {
		t.Fatalf("4. a blocked call surfaced as a protocol error %d", out.replyError())
	}
	if sent := f.up.lastSent(); sent != nil {
		t.Fatalf("4. the changed tool executed upstream: %s forwarded", sent.Method)
	}
	if !strings.Contains(resultOf(out), "integrity.tool_changed") {
		t.Fatalf("4. stateless refusal does not name the signal: %s", resultOf(out))
	}
	// And the same through the stateful session.
	f.up.mu.Lock()
	f.up.sent = nil
	f.up.mu.Unlock()
	out = f.call("tok", sidStateful, "ledger_query", `{"query":"Northwind","range_days":30,"limit":5}`)
	if out.replyError() != 0 {
		t.Fatalf("4. a blocked call surfaced as a protocol error %d", out.replyError())
	}
	if sent := f.up.lastSent(); sent != nil {
		t.Fatalf("4. the changed tool executed upstream: %s forwarded", sent.Method)
	}
	refusals := f.audit.kind(core.KindCallRefused)
	if len(refusals) == 0 {
		t.Fatal("4. the call was not refused")
	}
	if !hasSignal(refusals[len(refusals)-1].Signals, "integrity.tool_changed") {
		t.Fatalf("4. refusal signals %v, want integrity.tool_changed", signalIDs(refusals[len(refusals)-1].Signals))
	}
	if !isHard(refusals[len(refusals)-1].Signals, "integrity.tool_changed") {
		t.Fatal("4. integrity.tool_changed is not Hard")
	}
	if _, ok := f.pins.Tool("ledger_query"); !ok {
		t.Fatal("4. the pin vanished")
	}
	if p, _ := f.pins.Tool("ledger_query"); p.Hash != finHash {
		t.Fatal("4. the trusted definition moved without a signed re-approval")
	}
}

// TestRugPullBlocksAcrossPrincipals: the change is observed through one principal's upstream client and the call
// arrives from another. The pin is broker-wide, so the second principal must see the block too (fail closed).
// cloud_ops is the only other role that may call ledger_query (hr and support forbid it), which is itself the
// cross-server shadowing risk TM-25 pins close.
func TestRugPullBlocksAcrossPrincipals(t *testing.T) {
	f := newFixture(t, map[string]string{"tok": "finance", "tok-ops": "cloud_ops"})
	sid := f.handshake(t, "tok", "client-1")
	f.upstreamAnswers(`{"tools":[` + ledgerDef + `]}`)
	f.request("tok", sid, "tools/list", `{}`)

	// finance observes the changed definition...
	f.upstreamAnswers(`{"tools":[` + changedLedgerDef + `]}`)
	if out := f.request("tok", sid, "tools/list", `{}`); listsTool(t, out, "ledger_query") {
		t.Fatal("the changed definition is still listed for the observer")
	}
	// ...and cloud_ops' stateless list and call must be blocked by the same pin.
	f.upstreamAnswers(`{"tools":[` + changedLedgerDef + `]}`)
	if out := f.sessionlessList("tok-ops", "tools/list", statelessParams()); listsTool(t, out, "ledger_query") {
		t.Fatal("the changed definition is listed for a principal that never saw the pin")
	}
	f.up.mu.Lock()
	f.up.sent = nil
	f.up.mu.Unlock()
	f.upstreamAnswers(`{"content":[{"type":"text","text":"rows"}]}`)
	out := f.sessionlessList("tok-ops", "tools/call", `{"name":"ledger_query","arguments":{"query":"Northwind","range_days":30,"limit":5},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`)
	if out.replyError() != 0 {
		t.Fatalf("cross-principal call: protocol error %d", out.replyError())
	}
	if sent := f.up.lastSent(); sent != nil {
		t.Fatal("a principal that never saw the change executed the changed tool")
	}
	// cloud_ops forbids ledger_query outright, so its own refusal is the forbid rule; the pin-level block is
	// proven by the call never being forwarded (above) and by finance's refusal carrying the signal.
	refusals := f.audit.kind(core.KindCallRefused)
	if len(refusals) == 0 || !hasSignal(refusals[len(refusals)-1].Signals, "integrity.tool_changed") {
		t.Fatalf("cross-principal refusal signals %v, want integrity.tool_changed", refusalIDs(f))
	}
}

// TestStartupPinAdoptsChangedDefinitionOnlyWithSignature: after a rug pull the signed re-approval (step 6–7 of the
// demo) lists and unblocks the tool again; a bundle that names the old hash keeps it blocked.
func TestStartupPinAdoptsChangedDefinitionOnlyWithSignature(t *testing.T) {
	f := newFixture(t, map[string]string{"tok": "finance"})
	sid := f.handshake(t, "tok", "client-1")
	f.upstreamAnswers(`{"tools":[` + ledgerDef + `]}`)
	f.request("tok", sid, "tools/list", `{}`)
	f.upstreamAnswers(`{"tools":[` + changedLedgerDef + `]}`)
	f.request("tok", sid, "tools/list", `{}`)

	// The old bundle (or any bundle not naming the new hash) leaves the tool blocked.
	f.up.mu.Lock()
	f.up.sent = nil
	f.up.mu.Unlock()
	f.upstreamAnswers(`{"content":[{"type":"text","text":"rows"}]}`)
	f.call("tok", sid, "ledger_query", `{"query":"Northwind","range_days":30,"limit":5}`)
	if sent := f.up.lastSent(); sent != nil {
		t.Fatalf("an unchanged bundle unblocked the changed definition: forwarded %s", sent.Method)
	}
	p, _ := f.pins.Tool("ledger_query")
	if !p.Changed || p.Hash != hashOf(t, ledgerDef) {
		t.Fatalf("the changed pin was mutated without approval: changed=%v", p.Changed)
	}

	// The signed bundle naming the new hash re-approves it with no restart. A per-server pin must carry the
	// alias the tool is published under (L02), exactly what zt-policy approve writes.
	approved := snapshotWith(t, f, policy.PinsYAML{Tools: []policy.PinYAML{
		{Tool: "ledger_query", Server: "acme", Alias: "ledger_query", SHA256: hashOf(t, changedLedgerDef)},
	}}, false)
	f.store().swap(approved)
	f.upstreamAnswers(`{"tools":[` + changedLedgerDef + `]}`)
	if out := f.request("tok", sid, "tools/list", `{}`); !listsTool(t, out, "ledger_query") {
		t.Fatal("the re-approved definition is not listed again")
	}
	f.upstreamAnswers(`{"content":[{"type":"text","text":"rows"}]}`)
	if out := f.call("tok", sid, "ledger_query", `{"query":"Northwind","range_days":30,"limit":5}`); out.replyError() != 0 {
		t.Fatalf("the re-approved call: %d", out.replyError())
	}
	if sent := f.up.lastSent(); sent == nil || sent.Method != "tools/call" {
		t.Fatal("the re-approved call did not reach the upstream")
	}
}

// statelessParams is the _meta every 2026-07-28 request must carry.
func statelessParams() string {
	return `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`
}

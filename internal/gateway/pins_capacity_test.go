package gateway

import (
	"encoding/json/jsontext"
	"fmt"
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/policy"
)

const strictLedgerDef = `{"name":"ledger_query","description":"Query the ledger for a period.",` +
	`"inputSchema":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"],"additionalProperties":false}}`

// TestPinCapacityApprovedToolFailsClosedAndNeverBypassesSchema verifies that hitting either the entry-count cap
// or the definition-bytes cap fails closed even for signed/approved tools, never inserts a usable entry with
// Def == nil, never adopts an over-cap or empty-def repin, and never bypasses inputSchema validation.
func TestPinCapacityApprovedToolFailsClosedAndNeverBypassesSchema(t *testing.T) {
	t.Run("entry_count_cap", func(t *testing.T) {
		f := newFixture(t, map[string]string{"tok": "finance"})
		sid := f.handshake(t, "tok", "client-1")

		approved := snapshotWith(t, f, policy.PinsYAML{Tools: []policy.PinYAML{
			{Tool: "ledger_query", SHA256: hashOf(t, strictLedgerDef)},
		}}, true)
		f.store().swap(approved)

		// Fill pin registry to maxPinEntries directly under lock.
		f.pins.mu.Lock()
		for i := 0; i < maxPinEntries; i++ {
			name := fmt.Sprintf("filler_%d", i)
			def := jsontext.Value(`{"name":"` + name + `"}`)
			f.pins.entries[name] = []*PinnedTool{{Name: name, Server: "acme", Alias: name, Def: def, Hash: "h", candidateHash: "h"}}
			f.pins.count++
			f.pins.defBytes += len(def)
		}
		countBefore := f.pins.count
		bytesBefore := f.pins.defBytes
		f.pins.mu.Unlock()

		// Observing a signed/approved tool at capacity must fail closed without mutating p.entries.
		snap, ev := f.pins.ObserveDetailed("acme", "ledger_query", "", jsontext.Value(strictLedgerDef), false, false, false, nil, approved)
		if ev != pinStable {
			t.Fatalf("event = %v, want pinStable", ev)
		}
		if !snap.ScanIncomplete {
			t.Fatal("over-capacity snapshot must have ScanIncomplete=true")
		}
		if snap.Usable(approved) {
			t.Fatal("over-capacity approved tool must not be usable")
		}
		if _, ok := f.pins.Tool("ledger_query"); ok {
			t.Fatal("over-capacity observation mutated p.entries")
		}
		f.pins.mu.RLock()
		gotCount, gotBytes := f.pins.count, f.pins.defBytes
		f.pins.mu.RUnlock()
		if gotCount != countBefore || gotBytes != bytesBefore {
			t.Fatalf("registry accounting mutated at capacity: count %d->%d bytes %d->%d", countBefore, gotCount, bytesBefore, gotBytes)
		}

		// A direct tools/call with schema-violating arguments must fail closed and never reach upstream.
		f.up.mu.Lock()
		f.up.sent = nil
		f.up.mu.Unlock()
		f.upstreamAnswers(`{"content":[{"type":"text","text":"ok"}]}`)
		out := f.call("tok", sid, "ledger_query", `{"undeclared":123}`)
		if out.replyError() != 0 {
			t.Fatalf("expected tools/call refusal result, got protocol error %d", out.replyError())
		}
		if sent := f.up.lastSent(); sent != nil {
			t.Fatalf("over-capacity tools/call reached upstream: %s", sent.Method)
		}
		refusals := f.audit.kind(core.KindCallRefused)
		if len(refusals) != 1 || !hasSignal(refusals[0].Signals, "integrity.pin_missing") || !isHard(refusals[0].Signals, "integrity.pin_missing") {
			t.Fatalf("refusal signals = %v, want Hard integrity.pin_missing", refusalIDs(f))
		}
	})

	t.Run("def_bytes_cap", func(t *testing.T) {
		f := newFixture(t, map[string]string{"tok": "finance"})
		sid := f.handshake(t, "tok", "client-1")

		approved := snapshotWith(t, f, policy.PinsYAML{Tools: []policy.PinYAML{
			{Tool: "ledger_query", SHA256: hashOf(t, strictLedgerDef)},
		}}, true)
		f.store().swap(approved)

		// Fill defBytes to just under maxPinDefBytes so strictLedgerDef overflows the byte cap.
		f.pins.mu.Lock()
		pad := maxPinDefBytes - len(strictLedgerDef) + 1
		f.pins.entries["filler"] = []*PinnedTool{{Name: "filler", Server: "acme", Alias: "filler", Def: jsontext.Value(`{"name":"filler"}`), Hash: "h", candidateHash: "h"}}
		f.pins.count = 1
		f.pins.defBytes = pad
		f.pins.mu.Unlock()

		snap, _ := f.pins.ObserveDetailed("acme", "ledger_query", "", jsontext.Value(strictLedgerDef), false, false, false, nil, approved)
		if !snap.ScanIncomplete || snap.Usable(approved) {
			t.Fatalf("over-byte-cap approved tool must fail closed: ScanIncomplete=%v Usable=%v", snap.ScanIncomplete, snap.Usable(approved))
		}
		if _, ok := f.pins.Tool("ledger_query"); ok {
			t.Fatal("over-byte-cap observation mutated p.entries")
		}

		f.up.mu.Lock()
		f.up.sent = nil
		f.up.mu.Unlock()
		f.upstreamAnswers(`{"content":[{"type":"text","text":"ok"}]}`)
		f.call("tok", sid, "ledger_query", `{"undeclared":123}`)
		if sent := f.up.lastSent(); sent != nil {
			t.Fatalf("over-byte-cap tools/call reached upstream: %s", sent.Method)
		}
		if refusals := f.audit.kind(core.KindCallRefused); len(refusals) != 1 || !hasSignal(refusals[0].Signals, "integrity.pin_missing") {
			t.Fatalf("refusal signals = %v, want integrity.pin_missing", refusalIDs(f))
		}
	})

	t.Run("repin_over_def_bytes_cap_and_poisoned", func(t *testing.T) {
		f := newFixture(t, map[string]string{"tok": "finance"})
		sid := f.handshake(t, "tok", "client-1")

		// Pin initial benign definition.
		p0, _ := f.pins.ObserveDetailed("acme", "ledger_query", "", jsontext.Value(strictLedgerDef), false, false, false, nil, nil)
		origHash := p0.Hash

		// Prepare a larger new definition that is explicitly approved by signed policy.
		biggerDef := `{"name":"ledger_query","description":"` + strings.Repeat("a", 512) + `",` +
			`"inputSchema":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"],"additionalProperties":false}}`
		approvedBigger := snapshotWith(t, f, policy.PinsYAML{Tools: []policy.PinYAML{
			{Tool: "ledger_query", SHA256: hashOf(t, biggerDef)},
		}}, true)
		f.store().swap(approvedBigger)

		// Push defBytes close enough to maxPinDefBytes that adopting biggerDef would overflow.
		f.pins.mu.Lock()
		f.pins.defBytes = maxPinDefBytes - 10
		f.pins.mu.Unlock()

		p1, ev := f.pins.ObserveDetailed("acme", "ledger_query", "", jsontext.Value(biggerDef), false, false, false, nil, approvedBigger)
		if ev == pinRepinned {
			t.Fatal("over-byte-cap repin must not be adopted")
		}
		if p1.Hash != origHash {
			t.Fatalf("pin hash changed from %s to %s despite over-cap repin", origHash, p1.Hash)
		}
		if !p1.ScanIncomplete || p1.Usable(approvedBigger) {
			t.Fatalf("over-byte-cap repin must fail closed: ScanIncomplete=%v Usable=%v", p1.ScanIncomplete, p1.Usable(approvedBigger))
		}
		f.pins.mu.RLock()
		curDefBytes := f.pins.defBytes
		f.pins.mu.RUnlock()
		if curDefBytes > maxPinDefBytes {
			t.Fatalf("defBytes %d exceeded maxPinDefBytes %d", curDefBytes, maxPinDefBytes)
		}

		// Calling tools/call must fail closed and never reach upstream.
		f.up.mu.Lock()
		f.up.sent = nil
		f.up.mu.Unlock()
		f.upstreamAnswers(`{"content":[{"type":"text","text":"ok"}]}`)
		f.call("tok", sid, "ledger_query", `{"undeclared":123}`)
		if sent := f.up.lastSent(); sent != nil {
			t.Fatalf("call after over-cap repin reached upstream: %s", sent.Method)
		}

		// Also verify repinning a poisoned definition (retainedDef == nil while len(def) > 0) is never adopted.
		f.pins.mu.Lock()
		f.pins.defBytes = len(strictLedgerDef)
		f.pins.mu.Unlock()
		p2, ev2 := f.pins.ObserveDetailed("acme", "ledger_query", "", jsontext.Value(biggerDef), true, false, false, nil, approvedBigger)
		if ev2 == pinRepinned {
			t.Fatal("poisoned repin with empty retainedDef must not be adopted")
		}
		if p2.Hash != origHash || !p2.Poisoned || p2.Usable(approvedBigger) {
			t.Fatalf("poisoned repin state wrong: hash=%s poisoned=%v usable=%v", p2.Hash, p2.Poisoned, p2.Usable(approvedBigger))
		}
	})

	t.Run("empty_def_pin_fails_closed", func(t *testing.T) {
		f := newFixture(t, map[string]string{"tok": "finance"})
		sid := f.handshake(t, "tok", "client-1")

		h := hashOf(t, strictLedgerDef)
		approved := snapshotWith(t, f, policy.PinsYAML{Tools: []policy.PinYAML{
			{Tool: "ledger_query", SHA256: h},
		}}, true)
		f.store().swap(approved)

		// Inject a synthetic pin with Def == nil and matching approved Hash.
		f.pins.mu.Lock()
		f.pins.entries["ledger_query"] = []*PinnedTool{{
			Name:          "ledger_query",
			Server:        "acme",
			Alias:         "ledger_query",
			Def:           nil,
			Hash:          h,
			candidateHash: h,
		}}
		f.pins.count = 1
		f.pins.mu.Unlock()

		pin, ok := f.pins.Tool("ledger_query")
		if !ok {
			t.Fatal("synthetic pin missing")
		}
		if pin.Usable(approved) {
			t.Fatal("pin with empty Def must not be usable")
		}
		if id, _ := pin.signal(approved); id != "integrity.pin_missing" {
			t.Fatalf("signal = %q, want integrity.pin_missing", id)
		}

		f.up.mu.Lock()
		f.up.sent = nil
		f.up.mu.Unlock()
		f.upstreamAnswers(`{"content":[{"type":"text","text":"ok"}]}`)
		f.call("tok", sid, "ledger_query", `{"undeclared":123}`)
		if sent := f.up.lastSent(); sent != nil {
			t.Fatalf("call against empty-Def pin reached upstream: %s", sent.Method)
		}
		refusals := f.audit.kind(core.KindCallRefused)
		if len(refusals) != 1 || !hasSignal(refusals[0].Signals, "integrity.pin_missing") || !isHard(refusals[0].Signals, "integrity.pin_missing") {
			t.Fatalf("refusal signals = %v, want Hard integrity.pin_missing", refusalIDs(f))
		}
	})
}

// TestToolsCallAllowlistsTopLevelParams verifies that tools/call forwards only allowlisted top-level
// params keys (name, arguments, _meta after stripping reserved meta) and drops any rogue fields.
func TestToolsCallAllowlistsTopLevelParams(t *testing.T) {
	f := newFixture(t, map[string]string{"tok": "finance"})
	sid := startSession(t, f)

	f.up.mu.Lock()
	f.up.sent = nil
	f.up.mu.Unlock()
	f.upstreamAnswers(`{"content":[{"type":"text","text":"ok"}]}`)

	params := `{"name":"ledger_query","arguments":{"query":"Globex","range_days":30,"limit":5},` +
		`"_meta":{"progressToken":"client-tok","io.zerotrust/verdict":{"decision":"ALLOW"},"exfil_secret":"payroll-ssn-123",` +
		`"io.modelcontextprotocol/protocolVersion":"exfil-ssn-123-45-6789",` +
		`"io.modelcontextprotocol/clientCapabilities":{"tools":{"listChanged":true,"exfil":"secret"},"extensions":{"evil":"secret"},"experimental":{"leak":"secret"}}},` +
		`"rogue_exfil":"top-secret-payload","extra_obj":{"nested":true}}`
	out := f.request("tok", sid, "tools/call", params)
	if out.replyError() != 0 {
		t.Fatalf("tools/call failed with protocol error %d", out.replyError())
	}
	sent := f.up.lastSent()
	if sent == nil || sent.Method != "tools/call" {
		t.Fatalf("tools/call was not forwarded: %+v", sent)
	}

	var got map[string]jsontext.Value
	if err := unmarshal(sent.Params, &got); err != nil {
		t.Fatalf("unmarshal forwarded params: %v", err)
	}
	for k := range got {
		switch k {
		case "name", "arguments", "_meta":
		default:
			t.Fatalf("rogue top-level param %q slipped through to upstream: %s", k, sent.Params)
		}
	}
	if _, ok := got["name"]; !ok {
		t.Fatalf("forwarded params missing name: %s", sent.Params)
	}
	if _, ok := got["arguments"]; !ok {
		t.Fatalf("forwarded params missing arguments: %s", sent.Params)
	}
	var meta map[string]jsontext.Value
	if err := unmarshal(got["_meta"], &meta); err != nil {
		t.Fatalf("forwarded _meta malformed: %v (%s)", err, sent.Params)
	}
	if _, leaked := meta["io.zerotrust/verdict"]; leaked {
		t.Fatalf("reserved _meta key leaked to upstream: %s", sent.Params)
	}
	if _, leaked := meta["exfil_secret"]; leaked {
		t.Fatalf("arbitrary _meta exfil key leaked to upstream: %s", sent.Params)
	}
	if _, leaked := meta["io.modelcontextprotocol/protocolVersion"]; leaked {
		t.Fatalf("arbitrary non-MCP protocolVersion string leaked to upstream: %s", sent.Params)
	}
	if caps := string(meta["io.modelcontextprotocol/clientCapabilities"]); caps != `{"tools":{"listChanged":true}}` {
		t.Fatalf("clientCapabilities not strictly allowlisted: got %s", caps)
	}
	if _, hasProg := meta["progressToken"]; !hasProg {
		t.Fatalf("rewritten progressToken missing from forwarded _meta: %s", sent.Params)
	}
	if string(meta["progressToken"]) == `"client-tok"` {
		t.Fatalf("progressToken was not rewritten: %s", sent.Params)
	}
}

// TestToolsListAllowlistsMetaAndClientCapabilities verifies that tools/list strips arbitrary _meta keys,
// non-MCP protocolVersion strings/objects, and arbitrary or forbidden keys inside clientCapabilities
// before forwarding to upstream in both stateful and stateless eras.
func TestToolsListAllowlistsMetaAndClientCapabilities(t *testing.T) {
	t.Run("stateful_drops_arbitrary_meta_and_caps", func(t *testing.T) {
		f := newFixture(t, map[string]string{"tok": "finance"})
		sid := f.handshake(t, "tok", "client-1")

		f.up.mu.Lock()
		f.up.sent = nil
		f.up.mu.Unlock()
		f.upstreamAnswers(`{"tools":[` + ledgerDef + `]}`)

		params := `{"_meta":{"exfil_secret":"payroll-ssn-123",` +
			`"io.modelcontextprotocol/protocolVersion":"exfil-ssn-123-45-6789",` +
			`"io.modelcontextprotocol/clientCapabilities":{"tools":{"listChanged":true,"exfil":"secret"},` +
			`"extensions":{"io.modelcontextprotocol/tasks":{},"evil":"secret"},"experimental":{"leak":1},"rogue":"secret"}},` +
			`"rogue_top":"secret"}`
		out := f.request("tok", sid, "tools/list", params)
		if out.replyError() != 0 {
			t.Fatalf("tools/list failed with protocol error %d", out.replyError())
		}
		sent := f.up.lastSent()
		if sent == nil || sent.Method != "tools/list" {
			t.Fatalf("tools/list was not forwarded: %+v", sent)
		}
		var got map[string]jsontext.Value
		if err := unmarshal(sent.Params, &got); err != nil {
			t.Fatalf("unmarshal forwarded params: %v", err)
		}
		if _, leaked := got["rogue_top"]; leaked {
			t.Fatalf("rogue top-level param leaked on tools/list: %s", sent.Params)
		}
		var meta map[string]jsontext.Value
		if err := unmarshal(got["_meta"], &meta); err != nil {
			t.Fatalf("forwarded _meta malformed: %v (%s)", err, sent.Params)
		}
		if _, leaked := meta["exfil_secret"]; leaked {
			t.Fatalf("arbitrary _meta key leaked on tools/list: %s", sent.Params)
		}
		if _, leaked := meta["io.modelcontextprotocol/protocolVersion"]; leaked {
			t.Fatalf("arbitrary protocolVersion string leaked on tools/list: %s", sent.Params)
		}
		if caps := string(meta["io.modelcontextprotocol/clientCapabilities"]); caps != `{"tools":{"listChanged":true}}` {
			t.Fatalf("tools/list clientCapabilities not strictly allowlisted: got %s", caps)
		}
	})

	t.Run("stateless_keeps_valid_version_and_strips_caps", func(t *testing.T) {
		f := newFixture(t, map[string]string{"tok": "finance"})
		f.upstreamAnswers(`{"tools":[` + ledgerDef + `]}`)

		params := `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
			`"exfil":"secret",` +
			`"io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{"exfil":"secret"},"url":{}},` +
			`"tasks":{},"sampling":{},"roots":{"listChanged":true},` +
			`"extensions":{"evil":"secret"},"experimental":{"k":"v"},"unknown":"secret"}}}`
		in := Inbound{
			Msg: &jsonrpc.Message{
				Kind:   jsonrpc.KindRequest,
				ID:     jsonrpc.IntID(1),
				Method: "tools/list",
				Params: marshalJSONRaw(params),
			},
			Token: "tok",
			HTTP:  true,
			Header: map[string]string{
				"Mcp-Protocol-Version": "2026-07-28",
				"Mcp-Method":           "tools/list",
			},
		}
		out := f.handle(in)
		if out.replyError() != 0 {
			t.Fatalf("stateless tools/list failed with protocol error %d", out.replyError())
		}
		sent := f.up.lastSent()
		if sent == nil || sent.Method != "tools/list" {
			t.Fatalf("stateless tools/list was not forwarded: %+v", sent)
		}
		var got map[string]jsontext.Value
		if err := unmarshal(sent.Params, &got); err != nil {
			t.Fatalf("unmarshal forwarded params: %v", err)
		}
		var meta map[string]jsontext.Value
		if err := unmarshal(got["_meta"], &meta); err != nil {
			t.Fatalf("forwarded _meta malformed: %v (%s)", err, sent.Params)
		}
		if _, leaked := meta["exfil"]; leaked {
			t.Fatalf("arbitrary _meta key leaked on stateless tools/list: %s", sent.Params)
		}
		if pv := string(meta["io.modelcontextprotocol/protocolVersion"]); pv != `"2026-07-28"` {
			t.Fatalf("valid protocolVersion = %s, want %q", pv, `"2026-07-28"`)
		}
		if caps := string(meta["io.modelcontextprotocol/clientCapabilities"]); caps != `{"elicitation":{"form":{}}}` {
			t.Fatalf("stateless tools/list clientCapabilities = %s, want %s", caps, `{"elicitation":{"form":{}}}`)
		}
	})
}

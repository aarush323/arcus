package gateway

import (
	"encoding/json/jsontext"
	"slices"
	"strings"
	"sync"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/pin"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// PinnedTool is one tool definition as pinned (PROXY D10). The registry only ever hands out a copy made under its
// lock, so callers on many goroutines can read it without a race while another goroutine observes a new definition.
type PinnedTool struct {
	Name   string // name the upstream uses
	Server string // broker label for the upstream (Deps.UpstreamLabel)
	Alias  string // broker-facing name: the approved pin's alias, else Name
	Def    jsontext.Value
	Hash   string // SHA-256 of Def, canonical (internal/pin): the definition the broker trusts
	// candidateHash is the hash of the newest definition seen upstream when it differs from Hash (a rug-pull
	// candidate); it is Hash otherwise. It becomes the trusted definition only through a signed pin (TM-25).
	candidateHash string
	// candidateDef is the candidate's body, kept so a signed approval can adopt it. It is never handed out: only the
	// trusted Def leaves the registry.
	candidateDef jsontext.Value
	// Poisoned is set when the description, title or schema text scanned as instructions (tool poisoning).
	Poisoned bool
	// ScanIncomplete is set when tool definition inspection failed (ML timeout/error) or truncated; the tool
	// is withheld until a complete scan succeeds and never clears a previous Poisoned verdict.
	ScanIncomplete bool
	// Changed is set while a candidate definition differs from the pinned one and no signed approval covers it. A
	// signed `pins:` entry for the new hash clears it on the next request (TM-25 re-approval).
	Changed bool
	// Collision is set when two upstreams publish the same broker-facing name and no signed alias resolves them,
	// or when a single page publishes duplicate entries under the same broker-facing alias (TM-25).
	Collision bool
	// pageDup records page-level duplicate-alias ambiguity persisted in the registry until an unambiguous page observes it.
	pageDup bool
	// Icons holds the icon-rule violations of the definition (PROXY D10); a non-empty list excludes the tool.
	Icons []string
}

// snapshot returns a copy safe to read outside the registry lock. The slice is cloned so a later observation cannot
// rewrite the Icons a caller is reading.
func (t *PinnedTool) snapshot() *PinnedTool {
	c := *t
	c.Icons = slices.Clone(t.Icons)
	c.candidateDef = nil
	return &c
}

// adopt promotes the candidate whose hash the signed bundle approved (called under the registry lock).
func (t *PinnedTool) adopt(hash string) {
	if t.candidateHash == hash && t.candidateDef != nil {
		t.Def, t.Hash = t.candidateDef, hash
	}
	t.candidateDef = nil
}

// signal returns the Hard integrity signal that describes why a pin is not usable, or "" when it is usable. The
// decision is always computed against the captured policy snapshot, so a signed-bundle reload re-approves a changed
// definition without a restart (TM-25).
func (t *PinnedTool) signal(snap *policy.Snapshot) (core.SignalID, string) {
	if t == nil {
		return "integrity.pin_missing", "tool is not pinned"
	}
	if t.Collision {
		return "integrity.pin_ambiguous", "two upstreams publish the same tool name and no signed alias resolves them"
	}
	if len(t.Icons) > 0 {
		return "integrity.icons_invalid", "icon source is not https: or a base64 data: image"
	}
	if t.Poisoned {
		return "integrity.tool_poisoned", "definition reads as instructions to the agent"
	}
	if t.ScanIncomplete {
		return "availability.tool_scan_incomplete", "definition could not be completely inspected"
	}
	if len(t.Def) == 0 {
		return "integrity.pin_missing", "pinned definition is missing"
	}
	// The signed bundle decides first: a `pins:` entry that names the newest observed hash is the approval that
	// clears a changed definition (TM-25), and one that names any other hash fails closed. A changed definition is
	// named as such before any hash comparison, so the operator sees "it changed" rather than "the pin is wrong".
	var pins policy.PinSet
	require := false
	if snap != nil {
		pins, require = snap.Pins, snap.Global.RequireSignedPins
	}
	switch d, _ := pins.Decide(t.Name, t.Server, t.Alias, t.candidateHash); d {
	case policy.PinApproved:
		return "", ""
	case policy.PinAmbiguous:
		return "integrity.pin_ambiguous", "more than one signed pin could approve this tool"
	case policy.PinDenied:
		if t.Changed {
			return "integrity.tool_changed", "definition changed after it was pinned and the signed pin does not name the new hash"
		}
		return "integrity.pin_mismatch", "the signed pin names a different definition"
	}
	if snap != nil {
		// `tools.<name>.pin_sha256` is the catalogue-level pin (POLICY §2.2). It is read under the upstream name, so
		// a per-server alias keeps the catalogue facts and the catalogue pin.
		if spec, ok := snap.Tool(t.Name); ok && spec.PinSHA256 != "" && spec.PinSHA256 != t.candidateHash {
			if t.Changed {
				return "integrity.tool_changed", "definition changed after it was pinned and pin_sha256 names the old hash"
			}
			return "integrity.pin_mismatch", "policy pin_sha256 names a different definition"
		}
	}
	if t.Changed {
		return "integrity.tool_changed", "definition changed after it was pinned"
	}
	if require {
		return "integrity.pin_missing", "the signed bundle does not approve this definition"
	}
	return "", ""
}

// signalFor computes the Hard integrity/availability signal for t under snap. When serverBound is true
// (multi-MCP mode), only an explicit signed pin bound to t.Server approves the tool — no TOFU and no
// empty-server wildcards — preventing cross-MCP tool impersonation.
func (t *PinnedTool) signalFor(snap *policy.Snapshot, serverBound bool) (core.SignalID, string) {
	if !serverBound {
		return t.signal(snap)
	}
	if t == nil {
		return "integrity.pin_missing", "tool is not pinned"
	}
	if t.Collision {
		return "integrity.pin_ambiguous", "two upstreams publish the same tool name and no signed alias resolves them"
	}
	if len(t.Icons) > 0 {
		return "integrity.icons_invalid", "icon source is not https: or a base64 data: image"
	}
	if t.Poisoned {
		return "integrity.tool_poisoned", "definition reads as instructions to the agent"
	}
	if t.ScanIncomplete {
		return "availability.tool_scan_incomplete", "definition could not be completely inspected"
	}
	if len(t.Def) == 0 {
		return "integrity.pin_missing", "pinned definition is missing"
	}
	if snap == nil {
		return "integrity.pin_missing", "policy snapshot is unavailable"
	}
	switch d, _ := snap.Pins.DecideServerBound(t.Name, t.Server, t.Alias, t.candidateHash); d {
	case policy.PinApproved:
		return "", ""
	case policy.PinAmbiguous:
		return "integrity.pin_ambiguous", "more than one signed pin could approve this tool on this server"
	case policy.PinDenied:
		if t.Changed {
			return "integrity.tool_changed", "definition changed after it was pinned and the signed pin does not name the new hash"
		}
		return "integrity.pin_mismatch", "the signed pin for this server names a different definition"
	default:
		if t.Changed {
			return "integrity.tool_changed", "definition changed after it was pinned"
		}
		return "integrity.pin_missing", "multi-MCP mode requires an explicit signed pin bound to this server"
	}
}

// Usable reports whether a pinned tool may be listed and called under the snapshot.
func (t *PinnedTool) Usable(snap *policy.Snapshot) bool {
	id, _ := t.signal(snap)
	return id == ""
}

// HashOf reports the hash of the definition the broker holds (the approved one).
func (t *PinnedTool) HashOf() string { return t.Hash }

const (
	maxPinEntries  = 4096
	maxPinDefBytes = 4 << 20
)

// PinSet holds pinned tool definitions. The first definition seen is trusted when the bundle pins nothing at all
// (PROXY D10); a signed `pins:` entry, `tools.<name>.pin_sha256` or `require_signed_pins` binds the tool to the
// approved hash from the first sight.
type PinSet struct {
	mu       sync.RWMutex
	server   string // this broker's upstream label
	entries  map[string][]*PinnedTool
	count    int
	defBytes int
	// lastReinspectSnap caches the immutable snapshot pointer last processed by Reinspect so repeated calls
	// under the same policy snapshot avoid scanning and sorting the registry on every tool invocation.
	lastReinspectSnap *policy.Snapshot
	// instrHash is the pinned server `instructions` hash (TM-09) and instrDrift records that a later lifecycle result
	// changed it without a signed re-approval.
	instrHash  string
	instrDrift bool
}

func newPinSet(server string) *PinSet {
	return &PinSet{server: server, entries: map[string][]*PinnedTool{}}
}

// Server returns the broker's label for its upstream.
func (p *PinSet) Server() string { return p.server }

// Empty reports whether no tool has been pinned yet.
func (p *PinSet) Empty() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.entries) == 0
}

// Tool returns a copy of the pinned entry for a broker-facing name. With two upstreams publishing the same name the
// first entry is ambiguous, so both entries carry Collision and neither is usable (fail closed, deterministic).
func (p *PinSet) Tool(name string) (*PinnedTool, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	list := p.entries[name]
	if len(list) == 0 {
		return nil, false
	}
	return list[0].snapshot(), true
}

// ToolFrom returns a copy of the pinned entry for an exact (server, upstream name) pair.
func (p *PinSet) ToolFrom(server, name string) (*PinnedTool, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, list := range p.entries {
		for _, t := range list {
			if t.Server == server && t.Name == name {
				return t.snapshot(), true
			}
		}
	}
	return nil, false
}

// Names returns the broker-facing names the broker has pinned, for the structural detector's tool-directive feature.
// A colliding name is still one name.
func (p *PinSet) Names() map[string]bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make(map[string]bool, len(p.entries))
	for n := range p.entries {
		out[n] = true
	}
	return out
}

// pinEvent says what one observation did to a pin.
type pinEvent uint8

const (
	pinStable   pinEvent = iota // nothing changed
	pinRugPull                  // a definition changed and no signed pin covers the new hash
	pinRepinned                 // a signed pin covers the new definition: it is adopted, no restart needed
	pinCollided                 // two upstreams publish the same name and no signed alias resolves them
)

// Observe records a definition seen in a tools/list result from a server, published under alias (empty: the upstream
// name) and approved by pins (the captured snapshot).
func (p *PinSet) Observe(server, name, alias string, def jsontext.Value, poisoned bool, icons []string, snap *policy.Snapshot) (*PinnedTool, pinEvent) {
	return p.ObserveWithScanStatus(server, name, alias, def, poisoned, false, icons, snap)
}

// ObserveWithScanStatus records a definition observation along with whether the definition scan was incomplete
// (ML failure/timeout or extraction truncation). An incomplete scan withholds the tool, never promotes a changed
// candidate, and never clears a previously detected Poisoned verdict.
func (p *PinSet) ObserveWithScanStatus(server, name, alias string, def jsontext.Value, poisoned, scanIncomplete bool, icons []string, snap *policy.Snapshot) (*PinnedTool, pinEvent) {
	return p.ObserveDetailed(server, name, alias, def, poisoned, scanIncomplete, false, icons, snap)
}

// ObserveDetailed records a definition observation including page-level duplicate-alias ambiguity so collisions
// are persisted under the registry lock and enforced on direct tools/call invocations (P0-5), while keeping
// retained registry entries and definition bytes bounded (P1-5).
func (p *PinSet) ObserveDetailed(server, name, alias string, def jsontext.Value, poisoned, scanIncomplete, pageDuplicate bool, icons []string, snap *policy.Snapshot) (*PinnedTool, pinEvent) {
	h := pin.MustHash(def)
	if alias == "" {
		if snap != nil {
			alias = snap.Pins.AliasOf(name, server)
		}
		if alias == "" {
			alias = name
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastReinspectSnap = nil
	list := p.entries[alias]
	var cur *PinnedTool
	for _, t := range list {
		if t.Server == server && t.Name == name {
			cur = t
			break
		}
	}
	approved := false
	if snap != nil {
		approved = snap.Pins.Approved(name, server, alias, h)
	}
	// Do not retain raw definition bytes for poisoned entries, and bound total distinct entries
	// and definition bytes to prevent unbounded memory growth from hostile upstreams.
	retainedDef := def
	if poisoned && len(retainedDef) > 0 {
		retainedDef = nil
	}
	if cur == nil {
		if p.count >= maxPinEntries || (len(retainedDef) > 0 && p.defBytes+len(retainedDef) > maxPinDefBytes) {
			// Over registry cap: fail closed without mutating p.entries so a usable pin is never
			// stored without its retained definition (which would bypass inputSchema validation).
			tmp := &PinnedTool{Name: name, Server: server, Alias: alias, Hash: h, candidateHash: h,
				Poisoned: poisoned, ScanIncomplete: true, Collision: pageDuplicate, pageDup: pageDuplicate, Icons: icons}
			return tmp.snapshot(), pinStable
		}
		cur = &PinnedTool{Name: name, Server: server, Alias: alias, Def: retainedDef, Hash: h, candidateHash: h,
			Poisoned: poisoned, ScanIncomplete: scanIncomplete, pageDup: pageDuplicate, Icons: icons}
		p.entries[alias] = append(list, cur)
		p.count++
		p.defBytes += len(retainedDef)
		p.markCollisionsLocked(alias, snap)
		if cur.Collision {
			return cur.snapshot(), pinCollided
		}
		return cur.snapshot(), pinStable
	}
	event := pinStable
	switch {
	case cur.Hash != h:
		// The definition moved. It is adopted only when a signed pin names the new hash, the scan completed,
		// no page duplicate exists, the definition body is retained, and the byte cap is not exceeded;
		// otherwise it is held as a candidate and the trusted definition stays what the schema and audit record name (TM-25).
		p.defBytes -= len(cur.candidateDef)
		cur.candidateDef = nil
		repinAllowed := approved && !scanIncomplete && !pageDuplicate
		canRetain := (len(def) == 0 || len(retainedDef) > 0) &&
			p.defBytes-len(cur.Def)+len(retainedDef) <= maxPinDefBytes
		if repinAllowed && canRetain {
			p.defBytes -= len(cur.Def)
			cur.Changed = false
			cur.Def, cur.Hash = retainedDef, h
			cur.candidateHash = h
			p.defBytes += len(cur.Def)
			event = pinRepinned
		} else {
			candDef := retainedDef
			if len(candDef) > 0 && p.defBytes+len(candDef) > maxPinDefBytes {
				candDef = nil
			}
			cur.candidateHash, cur.candidateDef = h, candDef
			p.defBytes += len(cur.candidateDef)
			cur.Changed = true
			event = pinRugPull
			if repinAllowed && !poisoned {
				// Approved repin could not be adopted within capacity: fail closed rather than allowing
				// the approved candidateHash to be served against a stale or missing definition.
				scanIncomplete = true
			}
		}
	default:
		// The upstream serves the trusted definition again: the candidate is dropped. The Changed flag is sticky, so a
		// rug pull that reverts does not silently re-enable the tool (a signed pin is the re-approval).
		p.defBytes -= len(cur.candidateDef)
		cur.candidateHash, cur.candidateDef = h, nil
		if len(cur.Def) == 0 && len(retainedDef) > 0 {
			if p.defBytes+len(retainedDef) <= maxPinDefBytes {
				cur.Def = retainedDef
				p.defBytes += len(cur.Def)
			} else {
				scanIncomplete = true
			}
		}
	}
	if scanIncomplete {
		cur.ScanIncomplete = true
		if poisoned {
			cur.Poisoned = true
		}
	} else {
		cur.ScanIncomplete = false
		cur.Poisoned = poisoned
	}
	cur.pageDup = pageDuplicate
	cur.Icons = icons
	p.markCollisionsLocked(alias, snap)
	if cur.Collision && event != pinRepinned {
		return cur.snapshot(), pinCollided
	}
	return cur.snapshot(), event
}

// markCollisionsLocked flags every entry of an alias when more than one upstream publishes it, with one exception:
// a signed per-server pin that names exactly one of them resolves the collision, so that entry stays usable and the
// others stay blocked. Entries are ordered by server label so the outcome does not depend on observation order (fail
// closed, deterministic, PROXY D10, THREAT_MODEL TM-25).
func (p *PinSet) markCollisionsLocked(alias string, snap *policy.Snapshot) {
	list := slices.Clone(p.entries[alias])
	slices.SortFunc(list, func(a, b *PinnedTool) int { return strings.Compare(a.Server, b.Server) })
	servers := map[string]bool{}
	for _, t := range list {
		servers[t.Server] = true
	}
	if len(servers) < 2 {
		for _, t := range list {
			t.Collision = t.pageDup
		}
		return
	}
	var approved []*PinnedTool
	if snap != nil {
		for _, t := range list {
			if snap.Pins.Approved(t.Name, t.Server, t.Alias, t.candidateHash) {
				approved = append(approved, t)
			}
		}
	}
	for _, t := range list {
		t.Collision = len(approved) != 1 || approved[0] != t
	}
}

// Reinspect re-evaluates every non-colliding entry against the captured snapshot and reports the entries whose
// Changed flag a signed re-approval just cleared, ordered by alias then server so the audit records are deterministic
// (TM-25).
func (p *PinSet) Reinspect(snap *policy.Snapshot) []*PinnedTool {
	p.mu.RLock()
	if snap != nil && p.lastReinspectSnap == snap {
		p.mu.RUnlock()
		return nil
	}
	p.mu.RUnlock()

	p.mu.Lock()
	defer p.mu.Unlock()
	if snap != nil && p.lastReinspectSnap == snap {
		return nil
	}
	aliases := make([]string, 0, len(p.entries))
	for alias := range p.entries {
		aliases = append(aliases, alias)
	}
	slices.Sort(aliases)
	var out []*PinnedTool
	for _, alias := range aliases {
		p.markCollisionsLocked(alias, snap)
		list := slices.Clone(p.entries[alias])
		slices.SortFunc(list, func(a, b *PinnedTool) int { return strings.Compare(a.Server, b.Server) })
		for _, t := range list {
			if !t.Changed || t.Collision || t.Poisoned || t.ScanIncomplete {
				continue
			}
			if snap == nil || !snap.Pins.Approved(t.Name, t.Server, t.Alias, t.candidateHash) {
				continue
			}
			if t.candidateHash != t.Hash {
				if len(t.candidateDef) == 0 {
					// Candidate definition was not retained (capacity cap); fail closed instead of
					// approving a stale or empty definition.
					t.ScanIncomplete = true
					continue
				}
				p.defBytes -= len(t.Def) + len(t.candidateDef)
				t.adopt(t.candidateHash) // the signed bundle approves the candidate: adopt it
				p.defBytes += len(t.Def)
			}
			t.Changed = false
			out = append(out, t.snapshot())
		}
	}
	p.lastReinspectSnap = snap
	return out
}

// PinInstructions compares an upstream `instructions` text with the pinned one (TM-09). It returns an
// instructionsEvent: pinned on the first sight, unchanged when the text matches, drifted when it changed without a
// signed `pins.instructions` approval, and repinned when a signed bundle approves the new text.
//
// Drift is not a silent rescan: the caller withholds the changed text, because a change that scans clean today is
// still text the operator never approved.
func (p *PinSet) PinInstructions(text string, snap *policy.Snapshot) instructionsEvent {
	h := pin.InstructionsHash(text)
	var approvedHash string
	if snap != nil && snap.Pins.Instructions != "" {
		approvedHash = pin.InstructionsHash(snap.Pins.Instructions)
	}
	approved := approvedHash != "" && approvedHash == h
	p.mu.Lock()
	defer p.mu.Unlock()
	requireSigned := snap != nil && (snap.Global.RequireSignedPins || snap.Pins.Instructions != "")
	switch {
	case p.instrHash == "":
		if requireSigned && !approved {
			// Signed pins are configured for instructions: an unapproved first observation is not pinned (ARC-07).
			p.instrDrift = true
			return instrDrifted
		}
		p.instrHash = h
		p.instrDrift = false
		return instrPinned
	case p.instrHash == h:
		if requireSigned && !approved {
			p.instrDrift = true
			return instrDrifted
		}
		p.instrDrift = false
		return instrUnchanged
	case approved:
		p.instrHash = h
		p.instrDrift = false
		return instrRepinned
	}
	p.instrDrift = true
	return instrDrifted
}

// instructionsEvent is what one observation of the server instructions did to the pin.
type instructionsEvent uint8

const (
	instrUnchanged instructionsEvent = iota
	instrPinned
	instrDrifted
	instrRepinned
)

// InstructionsDrift reports whether a later lifecycle result changed the pinned instructions (TM-09).
func (p *PinSet) InstructionsDrift() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.instrDrift
}

// InstructionsHash returns the pinned instructions hash, or "".
func (p *PinSet) InstructionsHash() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.instrHash
}

// FlaggedSet holds broker-wide flagged destinations shared across all route gateways in multi-MCP mode.
type FlaggedSet = flaggedSet

// NewFlaggedSet constructs an empty broker-wide flagged-destination set.
func NewFlaggedSet() *FlaggedSet { return &flaggedSet{} }

// flaggedSet holds broker-wide flagged destinations: external domains and hosts named in tool definitions or server
// instructions that were found poisoned. Calls that send to one are blocked in every scope (DETECT §6).
type flaggedSet struct {
	mu    sync.Mutex
	names []string
}

func (f *flaggedSet) add(names []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range names {
		if !slices.Contains(f.names, n) && len(f.names) < 256 {
			f.names = append(f.names, n)
		}
	}
}

func (f *flaggedSet) list() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.names...)
}

// sessionView is the scope's session view with the broker-wide flagged destinations merged in.
func (g *Gateway) sessionView(scope core.Scope) core.SessionView {
	v := g.d.Sessions.View(scope)
	v.FlaggedDestinations = append(v.FlaggedDestinations, g.flaggedDests().list()...)
	return v
}

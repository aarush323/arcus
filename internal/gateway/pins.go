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
	// Changed is set while a candidate definition differs from the pinned one and no signed approval covers it. A
	// signed `pins:` entry for the new hash clears it on the next request (TM-25 re-approval).
	Changed bool
	// Collision is set when two upstreams publish the same broker-facing name and no signed alias resolves them
	// (TM-25 cross-server shadowing).
	Collision bool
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

// Usable reports whether a pinned tool may be listed and called under the snapshot.
func (t *PinnedTool) Usable(snap *policy.Snapshot) bool {
	id, _ := t.signal(snap)
	return id == ""
}

// HashOf reports the hash of the definition the broker holds (the approved one).
func (t *PinnedTool) HashOf() string { return t.Hash }

// PinSet holds pinned tool definitions. The first definition seen is trusted when the bundle pins nothing at all
// (PROXY D10); a signed `pins:` entry, `tools.<name>.pin_sha256` or `require_signed_pins` binds the tool to the
// approved hash from the first sight.
type PinSet struct {
	mu      sync.RWMutex
	server  string // this broker's upstream label
	entries map[string][]*PinnedTool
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
	if cur == nil {
		cur = &PinnedTool{Name: name, Server: server, Alias: alias, Def: def, Hash: h, candidateHash: h, Poisoned: poisoned, Icons: icons}
		p.entries[alias] = append(list, cur)
		p.markCollisionsLocked(alias, snap)
		if len(list) > 0 && cur.Collision {
			return cur.snapshot(), pinCollided
		}
		return cur.snapshot(), pinStable
	}
	event := pinStable
	switch {
	case cur.Hash != h:
		// The definition moved. It is adopted only when a signed pin names the new hash; otherwise it is held as a
		// candidate and the trusted definition stays what the schema and the audit record name (TM-25).
		cur.candidateHash, cur.candidateDef = h, def
		if approved {
			cur.Changed = false
			cur.Def, cur.Hash = def, h
			cur.candidateDef = nil
			event = pinRepinned
		} else {
			cur.Changed = true
			event = pinRugPull
		}
	default:
		// The upstream serves the trusted definition again: the candidate is dropped. The Changed flag is sticky, so a
		// rug pull that reverts does not silently re-enable the tool (a signed pin is the re-approval).
		cur.candidateHash, cur.candidateDef = h, nil
	}
	if cur.Poisoned != poisoned {
		cur.Poisoned = poisoned
	}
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
			t.Collision = false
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
	p.mu.Lock()
	defer p.mu.Unlock()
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
			if !t.Changed || t.Collision || t.Poisoned {
				continue
			}
			if snap == nil || !snap.Pins.Approved(t.Name, t.Server, t.Alias, t.candidateHash) {
				continue
			}
			t.Changed = false
			if t.candidateHash != t.Hash {
				t.adopt(t.candidateHash) // the signed bundle approves the candidate: adopt it
			}
			out = append(out, t.snapshot())
		}
	}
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
	v.FlaggedDestinations = append(v.FlaggedDestinations, g.flagged.list()...)
	return v
}

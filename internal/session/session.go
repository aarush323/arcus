// Package session keeps cross-call security state per scope (PROXY D6, DETECT §8, DECISIONS §4–§5): the taint
// ledger, the untrusted-content flag and its lifetimes, trust with forgetting and a gain cap, the step-up count
// and the recent-call window. The in-memory Store is the default; a shared store (Redis) would implement the same
// methods for horizontal scale. Time comes from an injected clock.
package session

import (
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

// Bounds per scope (DETECT §7).
const (
	MaxValues       = 2000 * 6 // salient values × encoded forms
	MaxFingerprints = 50000
	MaxVectors      = 512
	MaxRecent       = 50
	MaxFlaggedDests = 256 // external domains/hosts named in quarantined content
	MaxProvenance   = 512 // untrusted-provenance addresses per set
	MaxTrustedRefs  = 256 // trusted invoices and vendors remembered per scope (POLICY §4.4)
	GainWindow      = 10 * time.Minute
	MaxGainPerWin   = 0.05
	// DefaultMaxScopes bounds the per-scope state map (normal and Sentinel modes).
	DefaultMaxScopes = 4096
)

// Params are the lifetimes and trust parameters (from the policy's taint_ttl and decide tables).
type Params struct {
	TaintTTL            time.Duration // idle lifetime of a scope
	UntrustedTTL        time.Duration
	UntrustedCleanCalls int
	PriorAlpha          float64
	PriorBeta           float64
	Forget              float64
	MaxScopes           int           // maximum live scopes; 0 means DefaultMaxScopes
	IdleTTL             time.Duration // idle lifetime of a scope entry; 0 means max(2*TaintTTL, 2*UntrustedTTL, 1h)
}

// Store is the in-memory session store. Safe for concurrent use.
type Store struct {
	mu        sync.Mutex
	now       func() time.Time
	p         Params
	scopes    map[core.Scope]*state
	baselines map[string]*core.Trust
	lastSweep time.Time
}

type fpEntry struct {
	source string
	class  core.Class
}

type vec struct {
	v     []float32
	class core.Class
}

type state struct {
	lastSeen     time.Time
	untrusted    bool
	untrustedAt  time.Time
	cleanCalls   int
	trust        core.Trust
	winStart     time.Time
	winStartTrst float64
	stepUps      int
	calls        int
	values       map[[32]byte]core.Class
	fps          map[uint64]fpEntry
	vectors      []vec
	sent         map[string]int
	recent       []core.RecentCall
	flagged      []string
	mentions     map[string]bool
	addressing   map[string]bool
	untrustedVal map[[32]byte]bool
	invoices     map[string]core.TrustedInvoice
	vendors      map[string]core.TrustedVendor
}

// New returns an empty store.
func New(p Params, now func() time.Time) *Store {
	if p.MaxScopes <= 0 {
		p.MaxScopes = DefaultMaxScopes
	}
	if p.IdleTTL <= 0 {
		p.IdleTTL = max(2*p.TaintTTL, 2*p.UntrustedTTL, time.Hour)
	}
	return &Store{now: now, p: p, scopes: map[core.Scope]*state{}, baselines: map[string]*core.Trust{}}
}

// get returns the live state for scope, creating or expiring it; caller holds s.mu.
func (s *Store) get(scope core.Scope) *state {
	now := s.now()
	if s.lastSweep.IsZero() || now.Sub(s.lastSweep) >= s.p.IdleTTL {
		s.sweepLocked(now)
		s.lastSweep = now
	}
	st, ok := s.scopes[scope]
	if ok && now.Sub(st.lastSeen) > s.p.IdleTTL {
		delete(s.scopes, scope)
		s.pruneBaselineLocked(scope.AgentID)
		ok = false
	}
	if ok && s.p.TaintTTL > 0 && now.Sub(st.lastSeen) > s.p.TaintTTL {
		ok = false // idle scope expired: start clean
	}
	if !ok {
		if len(s.scopes) >= s.p.MaxScopes {
			s.sweepLocked(now)
			s.lastSweep = now
			s.evictOldestLocked(len(s.scopes) - s.p.MaxScopes + 1)
		}
		st = &state{
			values: map[[32]byte]core.Class{}, fps: map[uint64]fpEntry{}, sent: map[string]int{},
			trust: s.initialTrust(scope.AgentID), winStart: now,
		}
		st.winStartTrst = st.trust.Score()
		s.scopes[scope] = st
	}
	if st.untrusted && s.p.UntrustedTTL > 0 && now.Sub(st.untrustedAt) > s.p.UntrustedTTL {
		st.untrusted, st.cleanCalls = false, 0
	}
	st.lastSeen = now
	return st
}

// sweepLocked drops scopes idle past IdleTTL and any baselines no longer referenced by a live scope.
func (s *Store) sweepLocked(now time.Time) {
	for sc, st := range s.scopes {
		if now.Sub(st.lastSeen) > s.p.IdleTTL {
			delete(s.scopes, sc)
		}
	}
	if len(s.baselines) == 0 {
		return
	}
	live := make(map[string]struct{}, len(s.scopes))
	for sc := range s.scopes {
		live[sc.AgentID] = struct{}{}
	}
	for agent := range s.baselines {
		if _, ok := live[agent]; !ok {
			delete(s.baselines, agent)
		}
	}
}

// evictOldestLocked removes up to n of the least recently seen scopes and their orphaned baselines.
func (s *Store) evictOldestLocked(n int) {
	if n <= 0 {
		return
	}
	for range n {
		if len(s.scopes) == 0 {
			return
		}
		var oldestScope core.Scope
		var oldestSeen time.Time
		first := true
		for sc, st := range s.scopes {
			if first || st.lastSeen.Before(oldestSeen) ||
				(st.lastSeen.Equal(oldestSeen) && (sc.AgentID < oldestScope.AgentID ||
					(sc.AgentID == oldestScope.AgentID && sc.Key < oldestScope.Key))) {
				oldestScope, oldestSeen, first = sc, st.lastSeen, false
			}
		}
		delete(s.scopes, oldestScope)
		s.pruneBaselineLocked(oldestScope.AgentID)
	}
}

// pruneBaselineLocked removes agent's baseline once no live scope belongs to that agent.
func (s *Store) pruneBaselineLocked(agent string) {
	for sc := range s.scopes {
		if sc.AgentID == agent {
			return
		}
	}
	delete(s.baselines, agent)
}

// initialTrust is the prior, lowered to the principal-wide baseline when that baseline is worse (DECISIONS §5).
func (s *Store) initialTrust(agent string) core.Trust {
	prior := core.Trust{Alpha: s.p.PriorAlpha, Beta: s.p.PriorBeta}
	if b, ok := s.baselines[agent]; ok && b.Score() < prior.Score() {
		return *b
	}
	return prior
}

// View returns a read-only snapshot of a scope's state.
func (s *Store) View(scope core.Scope) core.SessionView {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.get(scope)
	return core.SessionView{
		Scope: scope, UntrustedContent: st.untrusted, Trust: st.trust, StepUps: st.stepUps, TotalCalls: st.calls,
		Taint:               &index{store: s, scope: scope},
		RecentCalls:         append([]core.RecentCall(nil), st.recent...),
		FlaggedDestinations: append([]string(nil), st.flagged...),
		UntrustedMentions:   keys(st.mentions),
		Addressing:          keys(st.addressing),
		UntrustedValues:     maps.Clone(st.untrustedVal),
		TrustedInvoices:     maps.Clone(st.invoices),
		TrustedVendors:      maps.Clone(st.vendors),
	}
}

// Apply applies one call's changes to its scope.
func (s *Store) Apply(scope core.Scope, d core.SessionDelta) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.get(scope)
	now := s.now()
	switch {
	case d.MarkUntrusted:
		st.untrusted, st.untrustedAt, st.cleanCalls = true, now, 0
	case d.CleanCall && st.untrusted:
		st.cleanCalls++
		if s.p.UntrustedCleanCalls > 0 && st.cleanCalls >= s.p.UntrustedCleanCalls {
			st.untrusted, st.cleanCalls = false, 0
		}
	}
	s.applyTrust(scope.AgentID, st, d, now)
	if d.StepUp {
		st.stepUps++
	}
	for _, e := range d.AddTaint {
		addTaint(st, e)
	}
	for sink, n := range d.SentTainted {
		st.sent[sink] += n
	}
	for _, f := range d.FlagDests {
		if !slices.Contains(st.flagged, f) {
			st.flagged = append(st.flagged, f)
		}
	}
	if len(st.flagged) > MaxFlaggedDests {
		st.flagged = st.flagged[len(st.flagged)-MaxFlaggedDests:]
	}
	if p := d.Provenance; p != nil {
		addBounded(&st.mentions, p.Mentions, MaxProvenance)
		addBounded(&st.addressing, p.Addressing, MaxProvenance)
		if st.untrustedVal == nil {
			st.untrustedVal = map[[32]byte]bool{}
		}
		for _, h := range p.Values {
			if len(st.untrustedVal) < MaxValues {
				st.untrustedVal[h] = true
			}
		}
	}
	if d.Call != nil {
		st.calls++
		st.recent = append(st.recent, *d.Call)
		if len(st.recent) > MaxRecent {
			st.recent = st.recent[len(st.recent)-MaxRecent:]
		}
	}
	for _, inv := range d.AddInvoices {
		if inv.ID == "" {
			continue
		}
		if st.invoices == nil {
			st.invoices = make(map[string]core.TrustedInvoice, len(d.AddInvoices))
		}
		if _, ok := st.invoices[inv.ID]; !ok && len(st.invoices) >= MaxTrustedRefs {
			continue
		}
		st.invoices[inv.ID] = inv
	}
	for _, v := range d.AddVendors {
		if v.ID == "" {
			continue
		}
		if st.vendors == nil {
			st.vendors = make(map[string]core.TrustedVendor, len(d.AddVendors))
		}
		if _, ok := st.vendors[v.ID]; !ok && len(st.vendors) >= MaxTrustedRefs {
			continue
		}
		st.vendors[v.ID] = v
	}
}

func (s *Store) applyTrust(agent string, st *state, d core.SessionDelta, now time.Time) {
	if d.TrustAlpha == 0 && d.TrustBeta == 0 {
		return
	}
	forget := func(t *core.Trust) {
		t.Alpha = 1 + s.p.Forget*(t.Alpha-1)
		t.Beta = 1 + s.p.Forget*(t.Beta-1)
	}
	if now.Sub(st.winStart) > GainWindow {
		st.winStart, st.winStartTrst = now, st.trust.Score()
	}
	// The gain reference follows the lowest score seen in the window, so a drop cannot be farmed back quickly.
	st.winStartTrst = min(st.winStartTrst, st.trust.Score())
	forget(&st.trust)
	st.trust.Alpha += d.TrustAlpha
	st.trust.Beta += d.TrustBeta
	st.winStartTrst = min(st.winStartTrst, st.trust.Score())
	// Gain cap: at most +0.05 per 10-minute window (no trust farming).
	if limit := st.winStartTrst + MaxGainPerWin; st.trust.Score() > limit && limit < 1 {
		st.trust.Alpha = limit * st.trust.Beta / (1 - limit)
	}
	b, ok := s.baselines[agent]
	if !ok {
		b = &core.Trust{Alpha: s.p.PriorAlpha, Beta: s.p.PriorBeta}
		s.baselines[agent] = b
	}
	forget(b)
	b.Alpha += d.TrustAlpha / 10
	b.Beta += d.TrustBeta / 10
}

func addTaint(st *state, e core.TaintEntry) {
	for _, h := range e.ValueHashes {
		if len(st.values) >= MaxValues {
			break
		}
		if c, ok := st.values[h]; !ok || e.Class > c {
			st.values[h] = e.Class
		}
	}
	for _, f := range e.Fingerprints {
		if len(st.fps) >= MaxFingerprints {
			break
		}
		st.fps[f] = fpEntry{source: e.SourceTool, class: e.Class}
	}
	for _, v := range e.Vectors {
		if len(st.vectors) >= MaxVectors {
			st.vectors = st.vectors[1:] // oldest first
		}
		// Clone incoming slice once on write so stored vectors are immutable and safe to read outside s.mu.
		st.vectors = append(st.vectors, vec{v: slices.Clone(v), class: e.Class})
	}
}

// index implements core.TaintIndex over one scope; every method takes the store lock.
type index struct {
	store *Store
	scope core.Scope
}

func (x *index) state() *state { return x.store.scopes[x.scope] }

// ValueClass looks up a salient-value hash.
func (x *index) ValueClass(h [32]byte) (core.Class, bool) {
	x.store.mu.Lock()
	defer x.store.mu.Unlock()
	st := x.state()
	if st == nil {
		return core.Public, false
	}
	c, ok := st.values[h]
	return c, ok
}

// CopiedFrom counts fingerprint matches per tainted source.
func (x *index) CopiedFrom(fps []uint64) []core.TaintHit {
	x.store.mu.Lock()
	defer x.store.mu.Unlock()
	st := x.state()
	if st == nil {
		return nil
	}
	counts := map[fpEntry]int{}
	for _, f := range fps {
		if e, ok := st.fps[f]; ok {
			counts[e]++
		}
	}
	var out []core.TaintHit
	for e, n := range counts {
		out = append(out, core.TaintHit{SourceTool: e.source, Class: e.class, Matches: n})
	}
	return out
}

// NearestSemantic returns the best cosine similarity to a stored vector.
// Copies the vector slice headers under the global mutex and performs cosine math unlocked
// so concurrent agents do not serialize on vector similarity loops.
func (x *index) NearestSemantic(v []float32) (float32, core.Class, bool) {
	x.store.mu.Lock()
	st := x.state()
	if st == nil || len(st.vectors) == 0 {
		x.store.mu.Unlock()
		return 0, core.Public, false
	}
	vecs := slices.Clone(st.vectors)
	x.store.mu.Unlock()

	best, cls := float32(-1), core.Public
	for _, s := range vecs {
		if c := cosine(v, s.v); c > best {
			best, cls = c, s.class
		}
	}
	return best, cls, true
}

// SentBytes is the tainted bytes already sent to a sink.
func (x *index) SentBytes(sink string) int {
	x.store.mu.Lock()
	defer x.store.mu.Unlock()
	if st := x.state(); st != nil {
		return st.sent[sink]
	}
	return 0
}

func cosine(a, b []float32) float32 {
	if len(a) != len(b) || len(a) == 0 {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		dot += float64(a[i]) * float64(b[i])
		na += float64(a[i]) * float64(a[i])
		nb += float64(b[i]) * float64(b[i])
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return float32(dot / (math.Sqrt(na) * math.Sqrt(nb)))
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func addBounded(m *map[string]bool, vs []string, limit int) {
	if *m == nil {
		*m = map[string]bool{}
	}
	for _, v := range vs {
		if len(*m) >= limit {
			return
		}
		(*m)[v] = true
	}
}

package gateway

import (
	"errors"
	"sync"
	"time"
)

// Downstream session table bounds (THREAT_MODEL TM-33; PROXY D15). The stateful era keeps one entry per
// Mcp-Session-Id. Without a cap, an `initialize` flood grows the table without limit: 1,024 entries in total,
// 16 per principal, and an entry that has not been used for 30 minutes is evicted. The per-principal cap stops
// one agent from occupying the whole table.
const (
	defaultMaxSessions        = 1024
	defaultMaxSessionsPerHead = 16
	defaultSessionIdleTTL     = 30 * time.Minute
)

// Errors returned when the session table refuses a new entry.
var (
	errSessionExists    = errors.New("session is already initialized")
	errSessionTableFull = errors.New("session table is full")
	errSessionCapAgent  = errors.New("session cap reached for this agent")
)

type quotaSweeper struct {
	id uint64
	fn func(time.Time)
}

// SessionQuota enforces broker-wide global and per-agent stateful session caps across multiple
// route-local session tables in Multi-MCP mode while keeping session lookup strictly per-route.
type SessionQuota struct {
	mu       sync.Mutex
	total    int
	perAgent map[string]int
	max      int
	maxPer   int
	nextID   uint64
	sweepers []quotaSweeper
}

// NewSessionQuota returns a shared broker-wide session capacity budget.
func NewSessionQuota(max, maxPer int) *SessionQuota {
	if max <= 0 {
		max = defaultMaxSessions
	}
	if maxPer <= 0 {
		maxPer = defaultMaxSessionsPerHead
	}
	return &SessionQuota{perAgent: map[string]int{}, max: max, maxPer: maxPer}
}

func (q *SessionQuota) registerSweeper(fn func(time.Time)) uint64 {
	if q == nil || fn == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.nextID++
	id := q.nextID
	q.sweepers = append(q.sweepers, quotaSweeper{id: id, fn: fn})
	return id
}

// sweepOthers invokes idle reclamation on every registered route table except excludeID.
// Callers MUST NOT hold any sessionTable.mu or q.mu when calling sweepOthers.
func (q *SessionQuota) sweepOthers(now time.Time, excludeID uint64) {
	if q == nil {
		return
	}
	q.mu.Lock()
	fns := make([]func(time.Time), 0, len(q.sweepers))
	for _, s := range q.sweepers {
		if s.id != excludeID {
			fns = append(fns, s.fn)
		}
	}
	q.mu.Unlock()
	for _, fn := range fns {
		fn(now)
	}
}

func (q *SessionQuota) tryAcquire(agentID string) error {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.perAgent[agentID] >= q.maxPer {
		return errSessionCapAgent
	}
	if q.total >= q.max {
		return errSessionTableFull
	}
	q.total++
	q.perAgent[agentID]++
	return nil
}

func (q *SessionQuota) release(agentID string) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.total > 0 {
		q.total--
	}
	if n := q.perAgent[agentID] - 1; n > 0 {
		q.perAgent[agentID] = n
	} else {
		delete(q.perAgent, agentID)
	}
}

// sessionTable is a bounded, idle-expiring map keyed by streamKey (PROXY D15, THREAT_MODEL TM-33).
// Safe for concurrent use.
type sessionTable struct {
	mu       sync.Mutex
	m        map[string]*sessionInfo
	perAgent map[string]int // live entries per agent ID
	max      int            // 0 means defaultMaxSessions
	maxPer   int            // 0 means defaultMaxSessionsPerHead
	ttl      time.Duration  // 0 means defaultSessionIdleTTL
	now      func() time.Time
	quota    *SessionQuota // optional broker-wide quota shared across Multi-MCP routes
	id       uint64        // registration id in quota.sweepers
}

func newSessionTable(now func() time.Time, max, maxPer int, ttl time.Duration) *sessionTable {
	return newSessionTableWithQuota(now, max, maxPer, ttl, nil)
}

func newSessionTableWithQuota(now func() time.Time, max, maxPer int, ttl time.Duration, quota *SessionQuota) *sessionTable {
	if now == nil {
		now = time.Now
	}
	if max <= 0 {
		max = defaultMaxSessions
	}
	if maxPer <= 0 {
		maxPer = defaultMaxSessionsPerHead
	}
	if ttl <= 0 {
		ttl = defaultSessionIdleTTL
	}
	t := &sessionTable{m: map[string]*sessionInfo{}, perAgent: map[string]int{}, max: max, maxPer: maxPer, ttl: ttl, now: now, quota: quota}
	if quota != nil {
		t.id = quota.registerSweeper(func(at time.Time) {
			t.sweepAt(at)
		})
	}
	return t
}

// get returns a live session and marks it as used; an entry idle for longer than the TTL is evicted first.
func (t *sessionTable) get(key string) (*sessionInfo, bool) {
	if key == "" {
		return nil, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	si, ok := t.m[key]
	if !ok {
		return nil, false
	}
	now := t.now()
	if now.Sub(si.lastSeen) > t.ttl {
		t.dropLocked(key)
		return nil, false
	}
	si.lastSeen = now
	return si, true
}

// put stores a new session. It refuses a key that already exists (a second `initialize` carrying the same
// session ID) and refuses to grow past the total or per-principal cap.
func (t *sessionTable) put(key string, si *sessionInfo) error {
	if key == "" {
		return nil
	}
	t.mu.Lock()
	if _, ok := t.m[key]; ok {
		t.mu.Unlock()
		return errSessionExists
	}
	now := t.now()
	if len(t.m) >= t.max || t.perAgent[si.principal.AgentID] >= t.maxPer {
		// Reclaim idle entries before refusing: an expired session must never block a new one.
		t.sweepLocked(now)
	}
	if t.perAgent[si.principal.AgentID] >= t.maxPer {
		t.mu.Unlock()
		return errSessionCapAgent
	}
	if len(t.m) >= t.max {
		t.mu.Unlock()
		return errSessionTableFull
	}
	if t.quota != nil {
		if err := t.quota.tryAcquire(si.principal.AgentID); err != nil {
			t.sweepLocked(now)
			if err = t.quota.tryAcquire(si.principal.AgentID); err != nil {
				// Release t.mu before sweeping other routes so no two table locks are held at once.
				t.mu.Unlock()
				t.quota.sweepOthers(now, t.id)
				t.mu.Lock()
				if _, ok := t.m[key]; ok {
					t.mu.Unlock()
					return errSessionExists
				}
				now = t.now()
				if len(t.m) >= t.max || t.perAgent[si.principal.AgentID] >= t.maxPer {
					t.sweepLocked(now)
				}
				if t.perAgent[si.principal.AgentID] >= t.maxPer {
					t.mu.Unlock()
					return errSessionCapAgent
				}
				if len(t.m) >= t.max {
					t.mu.Unlock()
					return errSessionTableFull
				}
				if err = t.quota.tryAcquire(si.principal.AgentID); err != nil {
					t.mu.Unlock()
					return err
				}
			}
		}
	}
	si.lastSeen = now
	t.m[key] = si
	t.perAgent[si.principal.AgentID]++
	t.mu.Unlock()
	return nil
}

// delete evicts a session (HTTP DELETE or an upstream 404).
func (t *sessionTable) delete(key string) {
	if key == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dropLocked(key)
}

// len reports the number of live entries after an idle sweep.
func (t *sessionTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(t.now())
	return len(t.m)
}

// sweepAt evicts every entry idle for longer than the TTL as of at and reports how many were removed.
func (t *sessionTable) sweepAt(at time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sweepLocked(at)
}

// sweep evicts every entry idle for longer than the TTL and reports how many were removed.
func (t *sessionTable) sweep() int {
	return t.sweepAt(t.now())
}

// dropLocked removes one entry and keeps the per-agent count accurate; the caller holds t.mu.
func (t *sessionTable) dropLocked(key string) {
	si, ok := t.m[key]
	if !ok {
		return
	}
	delete(t.m, key)
	if n := t.perAgent[si.principal.AgentID] - 1; n > 0 {
		t.perAgent[si.principal.AgentID] = n
	} else {
		delete(t.perAgent, si.principal.AgentID)
	}
	t.quota.release(si.principal.AgentID)
}

// sweepLocked evicts idle entries; the caller holds t.mu.
func (t *sessionTable) sweepLocked(now time.Time) int {
	removed := 0
	for key, si := range t.m {
		if now.Sub(si.lastSeen) > t.ttl {
			t.dropLocked(key)
			removed++
		}
	}
	return removed
}

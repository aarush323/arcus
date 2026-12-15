package gateway

import "sync"

// Concurrency caps (THREAT_MODEL TM-31): one agent cannot occupy the whole broker with slow calls, and the broker
// as a whole holds a bounded number of tool calls in flight. Acquisition never waits: a call over the cap is refused
// at once with a retryable error, so a flood cannot queue up behind the 30-second per-call budget.
//
// The per-agent map is bounded too (THREAT_MODEL TM-33 hardening): agent IDs come from verified tokens, but a large
// set of distinct principals must not grow the map without limit. At most maxTrackedAgents entries are kept, and an
// entry that holds no slot is dropped when the map is full, so a slot is never held by an evicted entry.
const (
	defaultMaxInflight         = 256
	defaultMaxInflightPerAgent = 32
	maxTrackedAgents           = 4096 // per-agent counters kept at once; an entry holding a slot is never evicted
)

// Limiter caps concurrent requests in flight globally and per verified agent.
// In multi-MCP mode a single Limiter is shared across every route gateway so N upstreams
// never multiply broker concurrency limits by N.
type Limiter = limiter

// NewLimiter constructs a broker-wide concurrency limiter.
func NewLimiter(global, perAgent int) *Limiter {
	return newLimiter(global, perAgent)
}

type limiter struct {
	global   chan struct{}
	perAgent int
	mu       sync.Mutex
	agents   map[string]chan struct{}
}

func newLimiter(global, perAgent int) *limiter {
	if global <= 0 {
		global = defaultMaxInflight
	}
	if perAgent <= 0 {
		perAgent = defaultMaxInflightPerAgent
	}
	return &limiter{global: make(chan struct{}, global), perAgent: perAgent, agents: map[string]chan struct{}{}}
}

// channelLocked returns the channel that holds agent's slots, creating it when there is room. Every send and
// receive on a per-agent channel happens under l.mu, so an empty entry can be deleted without losing a slot.
func (l *limiter) channelLocked(name string) (chan struct{}, bool) {
	if a, ok := l.agents[name]; ok {
		return a, true
	}
	if len(l.agents) >= maxTrackedAgents && !l.reclaimLocked() {
		return nil, false
	}
	a := make(chan struct{}, l.perAgent)
	l.agents[name] = a
	return a, true
}

// reclaimLocked drops one entry that holds no slot and reports whether it found one; caller holds l.mu.
func (l *limiter) reclaimLocked() bool {
	for name, a := range l.agents {
		if len(a) == 0 {
			delete(l.agents, name)
			return true
		}
	}
	return false
}

// acquire reserves a slot for agent; the returned release must be called exactly once. ok is false when either cap
// is reached or no per-agent entry can be tracked. A refusal gives back anything it took: no path leaks a slot.
func (l *limiter) acquire(agent string) (release func(), ok bool) {
	l.mu.Lock()
	a, tracked := l.channelLocked(agent)
	if !tracked {
		l.mu.Unlock()
		return nil, false
	}
	select {
	case a <- struct{}{}:
	default: // per-agent cap reached
		l.mu.Unlock()
		return nil, false
	}
	select {
	case l.global <- struct{}{}:
	default: // global cap reached: give the per-agent slot back before refusing
		<-a
		if len(a) == 0 {
			delete(l.agents, agent)
		}
		l.mu.Unlock()
		return nil, false
	}
	l.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			<-l.global
			<-a
			if len(a) == 0 {
				delete(l.agents, agent) // idle agents do not occupy the map
			}
			l.mu.Unlock()
		})
	}, true
}

// tracked reports how many per-agent entries the limiter holds (tests and metrics only).
func (l *limiter) tracked() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.agents)
}

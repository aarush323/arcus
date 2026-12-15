package upstream

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
)

// Per-agent HTTP upstream isolation (THREAT_MODEL TM-21 S2, TM-24 P1; PROXY D3).
//
// The single HTTPClient shares one connection pool, one circuit breaker and one credential across every agent:
// one agent's traffic can open the breaker for all, an upstream session state keyed on the connection can be
// influenced by another agent's call, and a compromised upstream sees one identity for everyone. MultiClient gives
// each verified principal its own HTTPClient: its own transport (connection pool), its own circuit breaker and,
// when ZT_UPSTREAM_TOKEN_DIR provides one, its own credential.
//
// Bounds and eviction mirror the gateway's session table (PROXY D15): at most MaxClients clients at once, a client
// idle for longer than IdleTTL is closed on the next selection, and a full table reclaims idle entries before it
// refuses. A refusal falls back to a single-use client that is closed after the request, so an agent is never
// denied because other agents occupy the map.

const (
	// DefaultMaxUpstreamClients bounds the per-agent client map (PROXY D15).
	DefaultMaxUpstreamClients = 256
	// DefaultUpstreamIdleTTL is how long an unused per-agent client is kept (PROXY D15).
	DefaultUpstreamIdleTTL = 10 * time.Minute
)

// MultiConfig configures the per-agent HTTP upstream pool.
type MultiConfig struct {
	URL string
	// SharedTokenPath is the broker's own upstream credential (ZT_UPSTREAM_TOKEN_PATH). Used for every agent
	// that has no per-agent credential; kept for the shared mode so existing deployments work unchanged.
	SharedTokenPath string
	// TokenDir is ZT_UPSTREAM_TOKEN_DIR: per-agent credentials as <agentID>.token in that directory. A file is
	// read once, when the agent's client is built. Missing file → the shared credential; another read error is
	// a Send failure for that agent (fail closed), never a silent shared credential.
	TokenDir string
	// MaxResponseBytes, MaxDepth, BreakerTimeout and TLSConfig pass through to each HTTPClient.
	MaxResponseBytes int
	MaxDepth         int
	BreakerTimeout   time.Duration
	TLSConfig        *tls.Config
	// MaxClients and IdleTTL bound the per-agent map; 0 means the defaults above.
	MaxClients int
	IdleTTL    time.Duration
	// Now is the clock for idle eviction (tests inject).
	Now func() time.Time
	Log *slog.Logger
}

// MultiClient implements gateway.Upstream with one HTTPClient per principal. Safe for concurrent use.
type MultiClient struct {
	cfg    MultiConfig
	shared string // shared token ("": no shared credential)
	mu     sync.Mutex
	agents map[string]*agentUpstream
	now    func() time.Time
	log    *slog.Logger
}

// agentUpstream is one agent's upstream client and its last-use time.
type agentUpstream struct {
	client   *HTTPClient
	token    string // credential the cached client was built with
	lastUsed time.Time
	// owned marks a fallback client created when the map was full; it is closed right after the request.
	owned bool
}

// NewMultiClient validates cfg and returns a MultiClient.
func NewMultiClient(cfg MultiConfig) (*MultiClient, error) {
	if cfg.MaxClients <= 0 {
		cfg.MaxClients = DefaultMaxUpstreamClients
	}
	if cfg.IdleTTL <= 0 {
		cfg.IdleTTL = DefaultUpstreamIdleTTL
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	var shared string
	if cfg.SharedTokenPath != "" {
		raw, err := os.ReadFile(cfg.SharedTokenPath)
		if err != nil {
			return nil, fmt.Errorf("read upstream token %q: %w", cfg.SharedTokenPath, err)
		}
		shared = strings.TrimSpace(string(raw))
	}
	if cfg.TokenDir != "" {
		if info, err := os.Stat(cfg.TokenDir); err != nil || !info.IsDir() {
			return nil, fmt.Errorf("upstream token dir %q is not a directory", cfg.TokenDir)
		}
	}
	return &MultiClient{cfg: cfg, shared: shared, agents: map[string]*agentUpstream{}, now: now, log: log}, nil
}

// agentToken returns the credential for agentID: its own file when TokenDir has one, else the shared token.
func (m *MultiClient) agentToken(agentID string) (string, error) {
	if m.cfg.TokenDir == "" {
		return m.shared, nil
	}
	// The agent ID comes from the verified token, but it is a path component here: refuse anything that could
	// escape the directory rather than reading a neighbour file.
	if agentID == "" || strings.ContainsAny(agentID, "/\\") || agentID == "." || agentID == ".." || strings.Contains(agentID, "\x00") {
		return "", fmt.Errorf("upstream: unusable agent id for a per-agent credential")
	}
	path := filepath.Join(m.cfg.TokenDir, agentID+".token")
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return m.shared, nil // no per-agent credential: the shared mode still works
		}
		return "", fmt.Errorf("upstream: read %s token: %w", agentID, err)
	}
	return strings.TrimSpace(string(raw)), nil
}

// clientFor returns the agent's client, building one when absent. The caller must not hold m.mu.
func (m *MultiClient) clientFor(agentID string) (*HTTPClient, bool, error) {
	token, err := m.agentToken(agentID)
	if err != nil {
		return nil, false, err
	}
	m.mu.Lock()
	m.sweepLocked()
	if a, ok := m.agents[agentID]; ok {
		a.lastUsed = m.now()
		if a.token != token {
			client, err := m.build(agentID, token)
			if err != nil {
				m.mu.Unlock()
				return nil, false, err
			}
			old := a.client
			a.client = client
			a.token = token
			m.mu.Unlock()
			old.CloseIdleConnections()
			m.log.Debug("per-agent upstream client rotated credential", "agent", agentID)
			return client, false, nil
		}
		client, owned := a.client, a.owned
		m.mu.Unlock()
		return client, owned, nil
	}
	if len(m.agents) >= m.cfg.MaxClients {
		// No idle entry to reclaim: fall back to a throwaway client for this request. A full map must not deny
		// one agent because others are active, and it must not evict a live client.
		m.mu.Unlock()
		client, err := m.build(agentID, token)
		return client, true, err
	}
	a := &agentUpstream{lastUsed: m.now(), token: token}
	client, err := m.build(agentID, token)
	if err != nil {
		m.mu.Unlock()
		return nil, false, err
	}
	a.client = client
	m.agents[agentID] = a
	m.mu.Unlock()
	m.log.Debug("per-agent upstream client created", "agent", agentID)
	return client, false, nil
}

func (m *MultiClient) build(agentID, token string) (*HTTPClient, error) {
	return NewHTTPClient(HTTPConfig{
		URL:              m.cfg.URL,
		SharedToken:      token,
		MaxResponseBytes: m.cfg.MaxResponseBytes,
		MaxDepth:         m.cfg.MaxDepth,
		BreakerTimeout:   m.cfg.BreakerTimeout,
		TLSConfig:        m.cfg.TLSConfig,
	})
}

// sweepLocked closes and drops clients idle past the TTL; caller holds m.mu.
func (m *MultiClient) sweepLocked() {
	now := m.now()
	for id, a := range m.agents {
		if now.Sub(a.lastUsed) > m.cfg.IdleTTL {
			a.client.CloseIdleConnections()
			delete(m.agents, id)
		}
	}
}

// Send forwards one request through the agent's own client (TM-21 S2).
func (m *MultiClient) Send(ctx context.Context, req gateway.UpstreamRequest, onNotify func(*jsonrpc.Message) error) (gateway.UpstreamResponse, error) {
	client, owned, err := m.clientFor(req.Principal.AgentID)
	if err != nil {
		return gateway.UpstreamResponse{}, err
	}
	if owned { // fallback client: never shared, closed after this request
		defer client.CloseIdleConnections()
	}
	return client.Send(ctx, req, onNotify)
}

// Notify sends a notification through the agent's own client.
func (m *MultiClient) Notify(ctx context.Context, p core.Principal, era core.Era, session string, n *jsonrpc.Message) error {
	client, owned, err := m.clientFor(p.AgentID)
	if err != nil {
		return err
	}
	if owned {
		defer client.CloseIdleConnections()
	}
	return client.Notify(ctx, p, era, session, n)
}

// CloseSession ends a stateful session on the agent's own client.
func (m *MultiClient) CloseSession(ctx context.Context, p core.Principal, session string) error {
	client, owned, err := m.clientFor(p.AgentID)
	if err != nil {
		return err
	}
	if owned {
		defer client.CloseIdleConnections()
	}
	return client.CloseSession(ctx, p, session)
}

// CloseIdleConnections closes idle connections of every live per-agent client.
func (m *MultiClient) CloseIdleConnections() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.agents {
		a.client.CloseIdleConnections()
	}
}

package upstream

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"os"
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
	// TokenDir is ZT_UPSTREAM_TOKEN_DIR: per-agent credentials as <agentID>.token in that directory.
	// When ServerScopedTokens is true (multi-MCP mode), credentials are read strictly from
	// <TokenDir>/<ServerLabel>/<agentID>.token with no cross-server shared fallback.
	TokenDir           string
	ServerLabel        string
	ServerScopedTokens bool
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
	if cfg.ServerScopedTokens {
		if cfg.ServerLabel == "" || strings.ContainsAny(cfg.ServerLabel, "/\\") || cfg.ServerLabel == "." || cfg.ServerLabel == ".." || strings.Contains(cfg.ServerLabel, "\x00") {
			return nil, fmt.Errorf("upstream: invalid server label %q for server-scoped credentials", cfg.ServerLabel)
		}
		if cfg.SharedTokenPath != "" {
			return nil, fmt.Errorf("upstream: shared token path is forbidden when ServerScopedTokens is enabled")
		}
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
		if err := validateTokenRoot(cfg.TokenDir, cfg.ServerLabel, cfg.ServerScopedTokens); err != nil {
			return nil, err
		}
	}
	return &MultiClient{cfg: cfg, shared: shared, agents: map[string]*agentUpstream{}, now: now, log: log}, nil
}

// validateTokenRoot verifies that the token directory (and server subdirectory in Multi-MCP mode) exists,
// is a real directory, and is not a symlink crossing a credential boundary.
func validateTokenRoot(tokenDir, serverLabel string, serverScoped bool) error {
	baseInfo, err := os.Lstat(tokenDir)
	if err != nil {
		return fmt.Errorf("upstream token dir %q: %w", tokenDir, err)
	}
	if baseInfo.Mode()&os.ModeSymlink != 0 || !baseInfo.IsDir() {
		return fmt.Errorf("upstream token dir %q must be a real directory", tokenDir)
	}
	if !serverScoped {
		return nil
	}
	baseRoot, err := os.OpenRoot(tokenDir)
	if err != nil {
		return fmt.Errorf("open upstream token dir %q: %w", tokenDir, err)
	}
	defer baseRoot.Close()
	subInfo, err := baseRoot.Lstat(serverLabel)
	if err != nil {
		return fmt.Errorf("upstream server token dir %q/%q: %w", tokenDir, serverLabel, err)
	}
	if subInfo.Mode()&os.ModeSymlink != 0 || !subInfo.IsDir() {
		return fmt.Errorf("upstream server token dir %q/%q must be a real directory (symlinks forbidden)", tokenDir, serverLabel)
	}
	return nil
}

// agentToken returns the credential for agentID: its own file when TokenDir has one, else the shared token.
// When ServerScopedTokens is enabled (multi-MCP mode), tokens are read strictly from
// <TokenDir>/<ServerLabel>/<agentID>.token confined via os.Root with symlink rejection and 0600 mode checks
// on every read/rotation (no cross-server fallback).
func (m *MultiClient) agentToken(agentID string) (string, error) {
	if m.cfg.TokenDir == "" {
		if m.cfg.ServerScopedTokens {
			return "", nil // mTLS-only multi-MCP: no bearer token
		}
		return m.shared, nil
	}
	// The agent ID comes from the verified token, but it is a path component here: refuse anything that could
	// escape the directory rather than reading a neighbour file.
	if agentID == "" || strings.ContainsAny(agentID, "/\\") || agentID == "." || agentID == ".." || strings.Contains(agentID, "\x00") {
		return "", fmt.Errorf("upstream: unusable agent id for a per-agent credential")
	}
	baseInfo, err := os.Lstat(m.cfg.TokenDir)
	if err != nil {
		return "", fmt.Errorf("upstream: stat token dir: %w", err)
	}
	if baseInfo.Mode()&os.ModeSymlink != 0 || !baseInfo.IsDir() {
		return "", fmt.Errorf("upstream: token dir must be a real directory")
	}
	baseRoot, err := os.OpenRoot(m.cfg.TokenDir)
	if err != nil {
		return "", fmt.Errorf("upstream: open token dir: %w", err)
	}
	defer baseRoot.Close()
	readRoot := baseRoot
	if m.cfg.ServerScopedTokens {
		subInfo, err := baseRoot.Lstat(m.cfg.ServerLabel)
		if err != nil {
			return "", fmt.Errorf("upstream: stat server token dir %q: %w", m.cfg.ServerLabel, err)
		}
		if subInfo.Mode()&os.ModeSymlink != 0 || !subInfo.IsDir() {
			return "", fmt.Errorf("upstream: server token dir %q must be a real directory", m.cfg.ServerLabel)
		}
		subRoot, err := baseRoot.OpenRoot(m.cfg.ServerLabel)
		if err != nil {
			return "", fmt.Errorf("upstream: open server token dir %q: %w", m.cfg.ServerLabel, err)
		}
		defer subRoot.Close()
		readRoot = subRoot
	}
	name := agentID + ".token"
	linfo, err := readRoot.Lstat(name)
	if err != nil {
		if os.IsNotExist(err) {
			if m.cfg.ServerScopedTokens {
				return "", fmt.Errorf("upstream: missing server-scoped token for %s on server %q", agentID, m.cfg.ServerLabel)
			}
			return m.shared, nil // no per-agent credential: the shared mode still works
		}
		return "", fmt.Errorf("upstream: stat %s token: %w", agentID, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return "", fmt.Errorf("upstream: %s token must be a regular file (symlinks forbidden)", agentID)
	}
	f, err := readRoot.Open(name)
	if err != nil {
		return "", fmt.Errorf("upstream: open %s token: %w", agentID, err)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("upstream: fstat %s token: %w", agentID, err)
	}
	if !finfo.Mode().IsRegular() {
		return "", fmt.Errorf("upstream: %s token is not a regular file", agentID)
	}
	if finfo.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("upstream: %s token has insecure permissions %#o (must not be group/other accessible)", agentID, finfo.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return "", fmt.Errorf("upstream: read %s token: %w", agentID, err)
	}
	tok := strings.TrimSpace(string(raw))
	if m.cfg.ServerScopedTokens && tok == "" {
		return "", fmt.Errorf("upstream: empty server-scoped token for %s on server %q", agentID, m.cfg.ServerLabel)
	}
	return tok, nil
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

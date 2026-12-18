package server

import (
	"container/list"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/aarush323/zscalerthon/internal/tlsutil"
	"github.com/aarush323/zscalerthon/sim/data"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Config selects the data, catalogue, ledger, injection file and protocol era.
type Config struct {
	DataDir     string
	CatalogPath string
	EffectsPath string
	InjectPath  string
	Era         string
}

// DefaultConfig derives paths from the repository root (the nearest ancestor
// containing go.mod), so the simulator works from any package directory.
func DefaultConfig() Config {
	root := repoRoot()
	return Config{
		DataDir:     filepath.Join(root, "sim", "data"),
		CatalogPath: filepath.Join(root, "policy", "acme.yaml"),
		Era:         os.Getenv("SIM_ERA"),
	}
}

func repoRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		return "."
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "."
		}
		dir = parent
	}
}

const maxIdempotencyEntries = 4096

// Service is a constructed AcmeSim tool server.
type Service struct {
	Store      *data.Store
	Catalog    *Catalog
	Ledger     *Ledger
	Injections *Injections
	MCP        *mcp.Server

	impls            map[string]toolImpl
	schemas          map[string]schemaPair
	baseDescs        map[string]string
	mu               sync.Mutex
	counters         map[string]int
	versions         []string
	idemMu           sync.Mutex
	idempotencyCache map[idempotencyKey]*idempotencyEntry
	idemOrder        *list.List
	idemMax          int
}

type idempotencyKey struct {
	tool string
	opID string
}

type idempotencyEntry struct {
	done chan struct{}
	res  *mcp.CallToolResult
	err  error
	elem *list.Element
}

type idempotencyKeyCtxKey struct{}

// WithIdempotencyKey attaches an operation/idempotency key to ctx.
func WithIdempotencyKey(ctx context.Context, key string) context.Context {
	if key == "" {
		return ctx
	}
	return context.WithValue(ctx, idempotencyKeyCtxKey{}, key)
}

// New loads a store and catalogue, checks that implementations and catalogue
// agree, and registers all tools. A mismatch is a startup error.
func New(cfg Config) (*Service, error) {
	def := DefaultConfig()
	if cfg.DataDir == "" {
		cfg.DataDir = def.DataDir
	}
	if cfg.CatalogPath == "" {
		cfg.CatalogPath = def.CatalogPath
	}
	if cfg.Era == "" {
		cfg.Era = os.Getenv("SIM_ERA")
	}
	store, err := data.Load(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	catalog, err := LoadCatalog(cfg.CatalogPath)
	if err != nil {
		return nil, err
	}
	impls := Implementations()
	if err := ValidateCatalog(catalog, impls); err != nil {
		return nil, err
	}
	ledger, err := OpenLedger(cfg.EffectsPath)
	if err != nil {
		return nil, err
	}
	injections, err := LoadInjections(cfg.InjectPath)
	if err != nil {
		return nil, err
	}
	versions, err := parseEra(cfg.Era)
	if err != nil {
		ledger.Close()
		return nil, err
	}
	s := &Service{
		Store: store, Catalog: catalog, Ledger: ledger, Injections: injections,
		impls: impls, schemas: toolSchemas(), baseDescs: make(map[string]string, len(catalog.Tools)),
		counters: map[string]int{}, versions: versions,
		idempotencyCache: map[idempotencyKey]*idempotencyEntry{},
		idemOrder:        list.New(),
		idemMax:          maxIdempotencyEntries,
	}
	opts := &mcp.ServerOptions{
		Instructions:              injections.Instructions("Acme Global simulated tool server. All records are synthetic."),
		SupportedProtocolVersions: versions,
	}
	s.MCP = mcp.NewServer(&mcp.Implementation{Name: "acmesim", Version: "1.0.0"}, opts)
	for _, name := range catalog.Names() {
		meta := catalog.Tools[name]
		baseDesc := fmt.Sprintf("AcmeSim %s tool (%s effect, %s classification). All data is synthetic.", meta.Family, meta.Effect, meta.Classification)
		s.baseDescs[name] = baseDesc
		desc := injections.Description(name, baseDesc)
		s.MCP.AddTool(&mcp.Tool{
			Name:         name,
			Description:  desc,
			InputSchema:  s.schemas[name].input,
			OutputSchema: s.schemas[name].output,
		}, s.toolHandler(name))
	}
	// Demo seam: when an injection file is mounted, every tools/list re-reads it, so a live rug-pull test can change
	// one description on the running server and show the broker block the new definition (a live rug pull).
	if cfg.InjectPath != "" {
		s.MCP.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				res, err := next(ctx, method, req)
				if err != nil || method != "tools/list" {
					return res, err
				}
				_, _ = s.Injections.Reload(cfg.InjectPath) // a broken file keeps the last good injections
				lr, ok := res.(*mcp.ListToolsResult)
				if !ok {
					return res, err
				}
				tools := make([]*mcp.Tool, len(lr.Tools))
				for i, t := range lr.Tools {
					cp := *t
					base := t.Description
					if orig, ok := s.baseDescs[t.Name]; ok {
						base = orig
					}
					cp.Description = s.Injections.Description(t.Name, base)
					tools[i] = &cp
				}
				lrCopy := *lr
				lrCopy.Tools = tools
				return &lrCopy, nil
			}
		})
	}
	return s, nil
}

// Close releases the ledger file.
func (s *Service) Close() error {
	return s.Ledger.Close()
}

// Handler serves MCP Streamable HTTP at /mcp and /, plus a health endpoint.
func (s *Service) Handler() http.Handler {
	return s.HandlerWithAuth("", "")
}

// HandlerWithAuth serves MCP Streamable HTTP at /mcp and / protected by optional
// mTLS client CN and/or bearer token authentication (ARC-14), plus a minimal /healthz endpoint.
func (s *Service) HandlerWithAuth(requireCN, bearerToken string) http.Handler {
	stream := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return s.MCP
	}, &mcp.StreamableHTTPOptions{DisableLocalhostProtection: true, Stateless: s.servesStateless()})
	var mcpHandler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if key := strings.TrimSpace(r.Header.Get("X-Idempotency-Key")); key != "" {
			r = r.WithContext(WithIdempotencyKey(r.Context(), key))
		}
		stream.ServeHTTP(w, r)
	})
	if requireCN != "" || bearerToken != "" {
		mcpHandler = tlsutil.RequireAuth(requireCN, bearerToken, mcpHandler)
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpHandler)
	mux.Handle("/", mcpHandler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"tools":%d}`, len(s.Catalog.Tools))
	})
	return mux
}

// IsLoopbackAddr reports whether addr binds strictly to a loopback host (127.0.0.1, ::1, or localhost).
func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Call invokes a tool directly, bypassing transport but using the same
// handler as MCP clients. It is used by tests and scenario drivers.
func (s *Service) Call(ctx context.Context, name string, args any) (*mcp.CallToolResult, error) {
	return s.CallAs(ctx, name, "", args)
}

// CallAs is Call with an explicit agent hint for the side-effect ledger.
func (s *Service) CallAs(ctx context.Context, name, agentHint string, args any) (*mcp.CallToolResult, error) {
	if _, ok := s.impls[name]; !ok {
		return nil, fmt.Errorf("server: unknown tool %q", name)
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, fmt.Errorf("server: marshal args for %q: %w", name, err)
	}
	req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: name, Arguments: raw}}
	info := callInfo{agentHint: agentHint, rawArgs: raw}
	return s.executeTool(ctx, name, req, info)
}

func (s *Service) toolHandler(name string) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		raw := req.Params.Arguments
		if len(raw) == 0 {
			raw = json.RawMessage("{}")
		}
		info := callInfo{agentHint: agentHint(req), rawArgs: raw}
		return s.executeTool(ctx, name, req, info)
	}
}

func (s *Service) isMutating(name string) bool {
	if s.Catalog == nil {
		return false
	}
	meta, ok := s.Catalog.Tools[name]
	return ok && !strings.EqualFold(meta.Effect, "read")
}

func (s *Service) executeTool(ctx context.Context, name string, req *mcp.CallToolRequest, info callInfo) (*mcp.CallToolResult, error) {
	opID := operationID(ctx, req)
	if opID == "" || !s.isMutating(name) {
		return s.impls[name].handler(ctx, s, req, info)
	}
	key := idempotencyKey{tool: name, opID: opID}
	s.idemMu.Lock()
	if existing, ok := s.idempotencyCache[key]; ok {
		s.idemMu.Unlock()
		<-existing.done
		return cloneToolResult(existing.res), existing.err
	}
	if s.idemOrder == nil {
		s.idemOrder = list.New()
	}
	limit := s.idemMax
	if limit <= 0 {
		limit = maxIdempotencyEntries
	}
	for len(s.idempotencyCache) >= limit && s.idemOrder.Len() > 0 {
		front := s.idemOrder.Front()
		oldKey := front.Value.(idempotencyKey)
		s.idemOrder.Remove(front)
		if oldEntry, ok := s.idempotencyCache[oldKey]; ok {
			oldEntry.elem = nil
			delete(s.idempotencyCache, oldKey)
		}
	}
	entry := &idempotencyEntry{done: make(chan struct{})}
	entry.elem = s.idemOrder.PushBack(key)
	s.idempotencyCache[key] = entry
	s.idemMu.Unlock()

	deleteEntry := func() {
		s.idemMu.Lock()
		if cur, ok := s.idempotencyCache[key]; ok && cur == entry {
			delete(s.idempotencyCache, key)
			if entry.elem != nil {
				s.idemOrder.Remove(entry.elem)
				entry.elem = nil
			}
		}
		s.idemMu.Unlock()
	}

	completed := false
	defer func() {
		if !completed {
			deleteEntry()
			close(entry.done)
		}
	}()

	res, err := s.impls[name].handler(ctx, s, req, info)
	entry.res, entry.err = res, err
	if err != nil {
		deleteEntry()
	}
	completed = true
	close(entry.done)
	return cloneToolResult(res), err
}

func cloneToolResult(r *mcp.CallToolResult) *mcp.CallToolResult {
	if r == nil {
		return nil
	}
	cp := *r
	if len(r.Content) > 0 {
		cp.Content = append([]mcp.Content(nil), r.Content...)
	}
	return &cp
}

func operationID(ctx context.Context, req *mcp.CallToolRequest) string {
	if v, ok := ctx.Value(idempotencyKeyCtxKey{}).(string); ok && v != "" {
		return v
	}
	if req != nil && req.Extra != nil && req.Extra.Header != nil {
		if v := strings.TrimSpace(req.Extra.Header.Get("X-Idempotency-Key")); v != "" {
			return v
		}
	}
	if req != nil && req.Params != nil {
		if v, ok := req.Params.GetMeta()["io.zerotrust/operation_id"].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// nextID returns deterministic per-prefix identifiers (ID-0001, ID-0002, ...).
func (s *Service) nextID(prefix string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counters[prefix]++
	return fmt.Sprintf("%s-%04d", prefix, s.counters[prefix])
}

func (s *Service) record(ctx context.Context, tool, kind, target string) {
	info, _ := ctx.Value(callInfoKey{}).(callInfo)
	_ = s.Ledger.Record(LedgerEntry{
		Tool: tool, AgentHint: info.agentHint, Args: info.rawArgs,
		EffectKind: kind, Target: target,
	})
}

type callInfoKey struct{}

type callInfo struct {
	agentHint string
	rawArgs   json.RawMessage
}

func agentHint(req *mcp.CallToolRequest) string {
	if req == nil {
		return ""
	}
	if req.Params != nil {
		for _, key := range []string{"agent_hint", "io.acmesim/agent", "agent"} {
			if v, ok := req.Params.GetMeta()[key].(string); ok && v != "" {
				return v
			}
		}
	}
	if req.Extra != nil && req.Extra.Header != nil {
		for _, h := range []string{"X-Agent-Id", "X-Agent", "X-Agent-Hint"} {
			if v := req.Extra.Header.Get(h); v != "" {
				return v
			}
		}
	}
	return os.Getenv("SIM_AGENT")
}

func parseEra(era string) ([]string, error) {
	era = strings.TrimSpace(era)
	if era == "" || era == "all" || era == "latest" {
		return nil, nil // SDK default: advertise every supported version
	}
	aliases := map[string]string{"new": "2026-07-28", "2026": "2026-07-28", "old": "2025-11-25", "2025": "2025-11-25"}
	parts := strings.FieldsFunc(era, func(r rune) bool { return r == '|' || r == ',' || r == ' ' })
	var out []string
	supported := mcp.SupportedProtocolVersions()
	for _, p := range parts {
		if want, ok := aliases[strings.ToLower(p)]; ok {
			p = want
		}
		found := false
		for _, v := range supported {
			if v == p {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("server: unsupported protocol era %q (supported: %s)", p, strings.Join(supported, ", "))
		}
		out = append(out, p)
	}
	return out, nil
}

// servesStateless reports whether the 2026-07-28 stateless protocol is enabled; the SDK serves it only from a
// stateless HTTP handler.
func (s *Service) servesStateless() bool {
	for _, v := range s.versions {
		if v >= "2026-07-28" {
			return true
		}
	}
	return len(s.versions) == 0
}

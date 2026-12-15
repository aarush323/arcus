package transport

import (
	"net/http"
	"strings"

	"github.com/aarush323/zscalerthon/internal/gateway"
)

// Route binds one multi-MCP upstream server label to its gateway handler and readiness probe.
type Route struct {
	Handler gateway.Handler
	Ready   func() bool
}

// MultiHTTPServer dispatches exact /mcp/{label} endpoints to per-upstream HTTPServer instances,
// preserving all transport security checks (Host, Origin, duplicate headers, TLS client cert
// thumbprint, body budgets, POST/DELETE) while returning 503 only for routes that are not ready.
type MultiHTTPServer struct {
	cfg    HTTPConfig
	routes map[string]multiRoute
}

type multiRoute struct {
	srv   *HTTPServer
	ready func() bool
}

// NewMultiHTTPServer constructs an exact-path dispatcher for multi-MCP mode.
// Each label is mounted at <baseEndpoint>/<label> (default /mcp/<label>).
func NewMultiHTTPServer(cfg HTTPConfig, routes map[string]Route) *MultiHTTPServer {
	base := cfg.Endpoint
	if base == "" {
		base = DefaultEndpoint
	}
	base = strings.TrimRight(base, "/")
	if base == "" {
		base = DefaultEndpoint
	}
	out := make(map[string]multiRoute, len(routes))
	for label, rt := range routes {
		ep := base + "/" + label
		rcfg := cfg
		rcfg.Endpoint = ep
		out[ep] = multiRoute{
			srv:   NewHTTPServer(rcfg, rt.Handler),
			ready: rt.Ready,
		}
	}
	return &MultiHTTPServer{cfg: cfg, routes: out}
}

// Server returns a hardened *http.Server matching HTTPServer.Server() (PROXY D12).
func (m *MultiHTTPServer) Server() *http.Server {
	return &http.Server{
		Addr:              m.cfg.ListenAddr,
		Handler:           m,
		ReadHeaderTimeout: DefaultReadHeaderTimeout,
		IdleTimeout:       DefaultIdleTimeout,
		MaxHeaderBytes:    DefaultMaxHeaderBytes,
	}
}

// ServeHTTP routes exact /mcp/{label} paths and fails closed with 404 on unknown paths
// or 503 on a route whose upstream discovery is not yet ready.
func (m *MultiHTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt, ok := m.routes[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if rt.ready != nil && !rt.ready() {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "upstream route not ready", http.StatusServiceUnavailable)
		return
	}
	rt.srv.ServeHTTP(w, r)
}

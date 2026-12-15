// Package transport implements the downstream Streamable HTTP server, downstream stdio server,
// and the read-only admin listener (/healthz, /readyz, /metrics) per PROXY D3, D12, D15, D17.
package transport

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
)

const (
	// DefaultEndpoint is the MCP Streamable HTTP endpoint path (PROXY D3).
	DefaultEndpoint = "/mcp"
	// DefaultMaxBodyBytes is the downstream HTTP request body cap (1 MiB, PROXY D15).
	DefaultMaxBodyBytes int64 = 1 << 20
	// DefaultBodyReadTimeout is the per-request body read budget (5 s, PROXY D12).
	DefaultBodyReadTimeout = 5 * time.Second
	// DefaultMaxDepth is the JSON nesting limit (PROXY D15).
	DefaultMaxDepth = 64
	// DefaultReadHeaderTimeout is http.Server.ReadHeaderTimeout (PROXY D12).
	DefaultReadHeaderTimeout = 5 * time.Second
	// DefaultIdleTimeout is http.Server.IdleTimeout (PROXY D12).
	DefaultIdleTimeout = 120 * time.Second
	// DefaultMaxHeaderBytes is http.Server.MaxHeaderBytes (64 KiB, PROXY D12).
	DefaultMaxHeaderBytes = 64 << 10
)

// HTTPConfig configures the downstream Streamable HTTP server.
type HTTPConfig struct {
	ListenAddr      string
	Endpoint        string // default "/mcp"
	AllowedOrigins  []string
	AllowedHosts    []string // empty: Host is not checked (PROXY D3)
	MaxBodyBytes    int64    // default 1 MiB
	BodyReadTimeout time.Duration
	MaxDepth        int // default 64
	TokenExtractor  func(*http.Request) (string, error)
	DeleteHandler   func(ctx context.Context, in gateway.Inbound, out gateway.Responder)
	OnPreAuthReject func(reason string)
	Logger          *slog.Logger
}

// HTTPServer enforces PROXY D3 transport rules and dispatches valid MCP messages to a gateway.Handler.
type HTTPServer struct {
	cfg              HTTPConfig
	handler          gateway.Handler
	allowedOrigins   map[string]struct{}
	allowedHostPorts map[string]struct{}
	allowedBareHosts map[string]struct{}
	log              *slog.Logger
}

// NewHTTPServer builds an HTTPServer wrapping handler.
func NewHTTPServer(cfg HTTPConfig, handler gateway.Handler) *HTTPServer {
	if cfg.Endpoint == "" {
		cfg.Endpoint = DefaultEndpoint
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.BodyReadTimeout <= 0 {
		cfg.BodyReadTimeout = DefaultBodyReadTimeout
	}
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = DefaultMaxDepth
	}
	if cfg.TokenExtractor == nil {
		cfg.TokenExtractor = extractBearerHeader
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	origins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, o := range cfg.AllowedOrigins {
		origins[o] = struct{}{}
	}
	hostPorts := make(map[string]struct{}, len(cfg.AllowedHosts))
	bareHosts := make(map[string]struct{}, len(cfg.AllowedHosts))
	for _, h := range cfg.AllowedHosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if _, port, err := net.SplitHostPort(h); err == nil && port != "" {
			hostPorts[strings.ToLower(h)] = struct{}{}
			continue
		}
		if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
			h = h[1 : len(h)-1]
		}
		bareHosts[strings.ToLower(h)] = struct{}{}
	}
	return &HTTPServer{
		cfg:              cfg,
		handler:          handler,
		allowedOrigins:   origins,
		allowedHostPorts: hostPorts,
		allowedBareHosts: bareHosts,
		log:              log,
	}
}

// Server returns a hardened *http.Server per PROXY D12:
// ReadHeaderTimeout=5s, IdleTimeout=120s, MaxHeaderBytes=64KiB, and NO global ReadTimeout/WriteTimeout.
func (s *HTTPServer) Server() *http.Server {
	return &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s,
		ReadHeaderTimeout: DefaultReadHeaderTimeout,
		IdleTimeout:       DefaultIdleTimeout,
		MaxHeaderBytes:    DefaultMaxHeaderBytes,
	}
}

// ServeHTTP handles one downstream HTTP request.
func (s *HTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	receivedAt := time.Now()
	defer func() {
		if rec := recover(); rec != nil {
			s.log.Error("panic recovered in http transport", "panic", rec)
			writeJSONRPCError(w, http.StatusInternalServerError, jsonrpc.ID{}, jsonrpc.NewError(jsonrpc.CodeInternalError, "internal error"))
		}
	}()

	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
		thumb := base64.RawURLEncoding.EncodeToString(sum[:])
		r = r.WithContext(core.WithClientCertThumbprint(r.Context(), thumb))
	}

	if r.URL.Path != s.cfg.Endpoint {
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	case http.MethodPost, http.MethodDelete:
	default:
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	if err := checkDuplicateSecurityHeaders(r.Header); err != nil {
		s.preAuthReject("duplicate_header")
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if origin := r.Header.Get("Origin"); origin != "" {
		if _, ok := s.allowedOrigins[origin]; !ok {
			s.preAuthReject("origin_forbidden")
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
	}

	if len(s.allowedHostPorts) > 0 || len(s.allowedBareHosts) > 0 {
		if !s.hostAllowed(r.Host) {
			s.preAuthReject("host_forbidden")
			http.Error(w, "host not allowed", http.StatusForbidden)
			return
		}
	}

	// Last-Event-ID is intentionally ignored (PROXY D3; 2026-07-28 removed resumability).
	token, _ := s.cfg.TokenExtractor(r)
	mcpHeaders := extractMCPHeaders(r.Header)
	sessionID := mcpHeaders[mcp.HeaderSession]
	traceParent, traceState := extractTraceContext(r.Header)
	resp := &httpResponder{w: w}

	if r.Method == http.MethodDelete {
		in := gateway.Inbound{
			Header:     mcpHeaders,
			HTTP:       true,
			Token:      token,
			SessionID:  sessionID,
			ReceivedAt: receivedAt,
		}
		if s.cfg.DeleteHandler != nil {
			s.cfg.DeleteHandler(r.Context(), in, resp)
			return
		}
		s.handler.Handle(r.Context(), in, resp)
		return
	}

	// POST /mcp
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		s.preAuthReject("unsupported_media_type")
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}

	if accept := r.Header.Get("Accept"); accept != "" && !acceptsSSE(accept) {
		s.log.Debug("downstream Accept header omits text/event-stream", "accept", accept)
	}

	body, status, err := s.readBodyWithBudget(w, r)
	if err != nil {
		s.preAuthReject("body_read_failed")
		w.Header().Set("Connection", "close")
		http.Error(w, err.Error(), status)
		return
	}

	msg, err := jsonrpc.Parse(body, jsonrpc.Limits{
		MaxBytes: int(s.cfg.MaxBodyBytes),
		MaxDepth: s.cfg.MaxDepth,
	})
	if err != nil {
		s.preAuthReject("invalid_jsonrpc")
		writeParseError(w, err)
		return
	}

	in := gateway.Inbound{
		Msg:         msg,
		Header:      mcpHeaders,
		HTTP:        true,
		Token:       token,
		SessionID:   sessionID,
		ReceivedAt:  receivedAt,
		TraceParent: traceParent,
		TraceState:  traceState,
	}
	s.handler.Handle(r.Context(), in, resp)
}

func (s *HTTPServer) readBodyWithBudget(w http.ResponseWriter, r *http.Request) ([]byte, int, error) {
	rc := http.NewResponseController(w)
	deadlineSet := false
	if err := rc.SetReadDeadline(time.Now().Add(s.cfg.BodyReadTimeout)); err == nil {
		deadlineSet = true
	}

	limited := io.LimitReader(r.Body, s.cfg.MaxBodyBytes+1)
	if deadlineSet {
		body, err := io.ReadAll(limited)
		if err != nil {
			if isTimeoutErr(err) {
				return nil, http.StatusRequestTimeout, errors.New("request body read timed out")
			}
			return nil, http.StatusBadRequest, errors.New("failed to read request body")
		}
		if int64(len(body)) > s.cfg.MaxBodyBytes {
			return nil, http.StatusRequestEntityTooLarge, errors.New("request body exceeds size limit")
		}
		_ = rc.SetReadDeadline(time.Time{})
		return body, 0, nil
	}

	// Fallback when ResponseWriter does not support SetReadDeadline (e.g. httptest.ResponseRecorder).
	type readRes struct {
		body []byte
		err  error
	}
	ch := make(chan readRes, 1)
	go func() {
		b, err := io.ReadAll(limited)
		ch <- readRes{body: b, err: err}
	}()
	timer := time.NewTimer(s.cfg.BodyReadTimeout)
	defer timer.Stop()

	select {
	case res := <-ch:
		if res.err != nil {
			if isTimeoutErr(res.err) {
				return nil, http.StatusRequestTimeout, errors.New("request body read timed out")
			}
			return nil, http.StatusBadRequest, errors.New("failed to read request body")
		}
		if int64(len(res.body)) > s.cfg.MaxBodyBytes {
			return nil, http.StatusRequestEntityTooLarge, errors.New("request body exceeds size limit")
		}
		return res.body, 0, nil
	case <-timer.C:
		_ = r.Body.Close()
		return nil, http.StatusRequestTimeout, errors.New("request body read timed out")
	case <-r.Context().Done():
		_ = r.Body.Close()
		return nil, http.StatusRequestTimeout, errors.New("request cancelled")
	}
}

func (s *HTTPServer) preAuthReject(reason string) {
	if s.cfg.OnPreAuthReject != nil {
		s.cfg.OnPreAuthReject(reason)
	}
}

func (s *HTTPServer) hostAllowed(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n/@") {
		return false
	}
	lower := strings.ToLower(raw)
	if _, ok := s.allowedHostPorts[lower]; ok {
		return true
	}
	if len(s.allowedBareHosts) == 0 {
		return false
	}
	host, ok := extractHostname(lower)
	if !ok {
		return false
	}
	_, allowed := s.allowedBareHosts[host]
	return allowed
}

func extractHostname(raw string) (string, bool) {
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		inner := raw[1 : len(raw)-1]
		if ip := net.ParseIP(inner); ip != nil && strings.Contains(inner, ":") {
			return inner, true
		}
		return "", false
	}
	if strings.ContainsAny(raw, ":[]") {
		h, p, err := net.SplitHostPort(raw)
		if err != nil || h == "" || !isValidPort(p) {
			return "", false
		}
		return h, true
	}
	return raw, true
}

func isValidPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n >= 1 && n <= 65535
}

var singleValueSecurityHeaders = []string{
	"Authorization",
	"Origin",
	"Host",
	mcp.HeaderProtocolVersion,
	mcp.HeaderMethod,
	mcp.HeaderName,
	mcp.HeaderSession,
}

func checkDuplicateSecurityHeaders(h http.Header) error {
	for _, k := range singleValueSecurityHeaders {
		if len(h.Values(k)) > 1 {
			return errors.New("duplicate security header: " + k)
		}
	}
	for k, vals := range h {
		if strings.HasPrefix(k, mcp.HeaderParamPrefix) && len(vals) > 1 {
			return errors.New("duplicate security header: " + k)
		}
	}
	return nil
}

func extractMCPHeaders(h http.Header) mcp.Header {
	out := make(mcp.Header)
	for _, k := range []string{mcp.HeaderProtocolVersion, mcp.HeaderMethod, mcp.HeaderName, mcp.HeaderSession} {
		if v := h.Get(k); v != "" {
			out[k] = v
		}
	}
	for k, vals := range h {
		if strings.HasPrefix(k, mcp.HeaderParamPrefix) && len(vals) > 0 {
			out[k] = vals[0]
		}
	}
	return out
}

// extractTraceContext returns the W3C trace context headers (PROXY D17). A repeated traceparent is invalid and
// ignored, as the W3C specification requires; repeated tracestate headers are joined. The gateway parses both
// strictly; oversized values are dropped here.
func extractTraceContext(h http.Header) (traceParent, traceState string) {
	tp := h.Values("Traceparent")
	if len(tp) != 1 || len(tp[0]) > 55 {
		return "", ""
	}
	ts := strings.Join(h.Values("Tracestate"), ",")
	if len(ts) > 512 {
		ts = ""
	}
	return strings.TrimSpace(tp[0]), ts
}

func extractBearerHeader(r *http.Request) (string, error) {
	hdr := r.Header.Get("Authorization")
	if hdr == "" {
		return "", errors.New("missing authorization header")
	}
	scheme, tok, ok := strings.Cut(hdr, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", errors.New("not bearer")
	}
	tok = strings.TrimSpace(tok)
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", errors.New("malformed bearer token")
	}
	return tok, nil
}

func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	return err == nil && strings.EqualFold(mt, "application/json")
}

func acceptsSSE(accept string) bool {
	lower := strings.ToLower(accept)
	return strings.Contains(lower, "text/event-stream") || strings.Contains(lower, "*/*")
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func writeParseError(w http.ResponseWriter, err error) {
	if errors.Is(err, jsonrpc.ErrTooLarge) {
		http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	if errors.Is(err, jsonrpc.ErrBatch) {
		writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.ID{}, jsonrpc.NewError(jsonrpc.CodeInvalidRequest, err.Error()))
		return
	}
	var rpcErr *jsonrpc.Error
	if errors.As(err, &rpcErr) {
		writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.ID{}, rpcErr)
		return
	}
	writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.ID{}, jsonrpc.NewError(jsonrpc.CodeParseError, "parse error"))
}

func writeJSONRPCError(w http.ResponseWriter, status int, id jsonrpc.ID, e *jsonrpc.Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(jsonrpc.ErrorResponse(id, e).Encode())
}

// httpResponder implements gateway.Responder for a single HTTP request.
// Calling Notify switches the response to Server-Sent Events (text/event-stream, X-Accel-Buffering: no).
type httpResponder struct {
	mu         sync.Mutex
	w          http.ResponseWriter
	sseStarted bool
	replied    bool
}

func (r *httpResponder) Notify(ctx context.Context, n *jsonrpc.Message) error {
	if n == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.replied {
		return errors.New("cannot notify after final reply")
	}
	if !r.sseStarted {
		h := r.w.Header()
		h.Set("Content-Type", "text/event-stream")
		h.Set("Cache-Control", "no-cache")
		h.Set("X-Accel-Buffering", "no")
		r.w.WriteHeader(http.StatusOK)
		r.sseStarted = true
	}
	return r.writeSSEFrame(n)
}

func (r *httpResponder) Reply(msg *jsonrpc.Message, status int, headers map[string]string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.replied {
		return nil
	}
	r.replied = true

	if r.sseStarted {
		if msg == nil {
			return nil
		}
		return r.writeSSEFrame(msg)
	}

	h := r.w.Header()
	for k, v := range headers {
		h.Set(k, v)
	}
	if msg == nil {
		if status == 0 {
			status = http.StatusAccepted
		}
		r.w.WriteHeader(status)
		return nil
	}
	h.Set("Content-Type", "application/json")
	if status == 0 {
		status = http.StatusOK
	}
	r.w.WriteHeader(status)
	_, err := r.w.Write(msg.Encode())
	return err
}

func (r *httpResponder) writeSSEFrame(m *jsonrpc.Message) error {
	encoded := m.Encode()
	frame := make([]byte, 0, len("data: ")+len(encoded)+2)
	frame = append(frame, "data: "...)
	frame = append(frame, encoded...)
	frame = append(frame, '\n', '\n')
	if _, err := r.w.Write(frame); err != nil {
		return err
	}
	rc := http.NewResponseController(r.w)
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

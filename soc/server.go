package soc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aarush323/zscalerthon/internal/tlsutil"
)

//go:embed web/index.html
var landingHTML []byte

//go:embed web/console.html
var pageHTML []byte

// assetFS holds the page's self-hosted fonts (Mona Sans, JetBrains Mono; SIL OFL 1.1) and its background plate:
// the container has no internet, so nothing is loaded from a CDN.
//
//go:embed web/assets/*.woff2 web/assets/*.jpg web/assets/*.png
var assetFS embed.FS

var (
	landingCSP = buildCSP(landingHTML)
	pageCSP    = buildCSP(pageHTML)
)

// buildCSP hashes the page's inline script blocks so script-src does not need
// 'unsafe-inline' while the embedded dashboard keeps working unchanged.
func buildCSP(page []byte) string {
	var hashes []string
	rest := page
	for {
		start := bytes.Index(rest, []byte("<script"))
		if start < 0 {
			break
		}
		openEnd := bytes.IndexByte(rest[start:], '>')
		if openEnd < 0 {
			break
		}
		tag := string(rest[start : start+openEnd+1])
		bodyStart := start + openEnd + 1
		closeAt := bytes.Index(rest[bodyStart:], []byte("</script>"))
		if closeAt < 0 {
			break
		}
		body := rest[bodyStart : bodyStart+closeAt]
		if strings.EqualFold(strings.TrimSpace(tag), "<script>") {
			sum := sha256.Sum256(body)
			hashes = append(hashes, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
		}
		rest = rest[bodyStart+closeAt+len("</script>"):]
	}
	scriptSrc := "script-src 'none'"
	if len(hashes) > 0 {
		scriptSrc = "script-src " + strings.Join(hashes, " ")
	}
	return "default-src 'none'; style-src 'unsafe-inline'; " + scriptSrc + "; img-src 'self' data:; font-src 'self'; connect-src 'self'"
}

// Options configures the dashboard process (cmd/zt-soc parses the flags).
type Options struct {
	AuditPath         string
	PubkeyPath        string
	CheckpointDir     string
	WitnessPubkeyPath string
	AnchorDir         string
	MetricsURL        string
	Logger            *slog.Logger
	PollInterval      time.Duration

	TLSCertPath      string
	TLSKeyPath       string
	TLSClientCAPath  string
	AuthToken        string
	AuthTokenPath    string
	OperatorsFile    string
	MetricsCAPath    string
	MetricsCertPath  string
	MetricsKeyPath   string
	MetricsToken     string
	MetricsTokenPath string

	// Policy catalog (optional read-only path to active YAML or DSSE bundle for Agents & Tools registry).
	PolicyPath string

	// Policy studio (optional live policy-as-code editor & DSSE signer).
	EnablePolicyEditor bool
	PolicySignKeyPath  string
	PolicyKeyID        string
	PolicyPubkeyPath   string

	// Approver console (step-up approvals with optional four-eyes and signed receipts).
	EnableApprover       bool
	ApproverSignKeyPath  string
	ApproverKeyID        string
	FourEyesTools        []string
	FourEyesMinRiskMilli int
}

// Server wires the tailer, the in-memory store, the verifier and the HTTP API.
type Server struct {
	operators operatorIndex
	store     *store
	integrity *integrityChecker
	metrics   *metricsFetcher
	approvals *approvalManager
	policyEd  *policyEditor
	catalog   *catalogCache
	opts      Options
	log       *slog.Logger
}

// New constructs a server. It does not touch the audit log until Start.
func New(opts Options) (*Server, error) {
	if opts.AuditPath == "" {
		return nil, errNoAuditPath
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 5 * time.Second
	}
	if (opts.TLSCertPath == "") != (opts.TLSKeyPath == "") {
		return nil, errors.New("soc: TLS cert and key must be set together")
	}
	if opts.TLSClientCAPath != "" && opts.TLSCertPath == "" {
		return nil, errors.New("soc: TLS client CA requires TLS cert and key")
	}
	operators, err := loadOperators(opts)
	if err != nil {
		return nil, err
	}
	authToken, err := resolveToken(opts.AuthToken, opts.AuthTokenPath, "auth token")
	if err != nil {
		return nil, err
	}
	metricsToken, err := resolveToken(opts.MetricsToken, opts.MetricsTokenPath, "metrics token")
	if err != nil {
		return nil, err
	}
	opts.AuthToken = authToken
	opts.MetricsToken = metricsToken
	metrics, err := newMetricsFetcher(opts.MetricsURL, opts.MetricsCAPath, opts.MetricsCertPath, opts.MetricsKeyPath, metricsToken)
	if err != nil {
		return nil, err
	}
	approvals, err := newApprovalManager(opts)
	if err != nil {
		return nil, err
	}
	policyEd, err := newPolicyEditor(opts)
	if err != nil {
		return nil, err
	}
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	feTools := make([]string, 0, len(approvals.fourEyesTools))
	for t := range approvals.fourEyesTools {
		feTools = append(feTools, t)
	}
	return &Server{
		operators: operators,
		store:     newStore(),
		integrity: newIntegrityChecker(opts.AuditPath, opts.PubkeyPath, opts.CheckpointDir, opts.WitnessPubkeyPath, opts.AnchorDir),
		metrics:   metrics,
		approvals: approvals,
		policyEd:  policyEd,
		catalog:   newCatalogCache(opts.PolicyPath, feTools),
		opts:      opts,
		log:       log,
	}, nil
}

func resolveToken(value, path, label string) (string, error) {
	if value != "" || path == "" {
		return value, nil
	}
	tok, err := tlsutil.ReadTokenFile(path)
	if err != nil {
		return "", fmt.Errorf("soc: read %s: %w", label, err)
	}
	return tok, nil
}

// Start launches the read-only tailer and the 5-second refresh loops.
func (s *Server) Start(ctx context.Context) {
	t := newTailer(s.opts.AuditPath, func(line []byte) {
		if r, ok := decodeRecord(line); ok {
			s.store.add(r)
		}
	}, nil)
	go func() {
		if err := t.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			s.log.Warn("audit tail stopped", "err", err.Error())
		}
	}()
	go s.integrity.run(ctx, s.opts.PollInterval)
	go s.metrics.run(ctx, s.opts.PollInterval)
}

// Handler returns the complete HTTP handler (page, SSE, JSON API).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	app := http.NewServeMux()
	app.HandleFunc("/{$}", s.handlePage)
	app.HandleFunc("/console", s.handlePage)
	app.HandleFunc("/events", s.handleEvents)
	app.HandleFunc("GET /api/session", s.handleSession)
	app.HandleFunc("/api/auth-check", s.handleAuthCheck)
	app.HandleFunc("/api/summary", s.handleSummary)
	app.HandleFunc("/api/record/", s.handleRecord)
	app.HandleFunc("/api/catalog", s.handleCatalog)
	app.HandleFunc("GET /api/policy/current", s.handlePolicyCurrent)
	app.HandleFunc("POST /api/policy/validate", s.handlePolicyValidate)
	app.HandleFunc("POST /api/policy/apply", s.requireRole(roleEditor, s.handlePolicyApply))
	app.HandleFunc("POST /api/policy/revert", s.requireRole(roleEditor, s.handlePolicyRevert))
	app.HandleFunc("/api/grafana-dashboard", s.handleGrafanaDashboard)
	app.HandleFunc("POST /api/dlp/redact", s.handleDLPRedact)
	if s.operators != nil {
		// Keep broker credentials out of the operator routes.
		mux.HandleFunc("POST /api/approve", s.handleBrokerApproval)
	} else {
		app.HandleFunc("POST /api/approve", s.handleApprove)
	}
	app.HandleFunc("GET /api/approvals/pending", s.handleApprovalsPending)
	app.HandleFunc("POST /api/approvals/{decision_id}/decide", s.requireRole(roleApprover, s.handleApprovalDecide))
	app.HandleFunc("/assets/", handleAsset)
	mux.Handle("/healthz", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, map[string]string{"status": "ok"})
	}))
	mux.Handle("/", s.requireAuth(app))
	return mux
}

// requireAuth protects the dashboard, API and assets with a bearer token or
// HTTP Basic auth (token as password) when an auth token is configured.
func (s *Server) requireAuth(next http.Handler) http.Handler {
	if s.operators != nil {
		return s.operatorAuth(http.NewCrossOriginProtection().Handler(next))
	}
	token := s.opts.AuthToken
	if token == "" {
		return next
	}
	want := []byte(token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Allow verified mTLS broker client certificate for the broker -> SOC step-up callback.
		if r.Method == http.MethodPost && r.URL.Path == "/api/approve" && r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
			next.ServeHTTP(w, r)
			return
		}
		if tlsutil.CheckBearer(r.Header.Get("Authorization"), token) {
			next.ServeHTTP(w, r)
			return
		}
		if _, pass, ok := r.BasicAuth(); ok && subtle.ConstantTimeCompare([]byte(pass), want) == 1 {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="arcus-soc"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
}

// handleAuthCheck responds 204 once requireAuth succeeds, enabling reverse proxies
// (e.g. Caddy forward_auth) to reuse SOC authentication for Grafana and Prometheus.
func (s *Server) handleAuthCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Run starts background workers and serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context, listen string) error {
	if listen == "" {
		listen = "127.0.0.1:8090"
	}
	var tlsCfg *tls.Config
	if s.opts.TLSCertPath != "" {
		requireClientCert := s.opts.TLSClientCAPath != "" && s.opts.AuthToken == "" && s.operators == nil
		cfg, err := tlsutil.ServerConfig(s.opts.TLSCertPath, s.opts.TLSKeyPath, s.opts.TLSClientCAPath, requireClientCert)
		if err != nil {
			return err
		}
		if s.opts.TLSClientCAPath != "" && !requireClientCert {
			cfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
		tlsCfg = cfg
	}
	s.Start(ctx)
	srv := &http.Server{
		Addr:              listen,
		Handler:           s.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutdownCtx)
		case <-done:
		}
	}()
	var err error
	if tlsCfg != nil {
		err = srv.ListenAndServeTLS("", "")
	} else {
		err = srv.ListenAndServe()
	}
	close(done)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// handlePage serves the landing page at / and the console at /console: one site, one binary.
func (s *Server) handlePage(w http.ResponseWriter, r *http.Request) {
	page := pageHTML
	switch r.URL.Path {
	case "/":
		page = landingHTML
	case "/console":
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	csp := pageCSP
	if r.URL.Path == "/" {
		csp = landingCSP
	}
	w.Header().Set("Content-Security-Policy", csp)
	_, _ = w.Write(page)
}

// handleAsset serves the embedded fonts and images only (no directory listing, no other files).
func handleAsset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/assets/")
	ctype := map[string]string{"woff2": "font/woff2", "jpg": "image/jpeg", "png": "image/png"}[name[strings.LastIndexByte(name, '.')+1:]]
	if name == "" || strings.ContainsAny(name, "/\\") || ctype == "" {
		http.NotFound(w, r)
		return
	}
	b, err := assetFS.ReadFile("web/assets/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(b) // #nosec G705 -- embedded font bytes served as font/woff2 with nosniff, not request data
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	latency := s.metrics.snapshot()
	if s.opts.MetricsURL != "" && !latency.Available {
		if stages := s.store.stagePercentiles(time.Minute); len(stages) > 0 {
			latency.Available = true
			latency.Stages = stages
			latency.AuditWindow = "60s"
		} else if stages := s.store.stagePercentiles(24 * time.Hour); len(stages) > 0 {
			latency.Available = true
			latency.Stages = stages
			latency.AuditWindow = "24h"
		}
	}
	writeJSON(w, s.store.summary(s.integrity.snapshot(), latency))
}

func (s *Server) handleRecord(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw := strings.TrimPrefix(r.URL.Path, "/api/record/")
	seq, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || seq <= 0 {
		http.Error(w, "invalid seq", http.StatusBadRequest)
		return
	}
	rec, ok := s.store.record(seq)
	if !ok {
		http.Error(w, "record not found", http.StatusNotFound)
		return
	}
	writeJSON(w, projectRecord(rec))
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch := s.store.subscribe()
	defer s.store.unsubscribe(ch)
	ach := s.approvals.subscribe()
	defer s.approvals.unsubscribe(ach)

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, ": connected\n\n")
	flusher.Flush()

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case ev := <-ch:
			data, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: decision\ndata: %s\n\n", data); err != nil {
				return
			}
			flusher.Flush()
		case data := <-ach:
			if _, err := fmt.Fprintf(w, "event: approvals\ndata: %s\n\n", data); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(value)
}

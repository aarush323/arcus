package soc

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

//go:embed web/index.html
var landingHTML []byte

//go:embed web/console.html
var pageHTML []byte

// assetFS holds the page's self-hosted fonts (Mona Sans, JetBrains Mono; SIL OFL 1.1) and its background plate:
// the container has no internet, so nothing is loaded from a CDN.
//
//go:embed web/assets/*.woff2 web/assets/*.jpg
var assetFS embed.FS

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
}

// Server wires the tailer, the in-memory store, the verifier and the HTTP API.
type Server struct {
	store     *store
	integrity *integrityChecker
	metrics   *metricsFetcher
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
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Server{
		store:     newStore(),
		integrity: newIntegrityChecker(opts.AuditPath, opts.PubkeyPath, opts.CheckpointDir, opts.WitnessPubkeyPath, opts.AnchorDir),
		metrics:   newMetricsFetcher(opts.MetricsURL),
		opts:      opts,
		log:       log,
	}, nil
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
	mux.HandleFunc("/", s.handlePage)
	mux.HandleFunc("/console", s.handlePage)
	mux.HandleFunc("/events", s.handleEvents)
	mux.HandleFunc("/api/summary", s.handleSummary)
	mux.HandleFunc("/api/record/", s.handleRecord)
	mux.HandleFunc("/assets/", handleAsset)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, map[string]string{"status": "ok"})
	})
	return mux
}

// Run starts background workers and serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context, listen string) error {
	if listen == "" {
		listen = "127.0.0.1:8090"
	}
	s.Start(ctx)
	srv := &http.Server{
		Addr:              listen,
		Handler:           s.Handler(),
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
	err := srv.ListenAndServe()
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
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'")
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
	ctype := map[string]string{"woff2": "font/woff2", "jpg": "image/jpeg"}[name[strings.LastIndexByte(name, '.')+1:]]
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
			latency.Detail = "derived from audited stage_us (no /metrics data)"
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
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, ": connected\n\n")
	flusher.Flush()

	ch := s.store.subscribe()
	defer s.store.unsubscribe(ch)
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

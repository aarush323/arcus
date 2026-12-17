// Command broker is the ZeroTrust MCP security broker. It reads its configuration from the environment
// (PROXY D16), wires the components (ARCHITECTURE §4) and serves MCP over Streamable HTTP or stdio.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/aarush323/zscalerthon/internal/analysis"
	"github.com/aarush323/zscalerthon/internal/approve"
	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/config"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/identity"
	"github.com/aarush323/zscalerthon/internal/logging"
	"github.com/aarush323/zscalerthon/internal/policy"
	"github.com/aarush323/zscalerthon/internal/quarantine"
	"github.com/aarush323/zscalerthon/internal/session"
	"github.com/aarush323/zscalerthon/internal/startup"
	"github.com/aarush323/zscalerthon/internal/telemetry"
	"github.com/aarush323/zscalerthon/internal/tlsutil"
	"github.com/aarush323/zscalerthon/internal/transport"
	"github.com/aarush323/zscalerthon/internal/upstream"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "broker:", err)
		os.Exit(1)
	}
}

func run() error {
	if isSentinelMode() {
		return runSentinel()
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	// TM-41 S2: key material must not be readable by the group or by other users. Check before anything loads a key,
	// so the error names the setting and the mode instead of a later, less specific failure.
	if err := config.CheckKeyModes(cfg.KeyFiles()); err != nil {
		return err
	}
	log := newLogger(cfg.Proxy.LogLevel)
	brokerID := cfg.Proxy.BrokerID
	if brokerID == "" {
		brokerID, _ = os.Hostname()
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	auditor, err := audit.Open(audit.WriterConfig{
		Path: cfg.Audit.Path, KeyPath: cfg.Audit.KeyPath, CheckpointDir: cfg.Audit.CheckpointDir,
		CheckpointRecords: cfg.Audit.CheckpointRecords, CheckpointInterval: cfg.Audit.CheckpointInterval,
		FlushRecords: cfg.Audit.FlushRecords, FlushWait: cfg.Audit.FlushWait, RotateBytes: cfg.Audit.RotateBytes,
		AnchorDir: cfg.Audit.AnchorDir, WitnessSock: cfg.Audit.WitnessSock,
		WitnessPubkeyPath: cfg.Audit.WitnessPubkeyPath, WitnessAnchorReadDir: cfg.Audit.WitnessAnchorReadDir, Format: cfg.Audit.Format,
		IncludeRedactedArgs: cfg.Audit.IncludeRedactedArgs, BrokerID: brokerID, Logger: log,
	})
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	defer func() { _ = auditor.Close(context.Background()) }()

	metrics := telemetry.NewMetrics()
	tracing, err := telemetry.NewTracing(telemetry.TraceConfig{Endpoint: cfg.Telemetry.TraceEndpoint, Encoding: cfg.Telemetry.TraceEncoding,
		Headers: cfg.Telemetry.TraceHeaders, Timeout: cfg.Telemetry.TraceTimeout, ServiceName: cfg.Telemetry.ServiceName, BrokerID: brokerID,
		Version: audit.DefaultProductVersion, Sampler: cfg.Telemetry.Sampler, SamplerArg: cfg.Telemetry.SamplerArg})
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = tracing.Shutdown(sctx)
	}()
	if tracing.Tracer != nil {
		log.Info("tracing enabled", "otlp_endpoint", redactURL(cfg.Telemetry.TraceEndpoint), "sampler", cfg.Telemetry.Sampler)
	}

	onReload := func(rec core.PolicyReloadRecord) {
		result := "ok"
		if rec.Error != "" {
			result = "failed"
		}
		metrics.PolicyReload(result)
		if _, err := auditor.Append(context.Background(), core.AuditInput{Kind: core.KindPolicyReload, EventType: reloadEvent(rec), At: time.Now(), PolicyReload: &rec,
			PolicyVersion: rec.NewVersion, PolicyDigest: rec.NewDigest}); err != nil {
			metrics.AuditAppendFailed()
		}
	}
	store, _, err := policy.NewStore(policy.StoreConfig{Path: cfg.Policy.Path, PubkeyPath: cfg.Policy.PubkeyPath,
		PollInterval: cfg.Policy.PollInterval, AllowUnsigned: cfg.Policy.AllowUnsigned,
		MinVersion: auditor.MaxPolicyVersion(), MinVersionDigest: auditor.MaxPolicyDigest(), OnReload: onReload})
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	go func() {
		if err := store.WatchSignals(ctx); err != nil && !errors.Is(err, context.Canceled) {
			log.Error("policy watch stopped", "err", err.Error())
		}
	}()

	verifier, err := identity.NewVerifierFromConfig(cfg.Identity)
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	jwksPoll := cfg.Policy.PollInterval
	if jwksPoll <= 0 {
		jwksPoll = 5 * time.Second
	}
	go func() {
		err := verifier.WatchSignals(ctx, jwksPoll, func(count int, reloadErr error) {
			if reloadErr != nil {
				log.Error("jwks reload failed", "err", reloadErr.Error())
				if _, aerr := auditor.Append(context.Background(), core.AuditInput{
					Kind: core.KindMCPEvent, EventType: "jwks_reload_failed", At: time.Now(),
				}); aerr != nil {
					metrics.AuditAppendFailed()
				}
				return
			}
			log.Info("jwks reloaded", "keys", count)
			if _, aerr := auditor.Append(context.Background(), core.AuditInput{
				Kind: core.KindMCPEvent, EventType: "jwks_reloaded", At: time.Now(),
			}); aerr != nil {
				metrics.AuditAppendFailed()
			}
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			log.Error("jwks watch stopped", "err", err.Error())
		}
	}()
	stack, err := analysis.Build(analysis.Config{
		ModelsDir:               cfg.Detect.ModelsDir,
		ORTLibDir:               cfg.Detect.ORTLibDir,
		ArtefactsDir:            cfg.Detect.ArtefactsDir,
		TablesPath:              cfg.Detect.DecideTablesPath,
		Detectors:               cfg.Detect.Detectors,
		ClassifierWorkers:       cfg.Detect.ClassifierWorkers,
		ClassifierIntraOp:       cfg.Detect.ClassifierIntraOp,
		ClassifierBudget:        cfg.Detect.ClassifierBudget,
		ClassifierCascadeThresh: cfg.Detect.ClassifierCascadeThreshold,
		RequireClassifier:       cfg.Proxy.StrictMode,
	}, log)
	if err != nil {
		return err
	}
	defer stack.Close()
	tables, det := stack.Tables, stack.Detect
	snap := store.Current()
	sessions := session.New(session.Params{TaintTTL: snap.Global.TaintTTL, UntrustedTTL: tables.UntrustedTTL.Duration,
		UntrustedCleanCalls: tables.UntrustedCleanCalls, PriorAlpha: tables.Trust.PriorAlpha, PriorBeta: tables.Trust.PriorBeta,
		Forget: tables.Trust.Forget}, time.Now)
	quar, err := quarantine.Open(cfg.Proxy.QuarantineDir, cfg.Proxy.QuarantineMaxBytes)
	if err != nil {
		return err
	}
	defer func() { _ = quar.Close() }()
	var approver gateway.Approver = approve.Deny{}
	if cfg.Proxy.Approver == "sandbox" {
		httpApprover, err := approve.NewHTTPWithConfig(approve.HTTPConfig{
			URL:           cfg.Proxy.ApproverURL,
			PubkeyPath:    cfg.Proxy.ApproverPubkeyPath,
			CAPath:        cfg.Proxy.ApproverCAPath,
			CertPath:      cfg.Proxy.ApproverCertPath,
			KeyPath:       cfg.Proxy.ApproverKeyPath,
			RequireSigned: cfg.Proxy.ApproverPubkeyPath != "",
		})
		if err != nil {
			return fmt.Errorf("approver: %w", err)
		}
		approver = httpApprover
	}

	var (
		singleGW   *gateway.Gateway
		routeGWs   map[string]*gateway.Gateway
		readyCheck func() bool
		closeUps   func()
	)
	if len(cfg.Proxy.Upstreams) > 0 {
		ups, closer, err := newMultiUpstreams(cfg, log)
		if err != nil {
			return fmt.Errorf("upstreams: %w", err)
		}
		closeUps = closer
		defer closeUps()

		sharedLimits := gateway.NewLimiter(cfg.Proxy.MaxInflight, cfg.Proxy.MaxInflightAgent)
		sharedFlagged := gateway.NewFlaggedSet()
		sharedSessions := gateway.NewSessionQuota(cfg.Proxy.MaxSessions, cfg.Proxy.MaxSessionsAgent)
		decEng := decide.New(tables)
		routeGWs = make(map[string]*gateway.Gateway, len(ups))
		for label, up := range ups {
			routeGWs[label] = gateway.New(gateway.Deps{
				Auth: verifier, Policy: store, Detect: det, Decide: decEng, Sessions: sessions, Audit: auditor,
				Upstream: up, Approver: approver, Quarantine: quar, Log: log, BrokerID: brokerID, CallTimeout: cfg.Proxy.CallTimeout,
				ApproverTimeout: cfg.Proxy.ApproverTimeout,
				MaxInflight:     cfg.Proxy.MaxInflight, MaxInflightPerAgent: cfg.Proxy.MaxInflightAgent,
				MaxSessions: cfg.Proxy.MaxSessions, MaxSessionsPerPrincipal: cfg.Proxy.MaxSessionsAgent,
				SessionIdleTTL:      cfg.Proxy.SessionIdleTTL,
				IncludeRedactedArgs: cfg.Audit.IncludeRedactedArgs,
				Artefacts:           stack.Digests, Tracer: tracing.Tracer, Metrics: metrics, Purify: cfg.Detect.Purify,
				UpstreamLabel: label, MultiMCP: true, SharedLimits: sharedLimits, SharedFlagged: sharedFlagged,
				SharedSessions: sharedSessions,
			})
		}
		pinTimeout := min(cfg.Proxy.CallTimeout, 10*time.Second)
		go func() {
			pinStartupBounded(ctx, routeGWs, pinTimeout, 4, log)
			retryUnreadyRoutes(ctx, routeGWs, pinTimeout, log)
		}()
		readyCheck = func() bool {
			if store.Current() == nil || !auditor.Healthy() {
				return false
			}
			for _, g := range routeGWs {
				if g.Ready() {
					return true
				}
			}
			return false
		}
	} else {
		up, closer, err := newUpstream(cfg, log)
		if err != nil {
			return fmt.Errorf("upstream: %w", err)
		}
		closeUps = closer
		defer closeUps()

		singleGW = gateway.New(gateway.Deps{
			Auth: verifier, Policy: store, Detect: det, Decide: decide.New(tables), Sessions: sessions, Audit: auditor,
			Upstream: up, Approver: approver, Quarantine: quar, Log: log, BrokerID: brokerID, CallTimeout: cfg.Proxy.CallTimeout,
			ApproverTimeout: cfg.Proxy.ApproverTimeout,
			MaxInflight:     cfg.Proxy.MaxInflight, MaxInflightPerAgent: cfg.Proxy.MaxInflightAgent,
			MaxSessions: cfg.Proxy.MaxSessions, MaxSessionsPerPrincipal: cfg.Proxy.MaxSessionsAgent,
			SessionIdleTTL:      cfg.Proxy.SessionIdleTTL,
			IncludeRedactedArgs: cfg.Audit.IncludeRedactedArgs,
			Artefacts:           stack.Digests, Tracer: tracing.Tracer, Metrics: metrics, Purify: cfg.Detect.Purify,
			UpstreamLabel: cfg.Policy.UpstreamLabel,
		})

		// PROXY D10, THREAT_MODEL TM-08: pin every definition before /readyz turns true, so no agent is served a tool
		// description, schema text or icon that was not scanned and pinned first.
		{
			pctx, cancel := context.WithTimeout(ctx, cfg.Proxy.CallTimeout)
			err := singleGW.PinStartup(pctx)
			cancel()
			if err != nil {
				log.Warn("startup pin fetch incomplete; the tools not pinned stay unusable", "err", err.Error())
			}
		}
		readyCheck = singleGW.Ready
	}

	// Readiness has two parts: the conditions that hold for the whole process lifetime (policy loaded, audit writer
	// healthy) and the one-time ML warm-up that follows (PROXY D17, internal/startup).
	ready := startup.New(readyCheck)
	var adminTLSCfg *tls.Config
	if cfg.Proxy.AdminTLSCertPath != "" && cfg.Proxy.AdminTLSKeyPath != "" {
		adminTLSCfg, err = tlsutil.ServerConfig(cfg.Proxy.AdminTLSCertPath, cfg.Proxy.AdminTLSKeyPath, cfg.Proxy.AdminTLSClientCAPath, false)
		if err != nil {
			return fmt.Errorf("admin tls: %w", err)
		}
	}
	var adminToken string
	if cfg.Proxy.AdminTokenPath != "" {
		adminToken, err = tlsutil.ReadTokenFile(cfg.Proxy.AdminTokenPath)
		if err != nil {
			return fmt.Errorf("admin token: %w", err)
		}
	}
	admin := transport.NewAdminServerWithAuth(cfg.Proxy.AdminAddr, ready.Ready, metrics, adminTLSCfg, adminToken)
	go func() {
		if admin.TLSConfig != nil {
			_ = admin.ListenAndServeTLS("", "")
			return
		}
		_ = admin.ListenAndServe()
	}()
	defer func() { _ = admin.Close() }()

	// Warm the ML detectors before /readyz may answer 200 (DETECT §10, PROXY D17). A cold classifier misses its
	// 700 ms budget on the first result and turns an ordinary ALLOW into an availability floor (PROXY D12, D14), so
	// the admin listener starts first specifically so a poller sees 503 "not_ready" while the models warm.
	if err := ready.Warm(func() error { return warmUp(ctx, stack, log) }); err != nil {
		return err
	}

	if cfg.Proxy.Downstream == "stdio" {
		srv := transport.NewStdioServer(transport.StdioConfig{StaticToken: cfg.Proxy.AgentTokenFromEnv, Logger: log}, os.Stdin, os.Stdout, singleGW)
		return srv.Serve(ctx)
	}
	httpCfg := transport.HTTPConfig{
		ListenAddr: cfg.Proxy.ListenAddr, AllowedOrigins: cfg.Proxy.AllowedOrigins, AllowedHosts: cfg.Proxy.AllowedHosts,
		TokenExtractor: func(r *http.Request) (string, error) { return identity.ExtractBearer(r.Header.Get("Authorization")) },
		Logger:         log,
	}
	var httpSrv *http.Server
	if len(routeGWs) > 0 {
		routes := make(map[string]transport.Route, len(routeGWs))
		for label, g := range routeGWs {
			gw := g
			routes[label] = transport.Route{Handler: gw, Ready: gw.Ready}
		}
		httpSrv = transport.NewMultiHTTPServer(httpCfg, routes).Server()
	} else {
		httpSrv = transport.NewHTTPServer(httpCfg, singleGW).Server()
	}
	// TLS is terminated here when a deployment supplies a certificate and key (PROXY D12). The key is one of the
	// files config.CheckKeyModes gated above.
	tlsEnabled := cfg.Proxy.TLSCertPath != "" && cfg.Proxy.TLSKeyPath != ""
	if tlsEnabled {
		tlsCfg, err := tlsutil.ServerConfig(cfg.Proxy.TLSCertPath, cfg.Proxy.TLSKeyPath, cfg.Proxy.TLSClientCAPath, cfg.Proxy.TLSRequireClientCert)
		if err != nil {
			return fmt.Errorf("downstream tls: %w", err)
		}
		httpSrv.TLSConfig = tlsCfg
	}
	errc := make(chan error, 1)
	go func() {
		if tlsEnabled {
			errc <- httpSrv.ListenAndServeTLS("", "")
			return
		}
		errc <- httpSrv.ListenAndServe()
	}()
	log.Info("broker ready", "listen", cfg.Proxy.ListenAddr, "policy_version", snap.BundleVersion, "tls", tlsEnabled)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), cfg.Proxy.ShutdownGrace)
	defer cancel()
	return httpSrv.Shutdown(shutdown)
}

// warmUpTimeout bounds the warm-up, so a model that loads but hangs in its first inference is a startup error with a
// duration in the log rather than a container that never becomes ready (PROXY D17). A warm sweep of every shape takes
// a few seconds on 4 vCPU; this ceiling only catches a broken session.
const warmUpTimeout = 2 * time.Minute

// warmUp runs the ML warm-up and logs how long it took (DETECT §10). The duration is logged even when the warm-up
// fails, because that is the number an operator needs to see while /readyz stays at 503 (PROXY D17).
func warmUp(ctx context.Context, stack *analysis.Stack, log *slog.Logger) error {
	ctx, cancel := context.WithTimeout(ctx, warmUpTimeout)
	defer cancel()
	start := time.Now()
	err := stack.Detect.Warm(ctx)
	took := time.Since(start).Round(time.Millisecond).String()
	switch {
	case err != nil:
		log.Error("detector warm-up failed; the broker will not report ready", "warmup", took, "err", err.Error())
		return fmt.Errorf("detector warm-up: %w", err)
	case stack.Classifier == nil && stack.Embedder == nil:
		log.Info("no ML detectors to warm up; deterministic detectors only", "warmup", took)
	default:
		log.Info("detector warm-up finished", "warmup", took, "classifier", stack.Classifier != nil, "embedder", stack.Embedder != nil)
	}
	return nil
}

func newMultiUpstreams(cfg *config.Config, log *slog.Logger) (map[string]gateway.Upstream, func(), error) {
	var tlsCfg *tls.Config
	if cfg.Proxy.UpstreamCAPath != "" || cfg.Proxy.UpstreamCertPath != "" || cfg.Proxy.UpstreamKeyPath != "" {
		var err error
		tlsCfg, err = tlsutil.ClientConfig(cfg.Proxy.UpstreamCAPath, cfg.Proxy.UpstreamCertPath, cfg.Proxy.UpstreamKeyPath, "")
		if err != nil {
			return nil, nil, fmt.Errorf("upstream tls: %w", err)
		}
	}
	out := make(map[string]gateway.Upstream, len(cfg.Proxy.Upstreams))
	clients := make([]*upstream.MultiClient, 0, len(cfg.Proxy.Upstreams))
	labels := make([]string, 0, len(cfg.Proxy.Upstreams))
	for label := range cfg.Proxy.Upstreams {
		labels = append(labels, label)
	}
	slices.Sort(labels)
	for _, label := range labels {
		c, err := upstream.NewMultiClient(upstream.MultiConfig{
			URL:                cfg.Proxy.Upstreams[label],
			TokenDir:           cfg.Proxy.UpstreamTokenDir,
			ServerLabel:        label,
			ServerScopedTokens: true,
			TLSConfig:          tlsCfg,
			Log:                log,
		})
		if err != nil {
			for _, built := range clients {
				built.CloseIdleConnections()
			}
			return nil, nil, fmt.Errorf("upstream %q: %w", label, err)
		}
		out[label] = c
		clients = append(clients, c)
	}
	return out, func() {
		for _, c := range clients {
			c.CloseIdleConnections()
		}
	}, nil
}

// pinStartupBounded runs startup tool discovery across all multi-MCP routes with bounded parallelism
// so unreachable servers cannot block startup linearly across 100 routes.
func pinStartupBounded(ctx context.Context, routes map[string]*gateway.Gateway, perRouteTimeout time.Duration, maxConc int, log *slog.Logger) {
	if perRouteTimeout <= 0 {
		perRouteTimeout = 10 * time.Second
	}
	if maxConc <= 0 {
		maxConc = 4
	}
	labels := make([]string, 0, len(routes))
	for label := range routes {
		labels = append(labels, label)
	}
	slices.Sort(labels)
	sem := make(chan struct{}, maxConc)
	var wg sync.WaitGroup
	for _, label := range labels {
		gw := routes[label]
		wg.Add(1)
		go func(label string, gw *gateway.Gateway) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			pctx, cancel := context.WithTimeout(ctx, perRouteTimeout)
			err := gw.PinStartup(pctx)
			cancel()
			if err != nil {
				log.Warn("multi-mcp startup pin fetch incomplete; route stays 503 until discovery succeeds", "server", label, "err", err.Error())
			}
		}(label, gw)
	}
	wg.Wait()
}

func retryUnreadyRoutes(ctx context.Context, routes map[string]*gateway.Gateway, perRouteTimeout time.Duration, log *slog.Logger) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pending := make(map[string]*gateway.Gateway)
			for label, gw := range routes {
				if !gw.Ready() {
					pending[label] = gw
				}
			}
			if len(pending) == 0 {
				continue
			}
			pinStartupBounded(ctx, pending, perRouteTimeout, 4, log)
		}
	}
}

func newUpstream(cfg *config.Config, log *slog.Logger) (gateway.Upstream, func(), error) {
	if cfg.Proxy.UpstreamURL != "" {
		var tlsCfg *tls.Config
		if cfg.Proxy.UpstreamCAPath != "" || cfg.Proxy.UpstreamCertPath != "" || cfg.Proxy.UpstreamKeyPath != "" {
			var err error
			tlsCfg, err = tlsutil.ClientConfig(cfg.Proxy.UpstreamCAPath, cfg.Proxy.UpstreamCertPath, cfg.Proxy.UpstreamKeyPath, "")
			if err != nil {
				return nil, nil, fmt.Errorf("upstream tls: %w", err)
			}
		}
		// Per-agent HTTP upstream isolation (TM-21 S2, TM-24 P1): one client, connection pool, breaker and
		// credential per principal. With no ZT_UPSTREAM_TOKEN_DIR the shared credential applies to every agent,
		// exactly the previous behaviour; the remaining shared-credential risk is documented in THREAT_MODEL.md.
		c, err := upstream.NewMultiClient(upstream.MultiConfig{URL: cfg.Proxy.UpstreamURL,
			SharedTokenPath: cfg.Proxy.UpstreamTokenPath, TokenDir: cfg.Proxy.UpstreamTokenDir,
			TLSConfig: tlsCfg, Log: log})
		if err != nil {
			return nil, nil, err
		}
		return c, c.CloseIdleConnections, nil
	}
	c, err := upstream.NewStdioClient(upstream.StdioConfig{Cmd: cfg.Proxy.UpstreamCmd, EnvPassthrough: cfg.Proxy.UpstreamEnvPass, Logger: log})
	if err != nil {
		return nil, nil, err
	}
	return c, func() { _ = c.Close() }, nil
}

// redactURL drops any userinfo and query from a URL before it is logged.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable)"
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}

func reloadEvent(rec core.PolicyReloadRecord) string {
	switch {
	case rec.Error != "":
		return "policy_reload_failed"
	case rec.PrivilegeChange == "expanded":
		return "policy_privilege_expanded"
	}
	return "policy_reloaded"
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(logging.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: l})))
}

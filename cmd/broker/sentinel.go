package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/aarush323/zscalerthon/internal/analysis"
	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/config"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/policy"
	"github.com/aarush323/zscalerthon/internal/sandbox"
	"github.com/aarush323/zscalerthon/internal/session"
)

func isSentinelMode() bool {
	return os.Getenv("SENTINEL_CATALOG_DIR") != "" || os.Getenv("SENTINEL_BROKER_TOKEN") != ""
}

func runSentinel() error {
	log := newLogger(envOr("ZT_LOG_LEVEL", "info"))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	auditPath := envOr("SENTINEL_AUDIT_PATH", envOr("ZT_AUDIT_PATH", "/tmp/sentinel-audit.jsonl"))
	auditKeyPath := envOr("SENTINEL_AUDIT_KEY_PATH", auditPath+".key")
	auditPriv, err := sandbox.LoadOrCreateAuditKey(auditKeyPath)
	if err != nil {
		return fmt.Errorf("sentinel audit key: %w", err)
	}
	auditor, err := audit.NewSandboxWriter(auditPath, auditPriv)
	if err != nil {
		return fmt.Errorf("sentinel audit: %w", err)
	}
	defer func() { _ = auditor.Close() }()

	catDir := os.Getenv("SENTINEL_CATALOG_DIR")
	cat, err := sandbox.NewCatalog(catDir)
	if err != nil {
		return fmt.Errorf("sentinel catalog: %w", err)
	}
	cat.SetOnReload(func(file string) {
		reason := fmt.Sprintf("catalog file reloaded: %s", file)
		log.Info("sentinel catalog reloaded", "file", file)
		if _, werr := auditor.Write(audit.SandboxRecord{
			Agent:    "broker",
			Tool:     "catalog.reload",
			Decision: "MONITOR",
			Reason:   reason,
			Resource: file,
		}); werr != nil {
			log.Warn("sentinel audit write failed on catalog reload", "err", werr.Error())
		}
	})

	policyPath := firstExisting(
		os.Getenv("SENTINEL_POLICY_PATH"),
		os.Getenv("ZT_POLICY_PATH"),
		"/etc/zt/policy/sentinel.yaml",
		"policy/sentinel.yaml",
	)
	if policyPath == "" {
		return errors.New("sentinel policy: could not locate sentinel.yaml")
	}
	policyPubkeyPath := strings.TrimSpace(os.Getenv("SENTINEL_POLICY_PUBKEY_PATH"))
	policySHA256 := strings.TrimSpace(os.Getenv("SENTINEL_POLICY_SHA256"))
	if policyPubkeyPath != "" {
		if err := config.CheckKeyModes([]config.KeyFile{{
			Setting: "SENTINEL_POLICY_PUBKEY_PATH",
			Path:    policyPubkeyPath,
			Secret:  false,
		}}); err != nil {
			return fmt.Errorf("sentinel policy pubkey: %w", err)
		}
	}
	if policySHA256 != "" {
		if err := sandbox.VerifyPolicySHA256(policyPath, policySHA256); err != nil {
			return fmt.Errorf("sentinel policy: %w", err)
		}
	}
	allowUnsigned := policyPubkeyPath == ""
	pollInterval := 2 * time.Second
	if policyPubkeyPath == "" && policySHA256 != "" {
		// Static SHA-256 pin without a signing keyring: disable unsigned live reloads.
		pollInterval = 0
	}
	if policyPubkeyPath == "" && policySHA256 == "" {
		log.Warn("sentinel policy verification disabled; running with unsigned policy (set SENTINEL_POLICY_PUBKEY_PATH or SENTINEL_POLICY_SHA256 to enforce integrity)", "policy", policyPath)
	}
	store, _, err := policy.NewStore(policy.StoreConfig{
		Path:          policyPath,
		PubkeyPath:    policyPubkeyPath,
		PollInterval:  pollInterval,
		AllowUnsigned: allowUnsigned,
		OnReload: func(rec core.PolicyReloadRecord) {
			if rec.OldVersion == 0 && rec.Error == "" {
				return // initial startup load
			}
			decision := "MONITOR"
			reason := fmt.Sprintf("policy reloaded: v%d -> v%d (trigger=%s digest=%s)", rec.OldVersion, rec.NewVersion, rec.Trigger, rec.NewDigest)
			if rec.Error != "" {
				decision = "BLOCK"
				reason = fmt.Sprintf("policy reload rejected (trigger=%s): %s", rec.Trigger, rec.Error)
			}
			log.Info("sentinel policy reload", "decision", decision, "reason", reason)
			if _, werr := auditor.Write(audit.SandboxRecord{
				Agent:    "broker",
				Tool:     "policy.reload",
				Decision: decision,
				Reason:   reason,
				Resource: policyPath,
			}); werr != nil {
				log.Warn("sentinel audit write failed on policy reload", "err", werr.Error())
			}
		},
	})
	if err != nil {
		return fmt.Errorf("sentinel policy: %w", err)
	}
	if pollInterval > 0 || policyPubkeyPath != "" {
		sighup := make(chan os.Signal, 2)
		signal.Notify(sighup, syscall.SIGHUP)
		defer signal.Stop(sighup)
		go func() { _ = store.Watch(ctx, sighup) }()
	}

	// Load ML stack if models/artefacts exist; fall back cleanly to deterministic+embedding in lightweight dev runs.
	modelsDir := firstExisting(os.Getenv("ZT_MODELS_DIR"), "/opt/zt/models")
	artDir := firstExisting(os.Getenv("ZT_ARTEFACTS_DIR"), "/opt/zt/artefacts/detect", "deploy/artefacts/detect")
	ortDir := firstExisting(os.Getenv("ZT_ORT_LIB_DIR"), "/usr/lib")
	tablesPath := os.Getenv("ZT_DECIDE_TABLES_PATH")
	var detEng *detect.Engine
	tables := decide.DefaultTables()
	if modelsDir != "" {
		cascadeThresh := 0.0
		if raw := strings.TrimSpace(os.Getenv("ZT_CLASSIFIER_CASCADE_THRESHOLD")); raw != "" {
			if f, ferr := strconv.ParseFloat(raw, 64); ferr == nil && f >= 0 && f <= 1 {
				cascadeThresh = f
			}
		}
		stack, berr := analysis.Build(analysis.Config{
			Detectors:               splitCSV(envOr("ZT_DETECTORS", "all")),
			ModelsDir:               modelsDir,
			ORTLibDir:               ortDir,
			ArtefactsDir:            artDir,
			TablesPath:              tablesPath,
			ClassifierCascadeThresh: cascadeThresh,
		}, log)
		if berr != nil {
			log.Warn("sentinel: full ML build unavailable, using deterministic detectors", "err", berr.Error())
		} else {
			defer stack.Close()
			detEng, tables = stack.Detect, stack.Tables
			if err := detEng.Warm(ctx); err != nil {
				log.Warn("sentinel: detector warmup failed", "err", err.Error())
			}
		}
	}
	if detEng == nil {
		detEng, err = detect.New(detect.Options{Detectors: splitCSV(envOr("ZT_DETECTORS", "all"))})
		if err != nil {
			return fmt.Errorf("sentinel detect: %w", err)
		}
	}
	decEng := decide.New(tables)
	snap := store.Current()
	sessions := session.New(session.Params{
		TaintTTL:            snap.Global.TaintTTL,
		UntrustedTTL:        tables.UntrustedTTL.Duration,
		UntrustedCleanCalls: tables.UntrustedCleanCalls,
		PriorAlpha:          tables.Trust.PriorAlpha,
		PriorBeta:           tables.Trust.PriorBeta,
		Forget:              tables.Trust.Forget,
	}, time.Now)
	upstreamURL := envOr("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp")
	approverURL := envOr("SENTINEL_APPROVER_URL", "http://127.0.0.1:8102/approve")
	brokerToken := os.Getenv("SENTINEL_BROKER_TOKEN")

	b, err := sandbox.NewBroker(sandbox.BrokerConfig{
		Catalog:     cat,
		Policy:      store,
		Detect:      detEng,
		Decide:      decEng,
		Sessions:    sessions,
		Audit:       auditor,
		UpstreamURL: upstreamURL,
		BrokerToken: brokerToken,
		ApproverURL: approverURL,
		CallTimeout: 28 * time.Second,
		Logger:      log,
	})
	if err != nil {
		return err
	}
	if err := b.InitUpstream(ctx, 60*time.Second); err != nil {
		return err
	}

	host := envOr("SENTINEL_BROKER_HOST", "0.0.0.0")
	port := envOr("SENTINEL_BROKER_PORT", "8200")
	addr := host + ":" + port
	srv := &http.Server{
		Addr:              addr,
		Handler:           b,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("sentinel broker listening", "addr", addr, "upstream", upstreamURL, "audit", auditPath, "policy", policyPath)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func firstExisting(paths ...string) string {
	for _, p := range paths {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil { // #nosec G703 -- operator startup config path
			return p
		}
	}
	return ""
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

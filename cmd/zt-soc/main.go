// Command zt-soc serves the read-only SOC dashboard (techspec/SOC.md).
// It tails a redacted audit log and never talks to the broker's request path.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/aarush323/zscalerthon/soc"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "zt-soc:", err)
		os.Exit(1)
	}
}

func defaultListen() string {
	if v := os.Getenv("SOC_LISTEN_ADDR"); v != "" {
		return v
	}
	return "127.0.0.1:8090"
}

func run() error {
	fs := flag.NewFlagSet("zt-soc", flag.ContinueOnError)
	listen := fs.String("listen", defaultListen(), "address to serve (SOC_LISTEN_ADDR)")
	auditPath := fs.String("audit", "", "path to the active audit.jsonl (read-only)")
	pubkey := fs.String("pubkey", "", "audit public keyring for chain verification")
	checkpoints := fs.String("checkpoints", "", "checkpoint directory (default: <audit dir>/checkpoints)")
	witnessPubkey := fs.String("witness-pubkey", "", "witness public keyring for cosignature verification")
	anchorDir := fs.String("anchor-dir", "", "witness-owned anchor directory for checkpoint anchoring")
	metricsURL := fs.String("metrics-url", "", "broker read-only /metrics URL (optional)")
	tlsCert := fs.String("tls-cert", "", "TLS server certificate PEM path")
	tlsKey := fs.String("tls-key", "", "TLS server private key PEM path")
	tlsClientCA := fs.String("tls-client-ca", "", "CA bundle for mTLS client certificate verification")
	operatorsFile := fs.String("operators-file", "", "private JSON operator list (requires TLS, mutually exclusive with --auth-token-file)")
	authTokenFile := fs.String("auth-token-file", "", "file containing the dashboard bearer/Basic auth token")
	metricsCA := fs.String("metrics-ca", "", "CA bundle for verifying the broker /metrics TLS certificate")
	metricsCert := fs.String("metrics-cert", "", "client certificate PEM for broker /metrics mTLS")
	metricsKey := fs.String("metrics-key", "", "client private key PEM for broker /metrics mTLS")
	metricsTokenFile := fs.String("metrics-token-file", "", "file containing the bearer token for broker /metrics")
	policyPath := fs.String("policy", os.Getenv("SOC_POLICY_PATH"), "optional path to active policy YAML/DSSE bundle for the read-only Agents & Tools registry")
	enablePolicyEditor := fs.Bool("enable-policy-editor", false, "enable the live Policy-as-Code studio endpoints (POST /api/policy/apply, /api/policy/revert)")
	policySignKey := fs.String("policy-sign-key", "", "Ed25519 private key path used to DSSE-sign policy updates")
	policyKeyID := fs.String("policy-key-id", "soc-policy", "key id written into DSSE-signed policy envelopes")
	policyPubkey := fs.String("policy-pubkey", "", "optional policy public keyring JSON path for DSSE verification")
	enableApprover := fs.Bool("enable-approver", false, "enable the interactive step-up approval console (POST /api/approve, /api/approvals/...)")
	approverSignKey := fs.String("approver-sign-key", "", "Ed25519 private key (PKCS8 PEM, base64 or hex) used to sign approval receipts")
	approverKeyID := fs.String("approver-key-id", "soc-approver", "key id written into signed approval receipts")
	fourEyesToolsFlag := fs.String("four-eyes-tools", strings.Join(soc.DefaultFourEyesTools, ","), "comma-separated tool names that always require two approvers (four-eyes)")
	fourEyesMinRisk := fs.Int("four-eyes-min-risk", soc.DefaultFourEyesMinRiskMilli, "risk_milli at or above which two approvers are required")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return err
	}
	var fourEyesTools []string
	for _, t := range strings.Split(*fourEyesToolsFlag, ",") {
		if t = strings.TrimSpace(t); t != "" {
			fourEyesTools = append(fourEyesTools, t)
		}
	}
	if *auditPath == "" {
		return errors.New("--audit <path to audit.jsonl> is required")
	}
	if _, err := os.Stat(*auditPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("audit log: %w", err)
	}

	srv, err := soc.New(soc.Options{
		AuditPath:          *auditPath,
		PubkeyPath:         *pubkey,
		CheckpointDir:      *checkpoints,
		WitnessPubkeyPath:  *witnessPubkey,
		AnchorDir:          *anchorDir,
		MetricsURL:         *metricsURL,
		TLSCertPath:        *tlsCert,
		TLSKeyPath:         *tlsKey,
		TLSClientCAPath:    *tlsClientCA,
		OperatorsFile:      *operatorsFile,
		AuthTokenPath:      *authTokenFile,
		MetricsCAPath:      *metricsCA,
		MetricsCertPath:    *metricsCert,
		MetricsKeyPath:     *metricsKey,
		MetricsTokenPath:   *metricsTokenFile,
		PolicyPath:         *policyPath,
		EnablePolicyEditor: *enablePolicyEditor,
		PolicySignKeyPath:  *policySignKey,
		PolicyKeyID:        *policyKeyID,
		PolicyPubkeyPath:   *policyPubkey,

		EnableApprover:       *enableApprover,
		ApproverSignKeyPath:  *approverSignKey,
		ApproverKeyID:        *approverKeyID,
		FourEyesTools:        fourEyesTools,
		FourEyesMinRiskMilli: *fourEyesMinRisk,

		Logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	scheme := "http"
	if *tlsCert != "" {
		scheme = "https"
	}
	fmt.Fprintf(os.Stderr, "zt-soc: SOC dashboard listening on %s://%s\n", scheme, *listen)
	if err := srv.Run(ctx, *listen); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

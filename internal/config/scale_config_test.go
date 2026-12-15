package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func baseEnvMap(overrides map[string]string) Lookup {
	env := map[string]string{
		"ZT_UPSTREAM_URL":          "http://127.0.0.1:9000/mcp",
		"ZT_TOKEN_ISSUER":          "iss",
		"ZT_TOKEN_AUDIENCE":        "aud",
		"ZT_JWKS_PATH":             "/tmp/jwks.json",
		"ZT_POLICY_PATH":           "/tmp/policy.yaml",
		"ZT_POLICY_ALLOW_UNSIGNED": "true",
		"ZT_AUDIT_PATH":            "/tmp/audit.jsonl",
		"ZT_AUDIT_KEY_PATH":        "/tmp/audit.key",
	}
	for k, v := range overrides {
		if v == "" {
			delete(env, k)
		} else {
			env[k] = v
		}
	}
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
}

func TestClassifierConfigValidation(t *testing.T) {
	cfg, err := Load(baseEnvMap(map[string]string{
		"ZT_CLASSIFIER_WORKERS":  "4",
		"ZT_CLASSIFIER_INTRA_OP": "2",
		"ZT_CLASSIFIER_BUDGET":   "1500ms",
	}))
	if err != nil {
		t.Fatalf("valid classifier config failed: %v", err)
	}
	if cfg.Detect.ClassifierWorkers != 4 || cfg.Detect.ClassifierIntraOp != 2 || cfg.Detect.ClassifierBudget != 1500*time.Millisecond {
		t.Fatalf("unexpected classifier config: %+v", cfg.Detect)
	}

	// Out-of-range workers / budget / insufficient CallTimeout for derived reserve must fail.
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"workers_zero", map[string]string{"ZT_CLASSIFIER_WORKERS": "0"}, "ZT_CLASSIFIER_WORKERS"},
		{"workers_huge", map[string]string{"ZT_CLASSIFIER_WORKERS": "100"}, "ZT_CLASSIFIER_WORKERS"},
		{"intra_zero", map[string]string{"ZT_CLASSIFIER_INTRA_OP": "0"}, "ZT_CLASSIFIER_INTRA_OP"},
		{"budget_too_small", map[string]string{"ZT_CLASSIFIER_BUDGET": "50ms"}, "ZT_CLASSIFIER_BUDGET"},
		{"budget_too_large", map[string]string{"ZT_CLASSIFIER_BUDGET": "10s"}, "ZT_CLASSIFIER_BUDGET"},
		{"call_timeout_below_reserve", map[string]string{"ZT_CLASSIFIER_BUDGET": "2s", "ZT_CALL_TIMEOUT": "2500ms"}, "post-upstream reserve"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(baseEnvMap(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestMultiMCPUpstreamsConfigAndStrictMode(t *testing.T) {
	cfg, err := Load(baseEnvMap(map[string]string{
		"ZT_UPSTREAM_URL":          "",
		"ZT_UPSTREAMS":             "hr=https://hr:9000/mcp, mail=https://mail:9001/mcp",
		"ZT_POLICY_ALLOW_UNSIGNED": "false",
		"ZT_POLICY_PUBKEY_PATH":    "/tmp/pol.pub",
	}))
	if err != nil {
		t.Fatalf("valid ZT_UPSTREAMS failed: %v", err)
	}
	if len(cfg.Proxy.Upstreams) != 2 || cfg.Proxy.Upstreams["hr"] != "https://hr:9000/mcp" || cfg.Proxy.Upstreams["mail"] != "https://mail:9001/mcp" {
		t.Fatalf("unexpected upstreams: %+v", cfg.Proxy.Upstreams)
	}

	// Valid Multi-MCP strict mode config with witness anchor read dir and upstream mTLS.
	if _, err := Load(baseEnvMap(map[string]string{
		"ZT_UPSTREAM_URL":                  "",
		"ZT_UPSTREAMS":                     "hr=https://hr:9000/mcp, mail=https://mail:9001/mcp",
		"ZT_STRICT_MODE":                   "true",
		"ZT_POLICY_ALLOW_UNSIGNED":         "false",
		"ZT_POLICY_PUBKEY_PATH":            "/tmp/pol.pub",
		"ZT_TLS_CERT_PATH":                 "/tmp/b.crt",
		"ZT_TLS_KEY_PATH":                  "/tmp/b.key",
		"ZT_TLS_CLIENT_CA_PATH":            "/tmp/ca.crt",
		"ZT_TLS_REQUIRE_CLIENT_CERT":       "true",
		"ZT_TOKEN_REQUIRE_CNF":             "true",
		"ZT_ALLOWED_HOSTS":                 "localhost",
		"ZT_AUDIT_WITNESS_SOCK":            "/tmp/w.sock",
		"ZT_AUDIT_WITNESS_PUBKEY_PATH":     "/tmp/w.pub",
		"ZT_AUDIT_WITNESS_ANCHOR_READ_DIR": "/var/lib/zt/witness/anchor",
		"ZT_UPSTREAM_CA_PATH":              "/tmp/ca.crt",
		"ZT_UPSTREAM_CERT_PATH":            "/tmp/b.crt",
		"ZT_UPSTREAM_KEY_PATH":             "/tmp/b.key",
	})); err != nil {
		t.Fatalf("valid strict ZT_UPSTREAMS config failed: %v", err)
	}

	// Reject unsigned policy in Multi-MCP even when ZT_STRICT_MODE=false (P0-6),
	// combining ZT_UPSTREAMS with ZT_UPSTREAM_URL, invalid labels, shared token path, or HTTP/no-mTLS in strict mode.
	bad := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"unsigned_policy_forbidden_non_strict", map[string]string{
			"ZT_UPSTREAM_URL": "", "ZT_UPSTREAMS": "hr=https://hr:9000/mcp",
			"ZT_STRICT_MODE": "false", "ZT_POLICY_ALLOW_UNSIGNED": "true",
		}, "ZT_POLICY_ALLOW_UNSIGNED=true is forbidden"},
		{"mutually_exclusive", map[string]string{
			"ZT_UPSTREAMS":             "hr=https://hr:9000/mcp",
			"ZT_POLICY_ALLOW_UNSIGNED": "false", "ZT_POLICY_PUBKEY_PATH": "/tmp/pol.pub",
		}, "set only one"},
		{"bad_label", map[string]string{
			"ZT_UPSTREAM_URL": "", "ZT_UPSTREAMS": "../evil=https://hr:9000/mcp",
			"ZT_POLICY_ALLOW_UNSIGNED": "false", "ZT_POLICY_PUBKEY_PATH": "/tmp/pol.pub",
		}, "invalid server label"},
		{"duplicate_label", map[string]string{
			"ZT_UPSTREAM_URL": "", "ZT_UPSTREAMS": "hr=https://a:9000/mcp,hr=https://b:9000/mcp",
			"ZT_POLICY_ALLOW_UNSIGNED": "false", "ZT_POLICY_PUBKEY_PATH": "/tmp/pol.pub",
		}, "duplicate server label"},
		{"userinfo_forbidden", map[string]string{
			"ZT_UPSTREAM_URL": "", "ZT_UPSTREAMS": "hr=https://u:p@hr:9000/mcp",
			"ZT_POLICY_ALLOW_UNSIGNED": "false", "ZT_POLICY_PUBKEY_PATH": "/tmp/pol.pub",
		}, "without userinfo"},
		{"shared_token_forbidden", map[string]string{
			"ZT_UPSTREAM_URL": "", "ZT_UPSTREAMS": "hr=https://hr:9000/mcp", "ZT_UPSTREAM_TOKEN_PATH": "/tmp/tok",
			"ZT_POLICY_ALLOW_UNSIGNED": "false", "ZT_POLICY_PUBKEY_PATH": "/tmp/pol.pub",
		}, "ZT_UPSTREAM_TOKEN_PATH cannot be shared"},
		{"strict_requires_https", map[string]string{
			"ZT_UPSTREAM_URL": "", "ZT_UPSTREAMS": "hr=http://hr:9000/mcp",
			"ZT_STRICT_MODE": "true", "ZT_POLICY_ALLOW_UNSIGNED": "false", "ZT_POLICY_PUBKEY_PATH": "/tmp/pol.pub",
			"ZT_TLS_CERT_PATH": "/tmp/b.crt", "ZT_TLS_KEY_PATH": "/tmp/b.key", "ZT_TLS_CLIENT_CA_PATH": "/tmp/ca.crt",
			"ZT_TLS_REQUIRE_CLIENT_CERT": "true", "ZT_TOKEN_REQUIRE_CNF": "true", "ZT_ALLOWED_HOSTS": "localhost",
			"ZT_AUDIT_WITNESS_SOCK": "/tmp/w.sock", "ZT_AUDIT_WITNESS_PUBKEY_PATH": "/tmp/w.pub",
			"ZT_AUDIT_WITNESS_ANCHOR_READ_DIR": "/var/lib/zt/witness/anchor",
			"ZT_UPSTREAM_CA_PATH":              "/tmp/ca.crt", "ZT_UPSTREAM_CERT_PATH": "/tmp/b.crt", "ZT_UPSTREAM_KEY_PATH": "/tmp/b.key",
		}, "requires https:// for ZT_UPSTREAMS[hr]"},
		{"strict_requires_mtls", map[string]string{
			"ZT_UPSTREAM_URL": "", "ZT_UPSTREAMS": "hr=https://hr:9000/mcp",
			"ZT_STRICT_MODE": "true", "ZT_POLICY_ALLOW_UNSIGNED": "false", "ZT_POLICY_PUBKEY_PATH": "/tmp/pol.pub",
			"ZT_TLS_CERT_PATH": "/tmp/b.crt", "ZT_TLS_KEY_PATH": "/tmp/b.key", "ZT_TLS_CLIENT_CA_PATH": "/tmp/ca.crt",
			"ZT_TLS_REQUIRE_CLIENT_CERT": "true", "ZT_TOKEN_REQUIRE_CNF": "true", "ZT_ALLOWED_HOSTS": "localhost",
			"ZT_AUDIT_WITNESS_SOCK": "/tmp/w.sock", "ZT_AUDIT_WITNESS_PUBKEY_PATH": "/tmp/w.pub",
			"ZT_AUDIT_WITNESS_ANCHOR_READ_DIR": "/var/lib/zt/witness/anchor",
		}, "requires upstream mTLS"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(baseEnvMap(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestKeyModesChecksPerServerTokenSubdirs(t *testing.T) {
	dir := t.TempDir()
	hrDir := filepath.Join(dir, "hr")
	if err := os.MkdirAll(hrDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokFile := filepath.Join(hrDir, "finance.token")
	if err := os.WriteFile(tokFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	auditKey := filepath.Join(dir, "audit.key")
	if err := os.WriteFile(auditKey, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		Audit: Audit{KeyPath: auditKey},
		Proxy: Proxy{
			UpstreamTokenDir: dir,
			Upstreams:        map[string]string{"hr": "https://hr:9000/mcp"},
		},
	}
	if err := CheckKeyModes(cfg.KeyFiles()); err == nil || !strings.Contains(err.Error(), "finance.token") {
		t.Fatalf("expected group/world-readable per-server token file to fail CheckKeyModes, got: %v", err)
	}
	if err := os.Chmod(tokFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckKeyModes(cfg.KeyFiles()); err != nil {
		t.Fatalf("expected 0600 per-server token file to pass CheckKeyModes, got: %v", err)
	}

	// P0-8: Symlinked server directory inside ZT_UPSTREAM_TOKEN_DIR must be rejected (both Multi-MCP and single-mode).
	evilLink := filepath.Join(dir, "evil")
	if err := os.Symlink(hrDir, evilLink); err != nil {
		t.Fatal(err)
	}
	cfgMultiSymlinkDir := &Config{
		Audit: Audit{KeyPath: auditKey},
		Proxy: Proxy{
			UpstreamTokenDir: dir,
			Upstreams: map[string]string{
				"hr":   "https://hr:9000/mcp",
				"evil": "https://evil:9001/mcp",
			},
		},
	}
	if err := CheckKeyModes(cfgMultiSymlinkDir.KeyFiles()); err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
		t.Fatalf("expected symlinked server dir in Multi-MCP mode to fail CheckKeyModes, got: %v", err)
	}
	cfgSingleSymlinkDir := &Config{
		Audit: Audit{KeyPath: auditKey},
		Proxy: Proxy{UpstreamTokenDir: dir},
	}
	if err := CheckKeyModes(cfgSingleSymlinkDir.KeyFiles()); err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
		t.Fatalf("expected symlinked subdir in ZT_UPSTREAM_TOKEN_DIR to fail CheckKeyModes, got: %v", err)
	}
	if err := os.Remove(evilLink); err != nil {
		t.Fatal(err)
	}

	// P0-8: Symlinked .token file inside a server directory must be rejected.
	mailDir := filepath.Join(dir, "mail")
	if err := os.MkdirAll(mailDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mailTokLink := filepath.Join(mailDir, "finance.token")
	if err := os.Symlink(tokFile, mailTokLink); err != nil {
		t.Fatal(err)
	}
	cfgMultiSymlinkTok := &Config{
		Audit: Audit{KeyPath: auditKey},
		Proxy: Proxy{
			UpstreamTokenDir: dir,
			Upstreams: map[string]string{
				"hr":   "https://hr:9000/mcp",
				"mail": "https://mail:9001/mcp",
			},
		},
	}
	if err := CheckKeyModes(cfgMultiSymlinkTok.KeyFiles()); err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
		t.Fatalf("expected symlinked .token file in Multi-MCP mode to fail CheckKeyModes, got: %v", err)
	}
	if err := CheckKeyModes(cfgSingleSymlinkDir.KeyFiles()); err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
		t.Fatalf("expected symlinked .token file to fail CheckKeyModes, got: %v", err)
	}
}

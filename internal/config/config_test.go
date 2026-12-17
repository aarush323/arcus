package config

import (
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) Lookup {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func minimal() map[string]string {
	return map[string]string{
		"ZT_UPSTREAM_URL":       "http://acmesim:9000/mcp",
		"ZT_TOKEN_ISSUER":       "https://issuer.acme.test",
		"ZT_TOKEN_AUDIENCE":     "zt-broker",
		"ZT_JWKS_PATH":          "/keys/jwks.json",
		"ZT_POLICY_PATH":        "/policy/acme.bundle.dsse.json",
		"ZT_POLICY_PUBKEY_PATH": "/policy/keys.json",
		"ZT_AUDIT_PATH":         "/var/lib/zt/audit/audit.jsonl",
		"ZT_AUDIT_KEY_PATH":     "/keys/audit.key",
	}
}

func TestDefaultsFromMinimalEnv(t *testing.T) {
	c, err := Load(env(minimal()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Proxy.CallTimeout != 28*time.Second || c.Proxy.Approver != "deny" || c.Identity.ReplayMode != "allow_reuse" ||
		c.Identity.AgentClaim != "sub" || c.Audit.CheckpointDir != "/var/lib/zt/audit/checkpoints" ||
		c.Audit.PubkeyPath != "/keys/audit.key.pub" || c.Detect.Detectors[0] != "all" {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestTokenRequireClientCertSetting(t *testing.T) {
	m := minimal()
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.Identity.RequireClientCert {
		t.Fatal("ZT_TOKEN_REQUIRE_CNF should default to false")
	}
	m["ZT_TOKEN_REQUIRE_CNF"] = "true"
	c, err = Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Identity.RequireClientCert {
		t.Fatal("ZT_TOKEN_REQUIRE_CNF=true was not parsed")
	}
	m["ZT_TOKEN_REQUIRE_CNF"] = "maybe"
	if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ZT_TOKEN_REQUIRE_CNF") {
		t.Fatalf("bad ZT_TOKEN_REQUIRE_CNF accepted: %v", err)
	}
}

func TestApproverDefaultsToSandboxWithURL(t *testing.T) {
	m := minimal()
	m["ZT_APPROVER_URL"] = "http://approver:8000/approve"
	c, err := Load(env(m))
	if err != nil || c.Proxy.Approver != "sandbox" {
		t.Fatalf("approver %q err %v", c.Proxy.Approver, err)
	}
}

func TestEveryMissingRequiredIsNamed(t *testing.T) {
	_, err := Load(env(map[string]string{}))
	if err == nil {
		t.Fatal("empty environment accepted")
	}
	for _, k := range []string{"ZT_TOKEN_ISSUER", "ZT_TOKEN_AUDIENCE", "ZT_JWKS_PATH", "ZT_POLICY_PATH", "ZT_AUDIT_PATH", "ZT_AUDIT_KEY_PATH", "ZT_UPSTREAM_URL"} {
		if !strings.Contains(err.Error(), k) {
			t.Errorf("error does not name %s: %v", k, err)
		}
	}
}

func TestRejectsBadValues(t *testing.T) {
	cases := map[string]map[string]string{
		"zero concurrency":               {"ZT_MAX_INFLIGHT": "0"},
		"negative per-agent concurrency": {"ZT_MAX_INFLIGHT_PER_AGENT": "-1"},
		"both upstreams":                 {"ZT_UPSTREAM_CMD": `["acmesim"]`},
		"cmd not json":                   {"ZT_UPSTREAM_URL": "", "ZT_UPSTREAM_CMD": "acmesim --stdio"},
		"bad url scheme":                 {"ZT_UPSTREAM_URL": "file:///etc/passwd"},
		"bad duration":                   {"ZT_CALL_TIMEOUT": "soon"},
		"timeout over budget":            {"ZT_CALL_TIMEOUT": "45s"},
		"unknown replay mode":            {"ZT_TOKEN_REPLAY_MODE": "sometimes"},
		"sandbox without url":            {"ZT_APPROVER": "sandbox"},
		"unsigned without flag":          {"ZT_POLICY_PUBKEY_PATH": ""},
		"per-agent sessions over total":  {"ZT_MAX_SESSIONS": "4", "ZT_MAX_SESSIONS_PER_AGENT": "8"},
		"session cap not a number":       {"ZT_MAX_SESSIONS": "many"},
		"session ttl over a day":         {"ZT_SESSION_IDLE_TTL": "48h"},
		"session ttl not a duration":     {"ZT_SESSION_IDLE_TTL": "often"},
	}
	for name, over := range cases {
		m := minimal()
		for k, v := range over {
			m[k] = v
		}
		if _, err := Load(env(m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestSessionTableDefaults pins the PROXY D15 bounds the broker runs with: 1,024 sessions, 16 per principal,
// 30-minute idle TTL (THREAT_MODEL TM-33).
func TestSessionTableDefaults(t *testing.T) {
	c, err := Load(env(minimal()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Proxy.MaxSessions != 1024 || c.Proxy.MaxSessionsAgent != 16 || c.Proxy.SessionIdleTTL != 30*time.Minute {
		t.Fatalf("session bounds: %d / %d / %v", c.Proxy.MaxSessions, c.Proxy.MaxSessionsAgent, c.Proxy.SessionIdleTTL)
	}
	m := minimal()
	m["ZT_MAX_SESSIONS"] = "64"
	m["ZT_MAX_SESSIONS_PER_AGENT"] = "4"
	m["ZT_SESSION_IDLE_TTL"] = "5m"
	if c, err = Load(env(m)); err != nil {
		t.Fatal(err)
	}
	if c.Proxy.MaxSessions != 64 || c.Proxy.MaxSessionsAgent != 4 || c.Proxy.SessionIdleTTL != 5*time.Minute {
		t.Fatalf("session bounds from env: %d / %d / %v", c.Proxy.MaxSessions, c.Proxy.MaxSessionsAgent, c.Proxy.SessionIdleTTL)
	}
}

func TestTelemetryOffByDefault(t *testing.T) {
	c, err := Load(env(minimal()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Telemetry.TraceEndpoint != "" || c.Telemetry.Sampler != "always_on" || c.Telemetry.ServiceName != "zt-broker" {
		t.Fatalf("telemetry defaults: %+v", c.Telemetry)
	}
}

func TestTelemetryFromStandardOTelVariables(t *testing.T) {
	m := minimal()
	m["OTEL_EXPORTER_OTLP_ENDPOINT"] = "https://collector:4318/"
	m["OTEL_EXPORTER_OTLP_HEADERS"] = "authorization=Bearer%20s3cret,x-tenant=acme"
	m["OTEL_EXPORTER_OTLP_TIMEOUT"] = "2500"
	m["OTEL_TRACES_SAMPLER"] = "traceidratio"
	m["OTEL_TRACES_SAMPLER_ARG"] = "0.25"
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	tc := c.Telemetry
	if tc.TraceEndpoint != "https://collector:4318/v1/traces" || tc.TraceEncoding != "http/protobuf" || tc.TraceTimeout != 2500*time.Millisecond ||
		tc.TraceHeaders["authorization"] != "Bearer s3cret" || tc.TraceHeaders["x-tenant"] != "acme" || tc.SamplerArg != 0.25 {
		t.Fatalf("telemetry: %+v", tc)
	}
	m["OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"] = "https://traces.example/otlp"
	m["OTEL_SDK_DISABLED"] = "false"
	if c, _ = Load(env(m)); c.Telemetry.TraceEndpoint != "https://traces.example/otlp" {
		t.Fatalf("signal-specific endpoint not used as-is: %q", c.Telemetry.TraceEndpoint)
	}
	for _, off := range []map[string]string{{"OTEL_SDK_DISABLED": "true"}, {"OTEL_TRACES_EXPORTER": "none"}} {
		mm := minimal()
		mm["OTEL_EXPORTER_OTLP_ENDPOINT"] = "http://collector:4318"
		for k, v := range off {
			mm[k] = v
		}
		if c, err := Load(env(mm)); err != nil || c.Telemetry.TraceEndpoint != "" {
			t.Errorf("%v: tracing not disabled (%v)", off, err)
		}
	}
}

func TestTelemetryRejectsBadValues(t *testing.T) {
	cases := map[string]map[string]string{
		"grpc protocol":     {"OTEL_EXPORTER_OTLP_ENDPOINT": "http://c:4317", "OTEL_EXPORTER_OTLP_PROTOCOL": "grpc"},
		"non-http endpoint": {"OTEL_EXPORTER_OTLP_ENDPOINT": "unix:///run/otel.sock"},
		"bad sampler":       {"OTEL_TRACES_SAMPLER": "sometimes"},
		"ratio above one":   {"OTEL_TRACES_SAMPLER_ARG": "1.5"},
		"bad headers":       {"OTEL_EXPORTER_OTLP_ENDPOINT": "http://c:4318", "OTEL_EXPORTER_OTLP_HEADERS": "novalue"},
		"unknown exporter":  {"OTEL_TRACES_EXPORTER": "zipkin"},
	}
	for name, over := range cases {
		m := minimal()
		for k, v := range over {
			m[k] = v
		}
		_, err := Load(env(m))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: error leaks a header value", name)
		}
	}
}

func TestWave3ATLSAndAuthSettings(t *testing.T) {
	m := minimal()
	m["ZT_UPSTREAM_CA_PATH"] = "/pki/ca.crt"
	m["ZT_UPSTREAM_CERT_PATH"] = "/pki/broker.crt"
	m["ZT_UPSTREAM_KEY_PATH"] = "/pki/broker.key"
	m["ZT_APPROVER_PUBKEY_PATH"] = "/pki/approver.pub"
	m["ZT_APPROVER_CA_PATH"] = "/pki/ca.crt"
	m["ZT_APPROVER_CERT_PATH"] = "/pki/broker.crt"
	m["ZT_APPROVER_KEY_PATH"] = "/pki/broker.key"
	m["ZT_TLS_CERT_PATH"] = "/pki/broker-srv.crt"
	m["ZT_TLS_KEY_PATH"] = "/pki/broker-srv.key"
	m["ZT_TLS_CLIENT_CA_PATH"] = "/pki/client-ca.crt"
	m["ZT_TLS_REQUIRE_CLIENT_CERT"] = "true"
	m["ZT_ADMIN_TLS_CERT_PATH"] = "/pki/admin.crt"
	m["ZT_ADMIN_TLS_KEY_PATH"] = "/pki/admin.key"
	m["ZT_ADMIN_TLS_CLIENT_CA_PATH"] = "/pki/admin-ca.crt"
	m["ZT_ADMIN_TOKEN_PATH"] = "/pki/admin.token"
	m["ZT_AUDIT_WITNESS_PUBKEY_PATH"] = "/pki/witness.pub"

	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.Proxy.UpstreamCAPath != "/pki/ca.crt" ||
		c.Proxy.UpstreamCertPath != "/pki/broker.crt" ||
		c.Proxy.UpstreamKeyPath != "/pki/broker.key" ||
		c.Proxy.ApproverPubkeyPath != "/pki/approver.pub" ||
		c.Proxy.ApproverCAPath != "/pki/ca.crt" ||
		c.Proxy.ApproverCertPath != "/pki/broker.crt" ||
		c.Proxy.ApproverKeyPath != "/pki/broker.key" ||
		c.Proxy.TLSClientCAPath != "/pki/client-ca.crt" ||
		!c.Proxy.TLSRequireClientCert ||
		c.Proxy.AdminTLSCertPath != "/pki/admin.crt" ||
		c.Proxy.AdminTLSKeyPath != "/pki/admin.key" ||
		c.Proxy.AdminTLSClientCAPath != "/pki/admin-ca.crt" ||
		c.Proxy.AdminTokenPath != "/pki/admin.token" ||
		c.Audit.WitnessPubkeyPath != "/pki/witness.pub" {
		t.Fatalf("unexpected parsed config: %+v", c)
	}

	bad := map[string]map[string]string{
		"upstream cert without key":        {"ZT_UPSTREAM_CERT_PATH": "/pki/a.crt"},
		"upstream key without cert":        {"ZT_UPSTREAM_KEY_PATH": "/pki/a.key"},
		"approver cert without key":        {"ZT_APPROVER_CERT_PATH": "/pki/a.crt"},
		"approver key without cert":        {"ZT_APPROVER_KEY_PATH": "/pki/a.key"},
		"admin cert without key":           {"ZT_ADMIN_TLS_CERT_PATH": "/pki/a.crt"},
		"admin key without cert":           {"ZT_ADMIN_TLS_KEY_PATH": "/pki/a.key"},
		"admin client ca without tls":      {"ZT_ADMIN_TLS_CLIENT_CA_PATH": "/pki/ca.crt"},
		"downstream client ca without tls": {"ZT_TLS_CLIENT_CA_PATH": "/pki/ca.crt"},
		"require client cert without ca":   {"ZT_TLS_CERT_PATH": "/pki/s.crt", "ZT_TLS_KEY_PATH": "/pki/s.key", "ZT_TLS_REQUIRE_CLIENT_CERT": "true"},
	}
	for name, over := range bad {
		mm := minimal()
		for k, v := range over {
			mm[k] = v
		}
		if _, err := Load(env(mm)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStrictModeAndOTLPHTTPS(t *testing.T) {
	strictOK := func() map[string]string {
		m := minimal()
		m["ZT_STRICT_MODE"] = "true"
		m["ZT_ALLOWED_HOSTS"] = "127.0.0.1,localhost,broker"
		m["ZT_TLS_CERT_PATH"] = "/etc/zt/broker.crt"
		m["ZT_TLS_KEY_PATH"] = "/etc/zt/broker.key"
		m["ZT_TLS_CLIENT_CA_PATH"] = "/etc/zt/ca.crt"
		m["ZT_TLS_REQUIRE_CLIENT_CERT"] = "true"
		m["ZT_TOKEN_REQUIRE_CNF"] = "true"
		m["ZT_UPSTREAM_URL"] = "https://acmesim:9000/mcp"
		m["ZT_APPROVER"] = "sandbox"
		m["ZT_APPROVER_URL"] = "https://approver:9001/approve"
		m["ZT_APPROVER_PUBKEY_PATH"] = "/etc/zt/approver.pub"
		m["ZT_AUDIT_WITNESS_SOCK"] = "/var/lib/zt/witness.sock"
		m["ZT_AUDIT_WITNESS_PUBKEY_PATH"] = "/etc/zt/witness.pub"
		m["ZT_AUDIT_WITNESS_ANCHOR_READ_DIR"] = "/var/lib/zt/witness/anchor"
		return m
	}
	if _, err := Load(env(strictOK())); err != nil {
		t.Fatalf("valid strict config rejected: %v", err)
	}
	// single_use does not require mTLS client certs or token cnf binding.
	singleUse := strictOK()
	singleUse["ZT_TOKEN_REPLAY_MODE"] = "single_use"
	singleUse["ZT_TLS_CLIENT_CA_PATH"] = ""
	singleUse["ZT_TLS_REQUIRE_CLIENT_CERT"] = "false"
	singleUse["ZT_TOKEN_REQUIRE_CNF"] = "false"
	if _, err := Load(env(singleUse)); err != nil {
		t.Fatalf("valid strict single_use config rejected: %v", err)
	}
	// Non-loopback admin listener is allowed when protected by TLS + token or TLS + client CA.
	for name, extra := range map[string]map[string]string{
		"non-loopback admin tls+token": {
			"ZT_ADMIN_ADDR":          "0.0.0.0:9090",
			"ZT_ADMIN_TLS_CERT_PATH": "/etc/zt/admin.crt",
			"ZT_ADMIN_TLS_KEY_PATH":  "/etc/zt/admin.key",
			"ZT_ADMIN_TOKEN_PATH":    "/etc/zt/admin.token",
		},
		"non-loopback admin tls+mtls": {
			"ZT_ADMIN_ADDR":               "0.0.0.0:9090",
			"ZT_ADMIN_TLS_CERT_PATH":      "/etc/zt/admin.crt",
			"ZT_ADMIN_TLS_KEY_PATH":       "/etc/zt/admin.key",
			"ZT_ADMIN_TLS_CLIENT_CA_PATH": "/etc/zt/ca.crt",
		},
		"loopback ipv6 admin": {
			"ZT_ADMIN_ADDR": "[::1]:9090",
		},
		"loopback localhost admin": {
			"ZT_ADMIN_ADDR": "localhost:9090",
		},
	} {
		mm := strictOK()
		for k, v := range extra {
			mm[k] = v
		}
		if _, err := Load(env(mm)); err != nil {
			t.Errorf("valid strict case %s rejected: %v", name, err)
		}
	}
	badStrict := map[string]map[string]string{
		"unsigned policy":                     {"ZT_POLICY_ALLOW_UNSIGNED": "true"},
		"detectors none":                      {"ZT_DETECTORS": "none"},
		"detectors omit classifier":           {"ZT_DETECTORS": "structural,dlp"},
		"missing tls":                         {"ZT_TLS_CERT_PATH": "", "ZT_TLS_KEY_PATH": "", "ZT_TLS_CLIENT_CA_PATH": "", "ZT_TLS_REQUIRE_CLIENT_CERT": "false"},
		"missing allowed hosts":               {"ZT_ALLOWED_HOSTS": ""},
		"plaintext upstream":                  {"ZT_UPSTREAM_URL": "http://acmesim:9000/mcp"},
		"plaintext approver":                  {"ZT_APPROVER_URL": "http://approver:9001/approve"},
		"missing approver key":                {"ZT_APPROVER_PUBKEY_PATH": ""},
		"missing witness sock":                {"ZT_AUDIT_WITNESS_SOCK": ""},
		"missing witness pubkey":              {"ZT_AUDIT_WITNESS_PUBKEY_PATH": ""},
		"missing witness anchor dir":          {"ZT_AUDIT_WITNESS_ANCHOR_READ_DIR": ""},
		"reuse without mtls":                  {"ZT_TOKEN_REPLAY_MODE": "allow_reuse", "ZT_TLS_CLIENT_CA_PATH": "", "ZT_TLS_REQUIRE_CLIENT_CERT": "false"},
		"reuse without require client cert":   {"ZT_TOKEN_REPLAY_MODE": "allow_reuse", "ZT_TLS_REQUIRE_CLIENT_CERT": "false"},
		"reuse without token cnf":             {"ZT_TOKEN_REPLAY_MODE": "allow_reuse", "ZT_TOKEN_REQUIRE_CNF": "false"},
		"non-loopback admin without tls":      {"ZT_ADMIN_ADDR": "0.0.0.0:9090"},
		"non-loopback wildcard admin":         {"ZT_ADMIN_ADDR": ":9090"},
		"non-loopback admin tls without auth": {"ZT_ADMIN_ADDR": "0.0.0.0:9090", "ZT_ADMIN_TLS_CERT_PATH": "/etc/zt/admin.crt", "ZT_ADMIN_TLS_KEY_PATH": "/etc/zt/admin.key"},
		"plaintext otlp strict":               {"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318"},
	}
	for name, over := range badStrict {
		m := strictOK()
		for k, v := range over {
			m[k] = v
		}
		if _, err := Load(env(m)); err == nil {
			t.Errorf("strict mode accepted %s", name)
		}
	}
	// Non-loopback plaintext OTLP is rejected even outside strict mode.
	m := minimal()
	m["OTEL_EXPORTER_OTLP_ENDPOINT"] = "http://collector.internal:4318"
	if _, err := Load(env(m)); err == nil {
		t.Error("accepted non-loopback plaintext OTLP endpoint")
	}
}

// TestApproverTimeoutSetting (ZT_APPROVER_TIMEOUT): the step-up wait defaults to 20s for live 2-person demos and is
// bounded so a broker can never hold a call open for a person indefinitely.
func TestApproverTimeoutSetting(t *testing.T) {
	m := minimal()
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.Proxy.ApproverTimeout != 20*time.Second {
		t.Fatalf("ZT_APPROVER_TIMEOUT default = %s, want 20s", c.Proxy.ApproverTimeout)
	}
	m["ZT_APPROVER_TIMEOUT"] = "45s"
	if c, err = Load(env(m)); err != nil || c.Proxy.ApproverTimeout != 45*time.Second {
		t.Fatalf("ZT_APPROVER_TIMEOUT=45s: %v (%s)", err, c.Proxy.ApproverTimeout)
	}
	for _, bad := range []string{"500ms", "121s"} {
		m["ZT_APPROVER_TIMEOUT"] = bad
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ZT_APPROVER_TIMEOUT") {
			t.Fatalf("ZT_APPROVER_TIMEOUT=%s was accepted: %v", bad, err)
		}
	}
}

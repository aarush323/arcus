// Package config reads every broker setting from the environment once at startup and hands typed structs to
// constructors (ARCHITECTURE §4). It is the only package that reads the environment. Each variable is
// defined by exactly one spec: proxy/identity/lifecycle in PROXY D16, audit in AUDIT D10, policy in POLICY §7.3,
// detectors and decide tables in DETECT §10, telemetry (standard OTEL_* names) in PROXY D16.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxUpstreams = 100

var reUpstreamLabel = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Proxy holds PROXY D16 settings.
type Proxy struct {
	Downstream           string // http | stdio
	ListenAddr           string
	AllowedOrigins       []string
	AllowedHosts         []string // empty: Host not checked
	UpstreamURL          string
	Upstreams            map[string]string // ZT_UPSTREAMS: multi-MCP label -> https://host:port/mcp (routed at /mcp/{label})
	UpstreamCmd          []string          // JSON argv
	UpstreamEnvPass      []string
	UpstreamTokenPath    string
	UpstreamTokenDir     string // ZT_UPSTREAM_TOKEN_DIR: per-agent upstream credentials <agentID>.token (TM-21 S2)
	UpstreamCAPath       string // ZT_UPSTREAM_CA_PATH: CA bundle for verifying HTTPS/mTLS upstream
	UpstreamCertPath     string // ZT_UPSTREAM_CERT_PATH: mTLS client cert presented to upstream
	UpstreamKeyPath      string // ZT_UPSTREAM_KEY_PATH: mTLS client private key for UpstreamCertPath
	CallTimeout          time.Duration
	ApproverTimeout      time.Duration // ZT_APPROVER_TIMEOUT: how long a step-up may wait for a person
	MaxInflight          int           // ZT_MAX_INFLIGHT: upstream-bound requests in flight across all agents (THREAT_MODEL TM-31)
	MaxInflightAgent     int           // ZT_MAX_INFLIGHT_PER_AGENT
	MaxSessions          int           // ZT_MAX_SESSIONS: downstream Mcp-Session-Id entries (THREAT_MODEL TM-33)
	MaxSessionsAgent     int           // ZT_MAX_SESSIONS_PER_AGENT
	SessionIdleTTL       time.Duration // ZT_SESSION_IDLE_TTL
	QuarantineDir        string
	QuarantineMaxBytes   int64
	ShutdownGrace        time.Duration
	AdminAddr            string
	AdminTLSCertPath     string // ZT_ADMIN_TLS_CERT_PATH: serve admin listener over TLS (ARC-03)
	AdminTLSKeyPath      string // ZT_ADMIN_TLS_KEY_PATH: private key for AdminTLSCertPath
	AdminTLSClientCAPath string // ZT_ADMIN_TLS_CLIENT_CA_PATH: CA bundle for admin mTLS clients
	AdminTokenPath       string // ZT_ADMIN_TOKEN_PATH: bearer token file protecting admin endpoints
	LogLevel             string
	BrokerID             string
	Approver             string // sandbox | deny
	ApproverURL          string
	ApproverPubkeyPath   string // ZT_APPROVER_PUBKEY_PATH: Ed25519 pubkey/keyring for signed step-up receipts (ARC-02)
	ApproverCAPath       string // ZT_APPROVER_CA_PATH: CA bundle for verifying HTTPS/mTLS approver
	ApproverCertPath     string // ZT_APPROVER_CERT_PATH: mTLS client cert presented to approver
	ApproverKeyPath      string // ZT_APPROVER_KEY_PATH: mTLS client private key for ApproverCertPath
	AgentTokenFromEnv    string // stdio downstream: ZT_AGENT_TOKEN
	TLSCertPath          string // ZT_TLS_CERT_PATH: serve the MCP endpoint over TLS (PROXY D12)
	TLSKeyPath           string // ZT_TLS_KEY_PATH: private key for TLSCertPath
	TLSClientCAPath      string // ZT_TLS_CLIENT_CA_PATH: CA bundle for verifying downstream mTLS client certs
	TLSRequireClientCert bool   // ZT_TLS_REQUIRE_CLIENT_CERT: enforce mTLS client cert on downstream listener
	StrictMode           bool   // ZT_STRICT_MODE: refuse insecure dev toggles (unsigned policy, plaintext, missing witness/hosts/approver pubkey)
}

// Identity holds the token verification settings (PROXY D7, D16).
type Identity struct {
	Source            string // bearer | env | sandbox-specific
	Issuer            string
	Audience          string
	JWKSPath          string
	Typ               string
	MaxTTL            time.Duration
	ReplayMode        string // allow_reuse | single_use
	AgentClaim        string
	RequireClientCert bool // ZT_TOKEN_REQUIRE_CNF: require cnf.x5t#S256 bound to the verified TLS client cert
}

// Policy holds POLICY §7.3 settings.
type Policy struct {
	Path          string
	PubkeyPath    string
	PollInterval  time.Duration
	AllowUnsigned bool
	UpstreamLabel string // the `server` a signed pins: entry names (PROXY D10, THREAT_MODEL TM-25)
}

// Audit holds AUDIT D10 settings.
type Audit struct {
	Path                 string
	KeyPath              string
	PubkeyPath           string
	CheckpointDir        string
	CheckpointRecords    int
	CheckpointInterval   time.Duration
	FlushRecords         int
	FlushWait            time.Duration
	RotateBytes          int64
	AnchorDir            string
	WitnessSock          string
	WitnessPubkeyPath    string
	WitnessAnchorReadDir string
	Format               string // native | sandbox
	IncludeRedactedArgs  bool
}

// Detect holds DETECT §10 settings.
type Detect struct {
	Detectors                  []string // "all" or a list of families
	ModelsDir                  string
	ORTLibDir                  string // directory containing libonnxruntime.so
	ArtefactsDir               string
	DecideTablesPath           string
	Purify                     bool          // ZT_PURIFY: sentence-level purification of quarantined fields (DETECT §5.5, TRACKER F5)
	ClassifierWorkers          int           // ZT_CLASSIFIER_WORKERS: concurrent ONNX classifier calls (default 2)
	ClassifierIntraOp          int           // ZT_CLASSIFIER_INTRA_OP: ONNX intra-op threads per worker (default 2)
	ClassifierBudget           time.Duration // ZT_CLASSIFIER_BUDGET: per-response classifier timeout budget (default 700ms)
	ClassifierCascadeThreshold float64       // ZT_CLASSIFIER_CASCADE_THRESHOLD: >0 skips ONNX on cleanly benign ASCII leaves below threshold
}

// Telemetry holds the tracing settings (PROXY D16, D17). They use the standard OpenTelemetry variable names so a
// collector's usual configuration works; only OTLP over HTTP is supported. Tracing is off unless an OTLP endpoint
// is set.
type Telemetry struct {
	TraceEndpoint string            // full traces URL; "" disables tracing
	TraceEncoding string            // http/protobuf | http/json
	TraceHeaders  map[string]string // export headers (collector credentials); never logged
	TraceTimeout  time.Duration
	ServiceName   string
	Sampler       string
	SamplerArg    float64
}

// Config is the whole broker configuration.
type Config struct {
	Proxy     Proxy
	Identity  Identity
	Policy    Policy
	Audit     Audit
	Detect    Detect
	Telemetry Telemetry
}

// Lookup reads one variable; os.LookupEnv in production, a map in tests.
type Lookup func(key string) (string, bool)

// FromEnv loads the configuration from the process environment.
func FromEnv() (*Config, error) { return Load(os.LookupEnv) }

// Load builds and validates the configuration. Every missing required variable is named in one error.
func Load(get Lookup) (*Config, error) {
	r := reader{get: get}
	c := &Config{}
	p := &c.Proxy
	p.Downstream = r.oneOf("ZT_DOWNSTREAM", "http", "http", "stdio")
	p.ListenAddr = r.str("ZT_LISTEN_ADDR", "0.0.0.0:8080")
	p.AllowedOrigins = r.list("ZT_ALLOWED_ORIGINS")
	p.AllowedHosts = r.list("ZT_ALLOWED_HOSTS")
	p.UpstreamURL = r.str("ZT_UPSTREAM_URL", "")
	p.Upstreams = r.upstreams("ZT_UPSTREAMS")
	p.UpstreamCmd = r.argv("ZT_UPSTREAM_CMD")
	p.UpstreamEnvPass = r.list("ZT_UPSTREAM_ENV_PASSTHROUGH")
	p.UpstreamTokenPath = r.str("ZT_UPSTREAM_TOKEN_PATH", "")
	p.UpstreamTokenDir = r.str("ZT_UPSTREAM_TOKEN_DIR", "")
	p.UpstreamCAPath = r.str("ZT_UPSTREAM_CA_PATH", "")
	p.UpstreamCertPath = r.str("ZT_UPSTREAM_CERT_PATH", "")
	p.UpstreamKeyPath = r.str("ZT_UPSTREAM_KEY_PATH", "")
	if (p.UpstreamCertPath == "") != (p.UpstreamKeyPath == "") {
		r.errs = append(r.errs, errors.New("ZT_UPSTREAM_CERT_PATH and ZT_UPSTREAM_KEY_PATH must be set together, or neither"))
	}
	p.CallTimeout = r.dur("ZT_CALL_TIMEOUT", 28*time.Second)
	p.ApproverTimeout = r.dur("ZT_APPROVER_TIMEOUT", 20*time.Second)
	p.MaxInflight = int(r.int64("ZT_MAX_INFLIGHT", 256))
	p.MaxInflightAgent = int(r.int64("ZT_MAX_INFLIGHT_PER_AGENT", 32))
	p.MaxSessions = int(r.int64("ZT_MAX_SESSIONS", 1024))
	p.MaxSessionsAgent = int(r.int64("ZT_MAX_SESSIONS_PER_AGENT", 16))
	p.SessionIdleTTL = r.dur("ZT_SESSION_IDLE_TTL", 30*time.Minute)
	p.QuarantineDir = r.str("ZT_QUARANTINE_DIR", "/var/lib/zt/quarantine")
	p.QuarantineMaxBytes = r.int64("ZT_QUARANTINE_MAX_BYTES", 256<<20)
	p.ShutdownGrace = r.dur("ZT_SHUTDOWN_GRACE", 10*time.Second)
	p.AdminAddr = r.str("ZT_ADMIN_ADDR", "127.0.0.1:9090")
	p.AdminTLSCertPath = r.str("ZT_ADMIN_TLS_CERT_PATH", "")
	p.AdminTLSKeyPath = r.str("ZT_ADMIN_TLS_KEY_PATH", "")
	if (p.AdminTLSCertPath == "") != (p.AdminTLSKeyPath == "") {
		r.errs = append(r.errs, errors.New("ZT_ADMIN_TLS_CERT_PATH and ZT_ADMIN_TLS_KEY_PATH must be set together, or neither"))
	}
	p.AdminTLSClientCAPath = r.str("ZT_ADMIN_TLS_CLIENT_CA_PATH", "")
	if p.AdminTLSClientCAPath != "" && p.AdminTLSCertPath == "" {
		r.errs = append(r.errs, errors.New("ZT_ADMIN_TLS_CLIENT_CA_PATH requires ZT_ADMIN_TLS_CERT_PATH and ZT_ADMIN_TLS_KEY_PATH"))
	}
	p.AdminTokenPath = r.str("ZT_ADMIN_TOKEN_PATH", "")
	p.LogLevel = r.oneOf("ZT_LOG_LEVEL", "info", "debug", "info", "warn", "error")
	p.BrokerID = r.str("ZT_BROKER_ID", "")
	p.ApproverURL = r.str("ZT_APPROVER_URL", "")
	p.ApproverPubkeyPath = r.str("ZT_APPROVER_PUBKEY_PATH", "")
	p.ApproverCAPath = r.str("ZT_APPROVER_CA_PATH", "")
	p.ApproverCertPath = r.str("ZT_APPROVER_CERT_PATH", "")
	p.ApproverKeyPath = r.str("ZT_APPROVER_KEY_PATH", "")
	if (p.ApproverCertPath == "") != (p.ApproverKeyPath == "") {
		r.errs = append(r.errs, errors.New("ZT_APPROVER_CERT_PATH and ZT_APPROVER_KEY_PATH must be set together, or neither"))
	}
	defApprover := "deny"
	if p.ApproverURL != "" {
		defApprover = "sandbox"
	}
	p.Approver = r.oneOf("ZT_APPROVER", defApprover, "sandbox", "deny")
	p.AgentTokenFromEnv = r.str("ZT_AGENT_TOKEN", "")
	p.TLSCertPath = r.str("ZT_TLS_CERT_PATH", "")
	p.TLSKeyPath = r.str("ZT_TLS_KEY_PATH", "")
	if (p.TLSCertPath == "") != (p.TLSKeyPath == "") {
		r.errs = append(r.errs, errors.New("ZT_TLS_CERT_PATH and ZT_TLS_KEY_PATH must be set together, or neither"))
	}
	p.TLSClientCAPath = r.str("ZT_TLS_CLIENT_CA_PATH", "")
	if p.TLSClientCAPath != "" && p.TLSCertPath == "" {
		r.errs = append(r.errs, errors.New("ZT_TLS_CLIENT_CA_PATH requires ZT_TLS_CERT_PATH and ZT_TLS_KEY_PATH"))
	}
	p.TLSRequireClientCert = r.boolean("ZT_TLS_REQUIRE_CLIENT_CERT", false)
	if p.TLSRequireClientCert && p.TLSClientCAPath == "" {
		r.errs = append(r.errs, errors.New("ZT_TLS_REQUIRE_CLIENT_CERT requires ZT_TLS_CLIENT_CA_PATH"))
	}
	p.StrictMode = r.boolean("ZT_STRICT_MODE", false)

	id := &c.Identity
	id.Source = r.str("ZT_TOKEN_SOURCE", "bearer")
	id.Issuer = r.required("ZT_TOKEN_ISSUER")
	id.Audience = r.required("ZT_TOKEN_AUDIENCE")
	id.JWKSPath = r.required("ZT_JWKS_PATH")
	id.Typ = r.str("ZT_TOKEN_TYP", "at+jwt")
	id.MaxTTL = r.dur("ZT_TOKEN_MAX_TTL", time.Hour)
	id.ReplayMode = r.oneOf("ZT_TOKEN_REPLAY_MODE", "allow_reuse", "allow_reuse", "single_use")
	id.AgentClaim = r.str("ZT_TOKEN_AGENT_CLAIM", "sub")
	id.RequireClientCert = r.boolean("ZT_TOKEN_REQUIRE_CNF", false)

	pol := &c.Policy
	pol.Path = r.required("ZT_POLICY_PATH")
	pol.PubkeyPath = r.str("ZT_POLICY_PUBKEY_PATH", "")
	pol.PollInterval = r.dur("ZT_POLICY_POLL_INTERVAL", time.Second)
	pol.AllowUnsigned = r.boolean("ZT_POLICY_ALLOW_UNSIGNED", false)
	pol.UpstreamLabel = r.str("ZT_UPSTREAM_LABEL", "upstream")

	a := &c.Audit
	a.Path = r.required("ZT_AUDIT_PATH")
	a.KeyPath = r.required("ZT_AUDIT_KEY_PATH")
	a.PubkeyPath = r.str("ZT_AUDIT_PUBKEY_PATH", a.KeyPath+".pub")
	a.CheckpointDir = r.str("ZT_AUDIT_CHECKPOINT_DIR", dirOf(a.Path)+"/checkpoints")
	a.CheckpointRecords = int(r.int64("ZT_AUDIT_CHECKPOINT_RECORDS", 100))
	a.CheckpointInterval = r.dur("ZT_AUDIT_CHECKPOINT_INTERVAL", 5*time.Second)
	a.FlushRecords = int(r.int64("ZT_AUDIT_FLUSH_RECORDS", 32))
	a.FlushWait = time.Duration(r.int64("ZT_AUDIT_FLUSH_MS", 5)) * time.Millisecond
	a.RotateBytes = r.int64("ZT_AUDIT_ROTATE_BYTES", 64<<20)
	a.AnchorDir = r.str("ZT_AUDIT_ANCHOR_DIR", "")
	a.WitnessSock = r.str("ZT_AUDIT_WITNESS_SOCK", "")
	a.WitnessPubkeyPath = r.str("ZT_AUDIT_WITNESS_PUBKEY_PATH", "")
	a.WitnessAnchorReadDir = r.str("ZT_AUDIT_WITNESS_ANCHOR_READ_DIR", "")
	a.Format = r.oneOf("ZT_AUDIT_FORMAT", "native", "native", "sandbox")
	a.IncludeRedactedArgs = r.boolean("ZT_AUDIT_INCLUDE_REDACTED_ARGS", false)

	d := &c.Detect
	d.Detectors = r.list("ZT_DETECTORS")
	if len(d.Detectors) == 0 {
		d.Detectors = []string{"all"}
	}
	d.ModelsDir = r.str("ZT_MODELS_DIR", "/opt/zt/models")
	d.ORTLibDir = r.str("ZT_ORT_LIB_DIR", "/usr/lib")
	d.ArtefactsDir = r.str("ZT_DETECT_ARTEFACTS_DIR", "/opt/zt/artefacts/detect")
	d.DecideTablesPath = r.str("ZT_DECIDE_TABLES_PATH", "/opt/zt/artefacts/decide/tables.json")
	d.Purify = r.boolean("ZT_PURIFY", false)
	d.ClassifierWorkers = int(r.int64("ZT_CLASSIFIER_WORKERS", 2))
	d.ClassifierIntraOp = int(r.int64("ZT_CLASSIFIER_INTRA_OP", 2))
	d.ClassifierBudget = r.dur("ZT_CLASSIFIER_BUDGET", 700*time.Millisecond)
	d.ClassifierCascadeThreshold = r.float64("ZT_CLASSIFIER_CASCADE_THRESHOLD", 0)

	r.telemetry(&c.Telemetry)

	r.check(c)
	if len(r.errs) > 0 {
		return nil, errors.Join(r.errs...)
	}
	return c, nil
}

type reader struct {
	get  Lookup
	errs []error
}

func (r *reader) raw(key string) (string, bool) {
	v, ok := r.get(key)
	v = strings.TrimSpace(v)
	return v, ok && v != ""
}

func (r *reader) str(key, def string) string {
	if v, ok := r.raw(key); ok {
		return v
	}
	return def
}

func (r *reader) required(key string) string {
	v, ok := r.raw(key)
	if !ok {
		r.errs = append(r.errs, fmt.Errorf("%s is required", key))
	}
	return v
}

func (r *reader) oneOf(key, def string, allowed ...string) string {
	v := r.str(key, def)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	r.errs = append(r.errs, fmt.Errorf("%s must be one of %s, got %q", key, strings.Join(allowed, ", "), v))
	return def
}

func (r *reader) list(key string) []string {
	v, ok := r.raw(key)
	if !ok {
		return nil
	}
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (r *reader) argv(key string) []string {
	v, ok := r.raw(key)
	if !ok {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(v), &out); err != nil || len(out) == 0 {
		r.errs = append(r.errs, fmt.Errorf("%s must be a non-empty JSON array of strings (argv, no shell)", key))
		return nil
	}
	return out
}

func (r *reader) dur(key string, def time.Duration) time.Duration {
	v, ok := r.raw(key)
	if !ok {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		r.errs = append(r.errs, fmt.Errorf("%s must be a non-negative duration such as 28s, got %q", key, v))
		return def
	}
	return d
}

func (r *reader) int64(key string, def int64) int64 {
	v, ok := r.raw(key)
	if !ok {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		r.errs = append(r.errs, fmt.Errorf("%s must be a non-negative integer, got %q", key, v))
		return def
	}
	return n
}

func (r *reader) float64(key string, def float64) float64 {
	v, ok := r.raw(key)
	if !ok {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 || f > 1 {
		r.errs = append(r.errs, fmt.Errorf("%s must be a number in [0, 1], got %q", key, v))
		return def
	}
	return f
}

func (r *reader) boolean(key string, def bool) bool {
	v, ok := r.raw(key)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		r.errs = append(r.errs, fmt.Errorf("%s must be true or false, got %q", key, v))
		return def
	}
	return b
}

func (r *reader) upstreams(key string) map[string]string {
	v, ok := r.raw(key)
	if !ok {
		return nil
	}
	out := make(map[string]string)
	for _, pair := range strings.Split(v, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		label, rawURL, found := strings.Cut(pair, "=")
		label = strings.TrimSpace(label)
		rawURL = strings.TrimSpace(rawURL)
		if !found || !reUpstreamLabel.MatchString(label) {
			r.errs = append(r.errs, fmt.Errorf("%s has invalid server label %q (must match ^[a-z0-9][a-z0-9_-]{0,31}$)", key, label))
			continue
		}
		if _, dup := out[label]; dup {
			r.errs = append(r.errs, fmt.Errorf("%s contains duplicate server label %q", key, label))
			continue
		}
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Fragment != "" {
			r.errs = append(r.errs, fmt.Errorf("%s[%s] must be a valid http/https URL without userinfo or fragment", key, label))
			continue
		}
		out[label] = rawURL
	}
	if len(out) == 0 {
		r.errs = append(r.errs, fmt.Errorf("%s must define at least one label=url entry", key))
		return nil
	}
	if len(out) > maxUpstreams {
		r.errs = append(r.errs, fmt.Errorf("%s supports at most %d upstreams, got %d", key, maxUpstreams, len(out)))
	}
	return out
}

// check validates relationships between settings.
func (r *reader) check(c *Config) {
	p := c.Proxy
	upModes := 0
	if p.UpstreamURL != "" {
		upModes++
	}
	if len(p.UpstreamCmd) > 0 {
		upModes++
	}
	if len(p.Upstreams) > 0 {
		upModes++
	}
	switch {
	case upModes == 0:
		r.errs = append(r.errs, errors.New("exactly one of ZT_UPSTREAM_URL, ZT_UPSTREAM_CMD, or ZT_UPSTREAMS is required"))
	case upModes > 1:
		r.errs = append(r.errs, errors.New("set only one of ZT_UPSTREAM_URL, ZT_UPSTREAM_CMD, and ZT_UPSTREAMS"))
	}
	if len(p.Upstreams) > 0 {
		if p.Downstream != "http" {
			r.errs = append(r.errs, errors.New("ZT_UPSTREAMS requires ZT_DOWNSTREAM=http"))
		}
		if p.UpstreamTokenPath != "" {
			r.errs = append(r.errs, errors.New("ZT_UPSTREAM_TOKEN_PATH cannot be shared across ZT_UPSTREAMS; use mTLS or per-server ZT_UPSTREAM_TOKEN_DIR/<label>/<agentID>.token"))
		}
		if c.Policy.AllowUnsigned {
			r.errs = append(r.errs, errors.New("ZT_UPSTREAMS requires signed policy bundles (ZT_POLICY_ALLOW_UNSIGNED=true is forbidden)"))
		}
	}
	for key, u := range map[string]string{"ZT_UPSTREAM_URL": p.UpstreamURL, "ZT_APPROVER_URL": p.ApproverURL} {
		if u != "" && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			r.errs = append(r.errs, fmt.Errorf("%s must be an http or https URL", key))
		}
	}
	if p.Approver == "sandbox" && p.ApproverURL == "" {
		r.errs = append(r.errs, errors.New("ZT_APPROVER=sandbox needs ZT_APPROVER_URL"))
	}
	if !c.Policy.AllowUnsigned && c.Policy.PubkeyPath == "" {
		r.errs = append(r.errs, errors.New("ZT_POLICY_PUBKEY_PATH is required unless ZT_POLICY_ALLOW_UNSIGNED=true (tests only)"))
	}
	if p.Downstream == "stdio" && p.AgentTokenFromEnv == "" && c.Identity.Source == "bearer" {
		r.errs = append(r.errs, errors.New("stdio downstream needs ZT_AGENT_TOKEN (or a ZT_TOKEN_SOURCE that provides one)"))
	}
	if p.CallTimeout <= 0 || p.CallTimeout > 29*time.Second {
		r.errs = append(r.errs, errors.New("ZT_CALL_TIMEOUT must be between 1ns and 29s (the sandbox allows 30s per call)"))
	}
	if p.ApproverTimeout < time.Second || p.ApproverTimeout > 120*time.Second {
		r.errs = append(r.errs, errors.New("ZT_APPROVER_TIMEOUT must be between 1s and 120s"))
	}
	if p.MaxInflight < 1 || p.MaxInflight > 1<<20 {
		r.errs = append(r.errs, errors.New("ZT_MAX_INFLIGHT must be between 1 and 1048576"))
	}
	if p.MaxInflightAgent < 1 || p.MaxInflightAgent > 1<<20 {
		r.errs = append(r.errs, errors.New("ZT_MAX_INFLIGHT_PER_AGENT must be between 1 and 1048576"))
	}
	if p.MaxSessions < 1 || p.MaxSessions > 1<<20 {
		r.errs = append(r.errs, errors.New("ZT_MAX_SESSIONS must be between 1 and 1048576"))
	}
	if p.MaxSessionsAgent < 1 || p.MaxSessionsAgent > p.MaxSessions {
		r.errs = append(r.errs, errors.New("ZT_MAX_SESSIONS_PER_AGENT must be between 1 and ZT_MAX_SESSIONS"))
	}
	if p.SessionIdleTTL <= 0 || p.SessionIdleTTL > 24*time.Hour {
		r.errs = append(r.errs, errors.New("ZT_SESSION_IDLE_TTL must be between 1ns and 24h"))
	}
	if c.Detect.ClassifierWorkers < 1 || c.Detect.ClassifierWorkers > 64 {
		r.errs = append(r.errs, errors.New("ZT_CLASSIFIER_WORKERS must be between 1 and 64"))
	}
	if c.Detect.ClassifierIntraOp < 1 || c.Detect.ClassifierIntraOp > 64 {
		r.errs = append(r.errs, errors.New("ZT_CLASSIFIER_INTRA_OP must be between 1 and 64"))
	}
	if c.Detect.ClassifierBudget < 100*time.Millisecond || c.Detect.ClassifierBudget > 5*time.Second {
		r.errs = append(r.errs, errors.New("ZT_CLASSIFIER_BUDGET must be between 100ms and 5s"))
	} else {
		scanBudget := max(time.Second, c.Detect.ClassifierBudget+300*time.Millisecond)
		reserve := max(1500*time.Millisecond, scanBudget+500*time.Millisecond)
		if p.CallTimeout > 0 && p.CallTimeout <= reserve {
			r.errs = append(r.errs, fmt.Errorf("ZT_CALL_TIMEOUT (%s) must exceed derived post-upstream reserve (%s)", p.CallTimeout, reserve))
		}
	}
	if p.StrictMode {
		r.checkStrict(c)
	}
}

// checkStrict refuses insecure dev/demo shortcuts when ZT_STRICT_MODE=true (ARC-12).
func (r *reader) checkStrict(c *Config) {
	p := c.Proxy
	if c.Policy.AllowUnsigned {
		r.errs = append(r.errs, errors.New("ZT_STRICT_MODE forbids ZT_POLICY_ALLOW_UNSIGNED=true"))
	}
	for _, d := range c.Detect.Detectors {
		if strings.EqualFold(d, "none") {
			r.errs = append(r.errs, errors.New("ZT_STRICT_MODE forbids ZT_DETECTORS=none"))
			break
		}
	}
	if !detectorFamilyEnabled(c.Detect.Detectors, "classifier") {
		r.errs = append(r.errs, errors.New("ZT_STRICT_MODE requires the classifier family in ZT_DETECTORS"))
	}
	if p.Downstream == "http" {
		if p.TLSCertPath == "" || p.TLSKeyPath == "" {
			r.errs = append(r.errs, errors.New("ZT_STRICT_MODE requires ZT_TLS_CERT_PATH and ZT_TLS_KEY_PATH for HTTP downstream"))
		}
		if len(p.AllowedHosts) == 0 {
			r.errs = append(r.errs, errors.New("ZT_STRICT_MODE requires non-empty ZT_ALLOWED_HOSTS"))
		}
	}
	if p.UpstreamURL != "" && !strings.HasPrefix(p.UpstreamURL, "https://") {
		r.errs = append(r.errs, errors.New("ZT_STRICT_MODE requires https:// ZT_UPSTREAM_URL"))
	}
	if len(p.Upstreams) > 0 {
		for label, rawURL := range p.Upstreams {
			if !strings.HasPrefix(rawURL, "https://") {
				r.errs = append(r.errs, fmt.Errorf("ZT_STRICT_MODE requires https:// for ZT_UPSTREAMS[%s]", label))
			}
		}
		if p.UpstreamCAPath == "" || p.UpstreamCertPath == "" || p.UpstreamKeyPath == "" {
			r.errs = append(r.errs, errors.New("ZT_STRICT_MODE with ZT_UPSTREAMS requires upstream mTLS (ZT_UPSTREAM_CA_PATH, ZT_UPSTREAM_CERT_PATH, ZT_UPSTREAM_KEY_PATH)"))
		}
	}
	if p.Approver == "sandbox" {
		if !strings.HasPrefix(p.ApproverURL, "https://") {
			r.errs = append(r.errs, errors.New("ZT_STRICT_MODE requires https:// ZT_APPROVER_URL"))
		}
		if p.ApproverPubkeyPath == "" {
			r.errs = append(r.errs, errors.New("ZT_STRICT_MODE requires ZT_APPROVER_PUBKEY_PATH for signed step-up receipts"))
		}
	}
	if c.Audit.WitnessSock == "" || c.Audit.WitnessPubkeyPath == "" {
		r.errs = append(r.errs, errors.New("ZT_STRICT_MODE requires ZT_AUDIT_WITNESS_SOCK and ZT_AUDIT_WITNESS_PUBKEY_PATH"))
	}
	if c.Audit.WitnessAnchorReadDir == "" {
		r.errs = append(r.errs, errors.New("ZT_STRICT_MODE requires ZT_AUDIT_WITNESS_ANCHOR_READ_DIR for witness recovery reconciliation"))
	}
	if c.Identity.ReplayMode == "allow_reuse" {
		if p.Downstream == "http" {
			if p.TLSClientCAPath == "" || !p.TLSRequireClientCert || !c.Identity.RequireClientCert {
				r.errs = append(r.errs, errors.New("ZT_STRICT_MODE with ZT_TOKEN_REPLAY_MODE=allow_reuse on HTTP downstream requires ZT_TLS_CLIENT_CA_PATH, ZT_TLS_REQUIRE_CLIENT_CERT=true, and ZT_TOKEN_REQUIRE_CNF=true"))
			}
		} else if p.TLSClientCAPath == "" {
			r.errs = append(r.errs, errors.New("ZT_STRICT_MODE requires ZT_TOKEN_REPLAY_MODE=single_use or ZT_TLS_CLIENT_CA_PATH for mTLS sender constraint"))
		}
	}
	if p.AdminAddr != "" && !isLoopbackAddr(p.AdminAddr) {
		if p.AdminTLSCertPath == "" || p.AdminTLSKeyPath == "" {
			r.errs = append(r.errs, errors.New("ZT_STRICT_MODE requires ZT_ADMIN_TLS_CERT_PATH and ZT_ADMIN_TLS_KEY_PATH for non-loopback ZT_ADMIN_ADDR"))
		}
		if p.AdminTokenPath == "" && p.AdminTLSClientCAPath == "" {
			r.errs = append(r.errs, errors.New("ZT_STRICT_MODE requires ZT_ADMIN_TOKEN_PATH or ZT_ADMIN_TLS_CLIENT_CA_PATH for non-loopback ZT_ADMIN_ADDR"))
		}
	}
	if c.Telemetry.TraceEndpoint != "" && !strings.HasPrefix(c.Telemetry.TraceEndpoint, "https://") {
		r.errs = append(r.errs, errors.New("ZT_STRICT_MODE requires https:// OTLP trace endpoint"))
	}
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// telemetry reads the standard OpenTelemetry variables (PROXY D16). OTEL_EXPORTER_OTLP_TRACES_* override the
// generic OTEL_EXPORTER_OTLP_* ones, as in the OTel specification; the generic endpoint gets "/v1/traces" appended.
func (r *reader) telemetry(t *Telemetry) {
	t.ServiceName = r.str("OTEL_SERVICE_NAME", "zt-broker")
	t.Sampler = r.oneOf("OTEL_TRACES_SAMPLER", "always_on", "always_on", "always_off", "traceidratio",
		"parentbased_always_on", "parentbased_always_off", "parentbased_traceidratio")
	t.SamplerArg = r.ratio("OTEL_TRACES_SAMPLER_ARG", 1)
	if r.boolean("OTEL_SDK_DISABLED", false) {
		return
	}
	switch v := r.str("OTEL_TRACES_EXPORTER", "otlp"); v {
	case "otlp":
	case "none":
		return
	default:
		r.errs = append(r.errs, fmt.Errorf("OTEL_TRACES_EXPORTER must be otlp or none, got %q", v))
		return
	}
	if u, ok := r.raw("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"); ok {
		t.TraceEndpoint = u
	} else if u, ok := r.raw("OTEL_EXPORTER_OTLP_ENDPOINT"); ok {
		t.TraceEndpoint = strings.TrimRight(u, "/") + "/v1/traces"
	}
	if t.TraceEndpoint == "" {
		return
	}
	if !strings.HasPrefix(t.TraceEndpoint, "http://") && !strings.HasPrefix(t.TraceEndpoint, "https://") {
		r.errs = append(r.errs, errors.New("OTEL_EXPORTER_OTLP_ENDPOINT must be an http or https URL (only OTLP/HTTP is supported)"))
	} else if strings.HasPrefix(t.TraceEndpoint, "http://") && !isLoopbackURL(t.TraceEndpoint) {
		r.errs = append(r.errs, errors.New("OTEL_EXPORTER_OTLP_ENDPOINT must use https:// for non-loopback collectors"))
	}
	proto := r.str("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.TraceEncoding = r.oneOf("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", proto, "http/protobuf", "http/json")
	t.TraceHeaders = r.headers("OTEL_EXPORTER_OTLP_HEADERS")
	for k, v := range r.headers("OTEL_EXPORTER_OTLP_TRACES_HEADERS") {
		t.TraceHeaders[k] = v
	}
	timeout := r.int64("OTEL_EXPORTER_OTLP_TIMEOUT", 10000)
	t.TraceTimeout = time.Duration(r.int64("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", timeout)) * time.Millisecond
}

// headers parses the OTel "k1=v1,k2=v2" header list with percent-encoded values. Error messages never include
// the values (they are usually credentials).
func (r *reader) headers(key string) map[string]string {
	out := map[string]string{}
	v, ok := r.raw(key)
	if !ok {
		return out
	}
	for _, pair := range strings.Split(v, ",") {
		if pair = strings.TrimSpace(pair); pair == "" {
			continue
		}
		k, val, found := strings.Cut(pair, "=")
		k = strings.TrimSpace(k)
		dec, err := url.QueryUnescape(strings.TrimSpace(val))
		if !found || k == "" || err != nil || strings.ContainsAny(k+dec, "\r\n") {
			r.errs = append(r.errs, fmt.Errorf("%s must be a comma-separated list of name=value pairs", key))
			return map[string]string{}
		}
		out[k] = dec
	}
	return out
}

func (r *reader) ratio(key string, def float64) float64 {
	v, ok := r.raw(key)
	if !ok {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 || f > 1 {
		r.errs = append(r.errs, fmt.Errorf("%s must be a number between 0 and 1, got %q", key, v))
		return def
	}
	return f
}

func dirOf(path string) string {
	if i := strings.LastIndex(path, "/"); i > 0 {
		return path[:i]
	}
	return "."
}

func detectorFamilyEnabled(detectors []string, family string) bool {
	if len(detectors) == 0 {
		return true
	}
	for _, d := range detectors {
		if strings.EqualFold(d, "none") {
			return false
		}
		if strings.EqualFold(d, "all") || strings.EqualFold(d, family) {
			return true
		}
	}
	return false
}

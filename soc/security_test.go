package soc

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/internal/tlsutil"
)

func TestSOCOAuthAndCSP(t *testing.T) {
	_, logPath, pubPath, ckptDir := fixtureLog(t, 2)
	const token = "soc-secret-token"
	srv, err := New(Options{AuditPath: logPath, PubkeyPath: pubPath, CheckpointDir: ckptDir, AuthToken: token})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv.Start(ctx)
	waitForSeq(t, srv, 2)
	h := srv.Handler()

	do := func(method, path, auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Unauthenticated requests to protected routes are rejected.
	for _, path := range []string{"/", "/console", "/events", "/api/summary", "/api/record/1", "/assets/mona-sans.woff2"} {
		rec := do(http.MethodGet, path, "")
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without auth = %d, want 401", path, rec.Code)
		}
	}
	if rec := do(http.MethodGet, "/healthz", ""); rec.Code != http.StatusOK {
		t.Errorf("GET /healthz without auth = %d, want 200", rec.Code)
	}

	// Valid bearer token succeeds.
	if rec := do(http.MethodGet, "/api/summary", "Bearer "+token); rec.Code != http.StatusOK {
		t.Errorf("GET /api/summary with bearer = %d, want 200", rec.Code)
	} else if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("summary content-type = %q", ct)
	}
	if rec := do(http.MethodGet, "/console", "Bearer "+token); rec.Code != http.StatusOK {
		t.Errorf("GET /console with bearer = %d, want 200", rec.Code)
	}
	if rec := do(http.MethodGet, "/api/summary", "Bearer wrong-token"); rec.Code != http.StatusUnauthorized {
		t.Errorf("GET /api/summary with wrong bearer = %d, want 401", rec.Code)
	}

	// HTTP Basic auth with the token as password supports browser login.
	req := httptest.NewRequest(http.MethodGet, "/console", nil)
	req.SetBasicAuth("soc", token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("GET /console with basic auth = %d, want 200", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/summary", nil)
	req.SetBasicAuth("soc", "wrong-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("GET /api/summary with wrong basic auth = %d, want 401", rec.Code)
	}

	// CSP must not allow arbitrary inline scripts, but keeps inline styles.
	for _, path := range []string{"/", "/console"} {
		rec := do(http.MethodGet, path, "Bearer "+token)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, rec.Code)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if strings.Contains(csp, "script-src 'unsafe-inline'") || strings.Contains(csp, "script-src 'none'") {
			t.Errorf("%s CSP script-src is not hash-restricted: %q", path, csp)
		}
		if !strings.Contains(csp, "script-src 'sha256-") {
			t.Errorf("%s CSP missing script hash: %q", path, csp)
		}
		if !strings.Contains(csp, "style-src 'unsafe-inline'") {
			t.Errorf("%s CSP lost inline style support: %q", path, csp)
		}
	}

	// Auth token file is read on startup.
	tokPath := filepath.Join(t.TempDir(), "soc.token")
	if err := os.WriteFile(tokPath, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv2, err := New(Options{AuditPath: logPath, PubkeyPath: pubPath, CheckpointDir: ckptDir, AuthTokenPath: tokPath})
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/summary", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	srv2.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("token-file auth = %d, want 200", rec.Code)
	}
	if _, err := New(Options{AuditPath: logPath, AuthTokenPath: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Error("New accepted missing auth token file")
	}
}

func TestMetricsScrapeOverMTLS(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := tlsutil.GenerateCA(caCert, caKey, "test-ca"); err != nil {
		t.Fatal(err)
	}
	brokerCert := filepath.Join(dir, "broker.crt")
	brokerKey := filepath.Join(dir, "broker.key")
	if err := tlsutil.IssueLeaf(caCert, caKey, brokerCert, brokerKey, "broker", []string{"broker", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, true, false); err != nil {
		t.Fatal(err)
	}
	socCert := filepath.Join(dir, "soc.crt")
	socKey := filepath.Join(dir, "soc.key")
	if err := tlsutil.IssueLeaf(caCert, caKey, socCert, socKey, "soc", []string{"soc", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, false, true); err != nil {
		t.Fatal(err)
	}

	const metricsToken = "metrics-bearer-token"
	serverTLS, err := tlsutil.ServerConfig(brokerCert, brokerKey, caCert, true)
	if err != nil {
		t.Fatal(err)
	}
	metricsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"stages":{"decide":{"p50":120,"p99":450}}}`))
	})
	ts := httptest.NewUnstartedServer(tlsutil.RequireAuth("soc", metricsToken, metricsHandler))
	ts.TLS = serverTLS
	ts.StartTLS()
	defer ts.Close()
	metricsURL := ts.URL + "/metrics"

	// Full New() wiring with cert, CA, key and token file succeeds.
	_, logPath, pubPath, ckptDir := fixtureLog(t, 1)
	tmpTok := filepath.Join(t.TempDir(), "metrics.token")
	if err := os.WriteFile(tmpTok, []byte(metricsToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		AuditPath: logPath, PubkeyPath: pubPath, CheckpointDir: ckptDir,
		MetricsURL:       metricsURL,
		MetricsCAPath:    caCert,
		MetricsCertPath:  socCert,
		MetricsKeyPath:   socKey,
		MetricsTokenPath: tmpTok,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.metrics.refresh(context.Background())
	st := srv.metrics.snapshot()
	if !st.Available || len(st.Stages) != 1 || st.Stages[0].Stage != "decide" || st.Stages[0].P50US != 120 {
		t.Fatalf("authenticated mTLS scrape failed: %+v", st)
	}

	failureCases := []struct {
		name       string
		cert, key  string
		token      string
		wantDetail string
	}{
		{"missing client cert", "", "", metricsToken, "metrics unreachable"},
		{"missing bearer token", socCert, socKey, "", "metrics returned HTTP 401"},
		{"wrong bearer token", socCert, socKey, "wrong", "metrics returned HTTP 401"},
	}
	for _, tc := range failureCases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := newMetricsFetcher(metricsURL, caCert, tc.cert, tc.key, tc.token)
			if err != nil {
				t.Fatal(err)
			}
			f.refresh(context.Background())
			got := f.snapshot()
			if got.Available {
				t.Fatalf("%s unexpectedly succeeded: %+v", tc.name, got)
			}
			if got.Detail != tc.wantDetail {
				t.Fatalf("%s detail = %q, want %q", tc.name, got.Detail, tc.wantDetail)
			}
		})
	}

	// Invalid metrics TLS material is rejected at construction time.
	if _, err := New(Options{
		AuditPath: logPath, MetricsURL: metricsURL,
		MetricsCAPath:    filepath.Join(dir, "missing-ca.crt"),
		MetricsCertPath:  socCert,
		MetricsKeyPath:   socKey,
		MetricsTokenPath: tmpTok,
	}); err == nil {
		t.Fatal("New accepted missing metrics CA")
	}
}

func TestAuthCheckEndpoint(t *testing.T) {
	_, logPath, pubPath, ckptDir := fixtureLog(t, 1)
	srv, err := New(Options{
		AuditPath:     logPath,
		PubkeyPath:    pubPath,
		CheckpointDir: ckptDir,
		AuthToken:     "soc-secret-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Unauthenticated request must fail with 401 and Basic challenge.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth-check", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/auth-check = %d, want 401", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("WWW-Authenticate"), `Basic realm="arcus-soc"`) {
		t.Fatalf("missing WWW-Authenticate header: %q", rec.Header().Get("WWW-Authenticate"))
	}

	// Valid Basic auth succeeds with 204.
	req := httptest.NewRequest(http.MethodGet, "/api/auth-check", nil)
	req.SetBasicAuth("soc", "soc-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("basic auth /api/auth-check = %d, want 204", rec.Code)
	}

	// Valid Bearer auth succeeds with 204.
	req = httptest.NewRequest(http.MethodGet, "/api/auth-check", nil)
	req.Header.Set("Authorization", "Bearer soc-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("bearer auth /api/auth-check = %d, want 204", rec.Code)
	}
}

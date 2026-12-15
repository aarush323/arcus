package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func writeToken(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPKIAndMTLSHandshake(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := GenerateCA(caCert, caKey, "test-ca"); err != nil {
		t.Fatal(err)
	}
	srvCert := filepath.Join(dir, "server.crt")
	srvKey := filepath.Join(dir, "server.key")
	if err := IssueLeaf(caCert, caKey, srvCert, srvKey, "server", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, true, false); err != nil {
		t.Fatal(err)
	}
	cliCert := filepath.Join(dir, "client.crt")
	cliKey := filepath.Join(dir, "client.key")
	if err := IssueLeaf(caCert, caKey, cliCert, cliKey, "agent-client", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, false, true); err != nil {
		t.Fatal(err)
	}

	// Idempotency: a second call must not change generated files.
	caBefore, _ := os.ReadFile(caCert)
	leafBefore, _ := os.ReadFile(srvCert)
	if err := GenerateCA(caCert, caKey, "test-ca"); err != nil {
		t.Fatal(err)
	}
	if err := IssueLeaf(caCert, caKey, srvCert, srvKey, "server", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, true, false); err != nil {
		t.Fatal(err)
	}
	caAfter, _ := os.ReadFile(caCert)
	leafAfter, _ := os.ReadFile(srvCert)
	if string(caBefore) != string(caAfter) || string(leafBefore) != string(leafAfter) {
		t.Fatal("PKI generation is not idempotent")
	}
	for _, p := range []string{caKey, srvKey, cliKey} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 0600", filepath.Base(p), fi.Mode().Perm())
		}
	}
	for _, p := range []string{caCert, srvCert, cliCert} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o644 {
			t.Errorf("%s mode = %o, want 0644", filepath.Base(p), fi.Mode().Perm())
		}
	}

	serverTLS, err := ServerConfig(srvCert, srvKey, caCert, true)
	if err != nil {
		t.Fatal(err)
	}
	if serverTLS.MinVersion != tls.VersionTLS13 {
		t.Fatalf("server MinVersion = %x", serverTLS.MinVersion)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, serverTLS)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}),
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })
	url := "https://" + ln.Addr().String() + "/"

	// Valid client certificate succeeds.
	cliTLS, err := ClientConfig(caCert, cliCert, cliKey, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	okClient := &http.Client{Transport: &http.Transport{TLSClientConfig: cliTLS}}
	resp, err := okClient.Get(url)
	if err != nil {
		t.Fatalf("mTLS request with client cert failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("mTLS response = %d %q", resp.StatusCode, body)
	}

	// Missing client certificate must be rejected by the server.
	noCertTLS, err := ClientConfig(caCert, "", "", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	badClient := &http.Client{Transport: &http.Transport{TLSClientConfig: noCertTLS, DisableKeepAlives: true}}
	if resp, err := badClient.Get(url); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("request without client cert unexpectedly succeeded with %d", resp.StatusCode)
	}

	// Server requiring client certs without a CA is a configuration error.
	if _, err := ServerConfig(srvCert, srvKey, "", true); err == nil {
		t.Fatal("ServerConfig accepted requireClientCert with empty CA")
	}
	if _, err := ClientConfig(caCert, cliCert, "", "localhost"); err == nil {
		t.Fatal("ClientConfig accepted cert without key")
	}
}

func TestRequireAuthAndBearer(t *testing.T) {
	if !CheckBearer("Bearer secret-token", "secret-token") {
		t.Fatal("valid bearer token rejected")
	}
	if CheckBearer("Bearer wrong", "secret-token") {
		t.Fatal("wrong bearer token accepted")
	}
	if CheckBearer("Basic secret-token", "secret-token") {
		t.Fatal("non-bearer scheme accepted")
	}
	if CheckBearer("Bearer secret-token", "") {
		t.Fatal("empty expected token accepted")
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "allowed")
	})
	h := RequireAuth("agent-client", "secret-token", next)
	peerCert := &x509.Certificate{Subject: pkix.Name{CommonName: "agent-client"}}

	tests := []struct {
		name       string
		tlsState   *tls.ConnectionState
		authHeader string
		want       int
	}{
		{"valid CN and bearer", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{peerCert}}, "Bearer secret-token", http.StatusOK},
		{"missing client cert", nil, "Bearer secret-token", http.StatusUnauthorized},
		{"wrong CN", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "other"}}}}, "Bearer secret-token", http.StatusForbidden},
		{"wrong bearer", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{peerCert}}, "Bearer nope", http.StatusUnauthorized},
		{"missing bearer", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{peerCert}}, "", http.StatusUnauthorized},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.TLS = tc.tlsState
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}

	// Bearer-only wrapper.
	bearerOnly := RequireAuth("", "tok", next)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	bearerOnly.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bearer-only status = %d", rec.Code)
	}
}

func TestReadTokenFile(t *testing.T) {
	p := writeToken(t, "  abc123 \n")
	got, err := ReadTokenFile(p)
	if err != nil || got != "abc123" {
		t.Fatalf("ReadTokenFile = %q, %v", got, err)
	}
	empty := writeToken(t, " \n")
	if _, err := ReadTokenFile(empty); err == nil {
		t.Fatal("empty token file accepted")
	}
	if _, err := ReadTokenFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing token file accepted")
	}
}

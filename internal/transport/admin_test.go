package transport

import (
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/aarush323/zscalerthon/internal/tlsutil"
)

func TestAdminServerWithBearerAuth(t *testing.T) {
	srv := NewAdminServerWithAuth("127.0.0.1:0", func() bool { return true }, nil, nil, "admin-secret-token")
	ts := httptest.NewServer(srv.Handler)
	defer ts.Close()

	// /healthz stays minimal liveness-only without auth.
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
	}

	// /metrics and /readyz reject missing or wrong bearer token.
	for _, path := range []string{"/metrics", "/readyz"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s without auth status = %d, want 401", path, resp.StatusCode)
		}

		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer wrong")
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s with wrong bearer status = %d, want 401", path, resp.StatusCode)
		}

		req, _ = http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer admin-secret-token")
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s with valid bearer status = %d, want 200", path, resp.StatusCode)
		}
	}
}

func TestAdminServerWithMTLSOrBearer(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := tlsutil.GenerateCA(caCert, caKey, "arcus-admin-ca"); err != nil {
		t.Fatal(err)
	}
	srvCert := filepath.Join(dir, "admin.crt")
	srvKey := filepath.Join(dir, "admin.key")
	if err := tlsutil.IssueLeaf(caCert, caKey, srvCert, srvKey, "broker-admin", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, true, false); err != nil {
		t.Fatal(err)
	}
	clientCert := filepath.Join(dir, "soc.crt")
	clientKey := filepath.Join(dir, "soc.key")
	if err := tlsutil.IssueLeaf(caCert, caKey, clientCert, clientKey, "soc", nil, nil, false, true); err != nil {
		t.Fatal(err)
	}

	srvTLS, err := tlsutil.ServerConfig(srvCert, srvKey, caCert, false)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewAdminServerWithAuth("127.0.0.1:0", func() bool { return true }, nil, srvTLS, "fallback-token")
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.TLS = srv.TLSConfig
	ts.StartTLS()
	defer ts.Close()

	// Client without client cert and without bearer token: /healthz 200, /metrics 401, /readyz 401.
	noCertTLS, err := tlsutil.ClientConfig(caCert, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	noCertHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: noCertTLS}}
	resp, err := noCertHTTP.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz without client cert = %d, want 200", resp.StatusCode)
	}
	for _, path := range []string{"/metrics", "/readyz"} {
		resp, err := noCertHTTP.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s without cert or bearer = %d, want 401", path, resp.StatusCode)
		}
		// Valid bearer token over TLS succeeds without client cert.
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer fallback-token")
		resp, err = noCertHTTP.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s with bearer over TLS = %d, want 200", path, resp.StatusCode)
		}
	}

	// Valid mTLS client cert (CN=soc) succeeds without bearer token.
	mtlsCfg, err := tlsutil.ClientConfig(caCert, clientCert, clientKey, "")
	if err != nil {
		t.Fatal(err)
	}
	mtlsHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: mtlsCfg}}
	for _, path := range []string{"/metrics", "/readyz"} {
		resp, err := mtlsHTTP.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s with mTLS CN=soc = %d, want 200", path, resp.StatusCode)
		}
	}

	// Valid mTLS client cert (CN=admin) also succeeds without bearer token.
	adminCert := filepath.Join(dir, "admin-client.crt")
	adminKey := filepath.Join(dir, "admin-client.key")
	if err := tlsutil.IssueLeaf(caCert, caKey, adminCert, adminKey, "admin", nil, nil, false, true); err != nil {
		t.Fatal(err)
	}
	adminCfg, err := tlsutil.ClientConfig(caCert, adminCert, adminKey, "")
	if err != nil {
		t.Fatal(err)
	}
	adminHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: adminCfg}}
	for _, path := range []string{"/metrics", "/readyz"} {
		resp, err := adminHTTP.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s with mTLS CN=admin = %d, want 200", path, resp.StatusCode)
		}
	}

	// Ordinary agent client certs signed by the same CA must be rejected with 403 Forbidden.
	for _, cn := range []string{"agent-client", "finance"} {
		agentCert := filepath.Join(dir, cn+".crt")
		agentKey := filepath.Join(dir, cn+".key")
		if err := tlsutil.IssueLeaf(caCert, caKey, agentCert, agentKey, cn, nil, nil, false, true); err != nil {
			t.Fatal(err)
		}
		agentCfg, err := tlsutil.ClientConfig(caCert, agentCert, agentKey, "")
		if err != nil {
			t.Fatal(err)
		}
		agentHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: agentCfg}}
		for _, path := range []string{"/metrics", "/readyz"} {
			resp, err := agentHTTP.Get(ts.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s with mTLS CN=%s = %d, want 403", path, cn, resp.StatusCode)
			}
		}
	}
}

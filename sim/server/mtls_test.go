package server

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/aarush323/zscalerthon/internal/tlsutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestAcmeSimMTLSBrokerOnlyAuth(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := tlsutil.GenerateCA(caCert, caKey, "arcus-test-ca"); err != nil {
		t.Fatal(err)
	}
	srvCert := filepath.Join(dir, "acmesim.crt")
	srvKey := filepath.Join(dir, "acmesim.key")
	if err := tlsutil.IssueLeaf(caCert, caKey, srvCert, srvKey, "acmesim", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, true, false); err != nil {
		t.Fatal(err)
	}
	brokerCert := filepath.Join(dir, "broker.crt")
	brokerKey := filepath.Join(dir, "broker.key")
	if err := tlsutil.IssueLeaf(caCert, caKey, brokerCert, brokerKey, "broker", nil, nil, false, true); err != nil {
		t.Fatal(err)
	}
	socCert := filepath.Join(dir, "soc.crt")
	socKey := filepath.Join(dir, "soc.key")
	if err := tlsutil.IssueLeaf(caCert, caKey, socCert, socKey, "soc", nil, nil, false, true); err != nil {
		t.Fatal(err)
	}

	srvTLS, err := tlsutil.ServerConfig(srvCert, srvKey, caCert, true)
	if err != nil {
		t.Fatal(err)
	}
	svc := newTestService(t, "")
	ts := httptest.NewUnstartedServer(svc.HandlerWithAuth("broker", ""))
	ts.TLS = srvTLS
	ts.StartTLS()
	defer ts.Close()

	// (a) mTLS call from CN=broker succeeds via full MCP Streamable HTTP.
	brokerTLS, err := tlsutil.ClientConfig(caCert, brokerCert, brokerKey, "")
	if err != nil {
		t.Fatal(err)
	}
	brokerHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: brokerTLS}}
	client := mcp.NewClient(&mcp.Implementation{Name: "broker-test", Version: "1"}, nil)
	cs, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   ts.URL + "/mcp",
		HTTPClient: brokerHTTP,
	}, nil)
	if err != nil {
		t.Fatalf("mTLS broker connect failed: %v", err)
	}
	defer cs.Close()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "kb_search", Arguments: map[string]any{"query": "payroll"},
	})
	if err != nil || res.IsError {
		t.Fatalf("mTLS broker tool call failed: res=%+v err=%v", res, err)
	}

	// (b1) Direct call without a client certificate fails at TLS handshake.
	noCertTLS, err := tlsutil.ClientConfig(caCert, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	noCertHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: noCertTLS}}
	if _, err := noCertHTTP.Post(ts.URL+"/mcp", "application/json", bytes.NewReader([]byte(`{}`))); err == nil {
		t.Fatal("direct call without client certificate unexpectedly succeeded")
	}

	// (b2) Direct call with wrong CN (CN=soc) fails with 403 Forbidden.
	socTLS, err := tlsutil.ClientConfig(caCert, socCert, socKey, "")
	if err != nil {
		t.Fatal(err)
	}
	socHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: socTLS}}
	resp, err := socHTTP.Post(ts.URL+"/mcp", "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatalf("soc request transport error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CN=soc status = %d, want 403 Forbidden", resp.StatusCode)
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:9000", "localhost:9000", "[::1]:9000"} {
		if !IsLoopbackAddr(addr) {
			t.Errorf("IsLoopbackAddr(%q) = false, want true", addr)
		}
	}
	for _, addr := range []string{":9000", "0.0.0.0:9000", "[::]:9000", "10.0.0.5:9000", "acmesim:9000"} {
		if IsLoopbackAddr(addr) {
			t.Errorf("IsLoopbackAddr(%q) = true, want false", addr)
		}
	}
}

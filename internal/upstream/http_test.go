package upstream

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
	"github.com/aarush323/zscalerthon/internal/tlsutil"
)

// TestHTTPClient_DeadlineExceededPreserved (ARC-16 companion bug 1): HTTP timeouts during request round-trip,
// JSON body read, or SSE stream read preserve context.DeadlineExceeded alongside gateway.ErrUpstreamUnavailable.
func TestHTTPClient_DeadlineExceededPreserved(t *testing.T) {
	t.Run("request_round_trip", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer func() {
			close(release)
			srv.Close()
		}()

		client, err := NewHTTPClient(HTTPConfig{URL: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()

		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		_, err = client.Send(ctx, gateway.UpstreamRequest{
			Principal: core.Principal{AgentID: "finance"},
			Era:       core.Era{Version: mcp.V20251125},
			Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("u-to-1"), Method: "tools/call"},
		}, nil)
		if !errors.Is(err, gateway.ErrUpstreamUnavailable) {
			t.Fatalf("expected ErrUpstreamUnavailable, got %v", err)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded preserved, got %v", err)
		}
	})

	t.Run("json_body_read", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0"`))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer func() {
			close(release)
			srv.Close()
		}()

		client, err := NewHTTPClient(HTTPConfig{URL: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, err = client.Send(ctx, gateway.UpstreamRequest{
			Principal: core.Principal{AgentID: "finance"},
			Era:       core.Era{Version: mcp.V20251125},
			Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("u-to-2"), Method: "tools/call"},
		}, nil)
		if !errors.Is(err, gateway.ErrUpstreamUnavailable) {
			t.Fatalf("expected ErrUpstreamUnavailable, got %v", err)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded preserved during JSON body read, got %v", err)
		}
	})

	t.Run("sse_stream_read", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			n := &jsonrpc.Message{Kind: jsonrpc.KindNotification, Method: "notifications/progress", Params: jsontext.Value(`{"progress":10}`)}
			fmt.Fprintf(w, "data: %s\n\n", n.Encode())
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer func() {
			close(release)
			srv.Close()
		}()

		client, err := NewHTTPClient(HTTPConfig{URL: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, err = client.Send(ctx, gateway.UpstreamRequest{
			Principal: core.Principal{AgentID: "finance"},
			Era:       core.Era{Version: mcp.V20251125},
			Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("u-to-3"), Method: "tools/call"},
		}, nil)
		if !errors.Is(err, gateway.ErrUpstreamUnavailable) {
			t.Fatalf("expected ErrUpstreamUnavailable, got %v", err)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded preserved during SSE read, got %v", err)
		}
	})
}

// TestHTTPClient_ForwardsIdempotencyKeyHeader (ARC-16): OperationID is sent as X-Idempotency-Key when set
// and omitted when empty.
func TestHTTPClient_ForwardsIdempotencyKeyHeader(t *testing.T) {
	var lastKey atomic.Value
	lastKey.Store("")
	var hasHeader atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, present := r.Header["X-Idempotency-Key"]
		hasHeader.Store(present)
		lastKey.Store(r.Header.Get("X-Idempotency-Key"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jsonrpc.Response(jsonrpc.StringID("u-idem"), jsontext.Value(`{"content":[{"type":"text","text":"ok"}]}`)).Encode())
	}))
	defer srv.Close()

	client, err := NewHTTPClient(HTTPConfig{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	// With OperationID set.
	_, err = client.Send(context.Background(), gateway.UpstreamRequest{
		Msg:         &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("u-idem"), Method: "tools/call"},
		OperationID: "op_broker_0123456789abcdef0123456789abcdef",
	}, nil)
	if err != nil {
		t.Fatalf("Send with OperationID: %v", err)
	}
	if !hasHeader.Load() || lastKey.Load().(string) != "op_broker_0123456789abcdef0123456789abcdef" {
		t.Fatalf("X-Idempotency-Key = %q (present=%v), want op_broker_0123456789abcdef0123456789abcdef", lastKey.Load(), hasHeader.Load())
	}

	// Without OperationID.
	_, err = client.Send(context.Background(), gateway.UpstreamRequest{
		Msg: &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("u-idem"), Method: "tools/call"},
	}, nil)
	if err != nil {
		t.Fatalf("Send without OperationID: %v", err)
	}
	if hasHeader.Load() {
		t.Fatalf("X-Idempotency-Key unexpectedly present: %q", lastKey.Load())
	}
}

func TestMultiClient_MTLS(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := tlsutil.GenerateCA(caCert, caKey, "arcus-test-ca"); err != nil {
		t.Fatal(err)
	}
	srvCert := filepath.Join(dir, "up.crt")
	srvKey := filepath.Join(dir, "up.key")
	if err := tlsutil.IssueLeaf(caCert, caKey, srvCert, srvKey, "acmesim", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, true, false); err != nil {
		t.Fatal(err)
	}
	brokerCert := filepath.Join(dir, "broker.crt")
	brokerKey := filepath.Join(dir, "broker.key")
	if err := tlsutil.IssueLeaf(caCert, caKey, brokerCert, brokerKey, "broker", nil, nil, false, true); err != nil {
		t.Fatal(err)
	}

	srvTLS, err := tlsutil.ServerConfig(srvCert, srvKey, caCert, true)
	if err != nil {
		t.Fatal(err)
	}
	handler := tlsutil.RequireAuth("broker", "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jsonrpc.Response(jsonrpc.StringID("u-mtls"), jsontext.Value(`{"ok":true}`)).Encode())
	}))
	ts := httptest.NewUnstartedServer(handler)
	ts.TLS = srvTLS
	ts.StartTLS()
	defer ts.Close()

	clientTLS, err := tlsutil.ClientConfig(caCert, brokerCert, brokerKey, "")
	if err != nil {
		t.Fatal(err)
	}
	mc, err := NewMultiClient(MultiConfig{URL: ts.URL, TLSConfig: clientTLS})
	if err != nil {
		t.Fatal(err)
	}
	defer mc.CloseIdleConnections()

	resp, err := mc.Send(context.Background(), gateway.UpstreamRequest{
		Principal: core.Principal{AgentID: "finance"},
		Era:       core.Era{Version: mcp.V20251125},
		Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("u-mtls"), Method: "tools/list"},
	}, nil)
	if err != nil || resp.Msg == nil {
		t.Fatalf("mTLS Send failed: resp=%+v err=%v", resp, err)
	}

	// Without client cert, TLS handshake fails.
	noCertTLS, err := tlsutil.ClientConfig(caCert, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	mcNoCert, err := NewMultiClient(MultiConfig{URL: ts.URL, TLSConfig: noCertTLS})
	if err != nil {
		t.Fatal(err)
	}
	defer mcNoCert.CloseIdleConnections()
	if _, err := mcNoCert.Send(context.Background(), gateway.UpstreamRequest{
		Principal: core.Principal{AgentID: "finance"},
		Era:       core.Era{Version: mcp.V20251125},
		Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("u-mtls"), Method: "tools/list"},
	}, nil); err == nil {
		t.Fatal("expected mTLS failure without client certificate")
	}
}

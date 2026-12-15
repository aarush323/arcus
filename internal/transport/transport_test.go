package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/jsontext"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
)

type handlerFunc func(ctx context.Context, in gateway.Inbound, out gateway.Responder)

func (f handlerFunc) Handle(ctx context.Context, in gateway.Inbound, out gateway.Responder) {
	f(ctx, in, out)
}

func TestHTTPServer_ServerTimeouts(t *testing.T) {
	srv := NewHTTPServer(HTTPConfig{ListenAddr: "127.0.0.1:0"}, handlerFunc(func(context.Context, gateway.Inbound, gateway.Responder) {})).Server()
	if srv.ReadHeaderTimeout != 5*time.Second {
		t.Fatalf("ReadHeaderTimeout = %v, want 5s", srv.ReadHeaderTimeout)
	}
	if srv.IdleTimeout != 120*time.Second {
		t.Fatalf("IdleTimeout = %v, want 120s", srv.IdleTimeout)
	}
	if srv.MaxHeaderBytes != 64<<10 {
		t.Fatalf("MaxHeaderBytes = %d, want 65536", srv.MaxHeaderBytes)
	}
	if srv.ReadTimeout != 0 || srv.WriteTimeout != 0 {
		t.Fatalf("global ReadTimeout/WriteTimeout must be 0, got %v/%v", srv.ReadTimeout, srv.WriteTimeout)
	}
}

func TestHTTPServer_D3RejectionsAndValidPost(t *testing.T) {
	var gotInbound gateway.Inbound
	h := NewHTTPServer(HTTPConfig{
		AllowedOrigins: []string{"https://app.example"},
		AllowedHosts:   []string{"broker.local:8080"},
		MaxBodyBytes:   1024,
	}, handlerFunc(func(_ context.Context, in gateway.Inbound, out gateway.Responder) {
		gotInbound = in
		if in.Msg == nil {
			_ = out.Reply(nil, http.StatusNoContent, nil)
			return
		}
		if in.Msg.Kind == jsonrpc.KindNotification {
			_ = out.Reply(nil, http.StatusAccepted, nil)
			return
		}
		_ = out.Reply(jsonrpc.Response(in.Msg.ID, jsontext.Value(`{"ok":true}`)), http.StatusOK, map[string]string{
			mcp.HeaderSession: "sess-1",
		})
	}))

	validBody := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

	makeReq := func(method, body string) *http.Request {
		r := httptest.NewRequest(method, "http://broker.local:8080/mcp", strings.NewReader(body))
		r.Host = "broker.local:8080"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer tok-123")
		r.Header.Set("Accept", "application/json") // omits text/event-stream; must NOT be rejected
		r.Header.Set("Last-Event-ID", "ignored-42")
		return r
	}

	// Valid POST
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, makeReq(http.MethodPost, validBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("valid POST: status %d, body %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(mcp.HeaderSession) != "sess-1" {
		t.Fatalf("missing response Mcp-Session-Id")
	}
	if gotInbound.Token != "tok-123" || !gotInbound.HTTP || gotInbound.ReceivedAt.IsZero() {
		t.Fatalf("unexpected inbound: %+v", gotInbound)
	}

	// Notification -> 202
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, makeReq(http.MethodPost, `{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("notification: status %d, want 202", rec.Code)
	}

	// GET -> 405
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, makeReq(http.MethodGet, ""))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: status %d, want 405", rec.Code)
	}

	// PUT -> 405
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, makeReq(http.MethodPut, validBody))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT: status %d, want 405", rec.Code)
	}

	// DELETE -> forwarded
	rec = httptest.NewRecorder()
	delReq := makeReq(http.MethodDelete, "")
	delReq.Header.Set(mcp.HeaderSession, "sess-del")
	h.ServeHTTP(rec, delReq)
	if rec.Code != http.StatusNoContent || gotInbound.SessionID != "sess-del" || gotInbound.Msg != nil {
		t.Fatalf("DELETE: status %d, inbound %+v", rec.Code, gotInbound)
	}

	// Wrong Content-Type -> 415
	rec = httptest.NewRecorder()
	r := makeReq(http.MethodPost, validBody)
	r.Header.Set("Content-Type", "text/plain")
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong content-type: status %d, want 415", rec.Code)
	}

	// Disallowed Origin -> 403
	rec = httptest.NewRecorder()
	r = makeReq(http.MethodPost, validBody)
	r.Header.Set("Origin", "https://evil.example")
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad origin: status %d, want 403", rec.Code)
	}

	// Allowed Origin -> 200
	rec = httptest.NewRecorder()
	r = makeReq(http.MethodPost, validBody)
	r.Header.Set("Origin", "https://app.example")
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("allowed origin: status %d, want 200", rec.Code)
	}

	// Disallowed Host -> 403
	rec = httptest.NewRecorder()
	r = makeReq(http.MethodPost, validBody)
	r.Host = "evil.local:8080"
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad host: status %d, want 403", rec.Code)
	}

	// Duplicate security headers -> 400
	dupHeaders := []string{
		"Authorization", "Origin", "Host",
		mcp.HeaderProtocolVersion, mcp.HeaderMethod, mcp.HeaderName, mcp.HeaderSession,
		"Mcp-Param-Account",
	}
	for _, hdr := range dupHeaders {
		rec = httptest.NewRecorder()
		r = makeReq(http.MethodPost, validBody)
		r.Header.Add(hdr, "val1")
		r.Header.Add(hdr, "val2")
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("duplicate %s: status %d, want 400", hdr, rec.Code)
		}
	}

	// Batch JSON-RPC -> 400 + -32600
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, makeReq(http.MethodPost, `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "-32600") {
		t.Fatalf("batch: status %d, body %q", rec.Code, rec.Body.String())
	}

	// Duplicate JSON object key -> 400 + -32700
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, makeReq(http.MethodPost, `{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}`))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "-32700") {
		t.Fatalf("dup json key: status %d, body %q", rec.Code, rec.Body.String())
	}

	// Oversize body -> 413
	rec = httptest.NewRecorder()
	big := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"` + strings.Repeat("a", 2048) + `"}}`
	h.ServeHTTP(rec, makeReq(http.MethodPost, big))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize body: status %d, want 413", rec.Code)
	}
}

func TestHTTPServer_HostNotCheckedWhenUnset(t *testing.T) {
	h := NewHTTPServer(HTTPConfig{}, handlerFunc(func(_ context.Context, in gateway.Inbound, out gateway.Responder) {
		_ = out.Reply(jsonrpc.Response(in.Msg.ID, jsontext.Value(`{}`)), http.StatusOK, nil)
	}))
	r := httptest.NewRequest(http.MethodPost, "http://any-sandbox-host:8080/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	r.Host = "any-sandbox-host:8080"
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200 when AllowedHosts empty", rec.Code)
	}
}

func TestHTTPServer_AllowedHostsPortHandling(t *testing.T) {
	okHandler := handlerFunc(func(_ context.Context, in gateway.Inbound, out gateway.Responder) {
		_ = out.Reply(jsonrpc.Response(in.Msg.ID, jsontext.Value(`{"ok":true}`)), http.StatusOK, nil)
	})
	body := `{"jsonrpc":"2.0","id":1,"method":"ping"}`

	t.Run("bare hosts accept any valid port", func(t *testing.T) {
		h := NewHTTPServer(HTTPConfig{
			AllowedHosts: []string{"127.0.0.1", "localhost", "broker", "::1"},
		}, okHandler)
		cases := []struct {
			host string
			want int
		}{
			{"127.0.0.1:8080", http.StatusOK},
			{"127.0.0.1:18080", http.StatusOK},
			{"127.0.0.1", http.StatusOK},
			{"localhost:8080", http.StatusOK},
			{"LOCALHOST:8080", http.StatusOK},
			{"broker:8080", http.StatusOK},
			{"[::1]:8080", http.StatusOK},
			{"[::1]", http.StatusOK},
			{"evil.example:8080", http.StatusForbidden},
			{"127.0.0.1:notaport", http.StatusForbidden},
			{"127.0.0.1:", http.StatusForbidden},
			{"127.0.0.1:80:80", http.StatusForbidden},
			{"127.0.0.1:70000", http.StatusForbidden},
			{"", http.StatusForbidden},
		}
		for _, tc := range cases {
			r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", strings.NewReader(body))
			r.Host = tc.host
			r.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != tc.want {
				t.Errorf("Host=%q: status %d, want %d", tc.host, rec.Code, tc.want)
			}
		}
	})

	t.Run("explicit host:port enforces exact port", func(t *testing.T) {
		h := NewHTTPServer(HTTPConfig{
			AllowedHosts: []string{"broker.local:8080"},
		}, okHandler)
		cases := []struct {
			host string
			want int
		}{
			{"broker.local:8080", http.StatusOK},
			{"BROKER.LOCAL:8080", http.StatusOK},
			{"broker.local:9090", http.StatusForbidden},
			{"broker.local", http.StatusForbidden},
			{"evil.example:8080", http.StatusForbidden},
		}
		for _, tc := range cases {
			r := httptest.NewRequest(http.MethodPost, "http://broker.local:8080/mcp", strings.NewReader(body))
			r.Host = tc.host
			r.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != tc.want {
				t.Errorf("Host=%q: status %d, want %d", tc.host, rec.Code, tc.want)
			}
		}
	})
}

func TestHTTPServer_SSESwitching(t *testing.T) {
	h := NewHTTPServer(HTTPConfig{}, handlerFunc(func(ctx context.Context, in gateway.Inbound, out gateway.Responder) {
		if err := out.Notify(ctx, &jsonrpc.Message{
			Kind:   jsonrpc.KindNotification,
			Method: "notifications/progress",
			Params: jsontext.Value(`{"progress":50}`),
		}); err != nil {
			t.Errorf("Notify 1: %v", err)
		}
		if err := out.Notify(ctx, &jsonrpc.Message{
			Kind:   jsonrpc.KindNotification,
			Method: "notifications/progress",
			Params: jsontext.Value(`{"progress":100}`),
		}); err != nil {
			t.Errorf("Notify 2: %v", err)
		}
		if err := out.Reply(jsonrpc.Response(in.Msg.ID, jsontext.Value(`{"done":true}`)), http.StatusOK, nil); err != nil {
			t.Errorf("Reply: %v", err)
		}
	}))

	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call"}`))
	r.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, r)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}
	if buf := rec.Header().Get("X-Accel-Buffering"); buf != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want no", buf)
	}
	body := rec.Body.String()
	if strings.Count(body, "data: ") != 3 {
		t.Fatalf("expected 3 SSE data frames, got %q", body)
	}
	if !strings.Contains(body, `"progress":50`) || !strings.Contains(body, `"done":true`) {
		t.Fatalf("unexpected SSE body: %q", body)
	}
}

func TestHTTPServer_SlowlorisBodyTimeout(t *testing.T) {
	h := NewHTTPServer(HTTPConfig{
		BodyReadTimeout: 120 * time.Millisecond,
	}, handlerFunc(func(_ context.Context, in gateway.Inbound, out gateway.Responder) {
		_ = out.Reply(jsonrpc.Response(in.Msg.ID, jsontext.Value(`{}`)), http.StatusOK, nil)
	}))

	ts := httptest.NewServer(h)
	defer ts.Close()

	conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// Send headers claiming 100 bytes, write only 10 bytes, then stall.
	req := "POST /mcp HTTP/1.1\r\n" +
		"Host: " + ts.Listener.Addr().String() + "\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: 100\r\n\r\n" +
		`{"jsonrpc"`
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write partial request: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	if !strings.Contains(statusLine, "408") {
		t.Fatalf("expected 408 Request Timeout, got %q", statusLine)
	}
}

func TestHTTPServer_PanicRecovery(t *testing.T) {
	h := NewHTTPServer(HTTPConfig{}, handlerFunc(func(context.Context, gateway.Inbound, gateway.Responder) {
		panic("boom")
	}))
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	r.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "-32603") {
		t.Fatalf("panic recovery: status %d, body %q", rec.Code, rec.Body.String())
	}
}

func TestStdioServer_InvalidLinesConcurrentAndSerialised(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	var started sync.WaitGroup
	started.Add(2)
	release := make(chan struct{})

	srv := NewStdioServer(StdioConfig{
		StaticToken:  "stdio-tok",
		MaxLineBytes: 256,
	}, inR, outW, handlerFunc(func(ctx context.Context, in gateway.Inbound, out gateway.Responder) {
		if in.Token != "stdio-tok" || in.HTTP {
			t.Errorf("unexpected stdio inbound: %+v", in)
		}
		if in.Msg.Method == "slow" {
			started.Done()
			<-release
		}
		_ = out.Notify(ctx, &jsonrpc.Message{
			Kind:   jsonrpc.KindNotification,
			Method: "notifications/progress",
			Params: jsontext.Value(`{"step":1}`),
		})
		_ = out.Reply(jsonrpc.Response(in.Msg.ID, jsontext.Value(`{"ok":true}`)), 0, nil)
	}))

	done := make(chan error, 1)
	go func() {
		err := srv.Serve(context.Background())
		_ = outW.Close()
		done <- err
	}()

	var lines []string
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
	}()

	// 1. Invalid JSON -> -32700 without killing stream
	_, _ = io.WriteString(inW, "{bad json\n")
	// 2. Oversize line (> 256 bytes) -> -32700 without killing stream
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":9,"method":"x","params":{"pad":"`+strings.Repeat("a", 400)+`"}}`+"\n")
	// 3. Two concurrent requests
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"slow"}`+"\n")
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"slow"}`+"\n")

	started.Wait()
	close(release)
	_ = inW.Close()

	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	<-readDone

	// Expect 2 parse errors + 2*(notify + reply) = 6 valid JSON-RPC lines.
	if len(lines) != 6 {
		t.Fatalf("got %d lines, want 6: %v", len(lines), lines)
	}
	var parseErrs, results, notifies int
	for _, l := range lines {
		m, err := jsonrpc.Parse([]byte(l), jsonrpc.DefaultLimits)
		if err != nil {
			t.Fatalf("corrupted output line %q: %v", l, err)
		}
		switch m.Kind {
		case jsonrpc.KindError:
			if m.Error.Code == jsonrpc.CodeParseError {
				parseErrs++
			}
		case jsonrpc.KindResult:
			results++
		case jsonrpc.KindNotification:
			notifies++
		}
	}
	if parseErrs != 2 || results != 2 || notifies != 2 {
		t.Fatalf("counts: parseErrs=%d results=%d notifies=%d", parseErrs, results, notifies)
	}
}

func TestAdminServer(t *testing.T) {
	var ready atomic.Bool
	metrics := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("# HELP zt_calls_total\n"))
	})
	srv := NewAdminServer("127.0.0.1:0", ready.Load, metrics)

	// /healthz -> 200
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz = %d, want 200", rec.Code)
	}

	// /readyz -> 503 when not ready
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz(false) = %d, want 503", rec.Code)
	}

	// /readyz -> 200 when ready
	ready.Store(true)
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/readyz(true) = %d, want 200", rec.Code)
	}

	// /metrics -> custom handler
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("zt_calls_total")) {
		t.Fatalf("/metrics = %d %q", rec.Code, rec.Body.String())
	}
}

func TestHTTPServer_ClientCertThumbprintContext(t *testing.T) {
	var gotThumb string
	h := NewHTTPServer(HTTPConfig{}, handlerFunc(func(ctx context.Context, _ gateway.Inbound, _ gateway.Responder) {
		gotThumb = core.ClientCertThumbprint(ctx)
	}))
	body := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	makeReq := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "http://broker.local/mcp", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		return r
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, makeReq())
	if gotThumb != "" {
		t.Fatalf("plaintext request carried cert thumbprint %q", gotThumb)
	}
	rawCert := []byte("verified-client-cert-der-bytes")
	req := makeReq()
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: rawCert}}}
	sum := sha256.Sum256(rawCert)
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	h.ServeHTTP(httptest.NewRecorder(), req)
	if gotThumb != want {
		t.Fatalf("client cert thumbprint = %q, want %q", gotThumb, want)
	}
}

func TestExtractTraceContext(t *testing.T) {
	const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	h := http.Header{}
	h.Add("traceparent", tp)
	h.Add("tracestate", "a=1")
	h.Add("tracestate", "b=2")
	if gotTP, gotTS := extractTraceContext(h); gotTP != tp || gotTS != "a=1,b=2" {
		t.Fatalf("got %q %q", gotTP, gotTS)
	}
	h.Add("traceparent", tp) // repeated traceparent is invalid (W3C): ignore both headers
	if gotTP, gotTS := extractTraceContext(h); gotTP != "" || gotTS != "" {
		t.Fatalf("repeated traceparent accepted: %q %q", gotTP, gotTS)
	}
	long := http.Header{}
	long.Set("traceparent", tp+"-extra-bytes-beyond-version-00")
	if gotTP, _ := extractTraceContext(long); gotTP != "" {
		t.Fatalf("oversized traceparent accepted: %q", gotTP)
	}
}

package upstream

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/sony/gobreaker/v2"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
)

const (
	// DefaultMaxResponseBytes is the per-event and cumulative upstream response cap (8 MiB, PROXY D15).
	DefaultMaxResponseBytes = 8 << 20
	// DefaultMaxDepth is the JSON nesting limit (PROXY D15).
	DefaultMaxDepth = 64
	// DefaultMaxIdleConnsPerHost matches PROXY D15.
	DefaultMaxIdleConnsPerHost = 64
	// DefaultIdleConnTimeout matches PROXY D15.
	DefaultIdleConnTimeout = 90 * time.Second
)

// HTTPConfig configures the Streamable HTTP upstream client (PROXY D3, D12, D15).
type HTTPConfig struct {
	URL       string
	TokenPath string // optional path to broker's own upstream bearer credential
	// SharedToken is an already-loaded credential (per-agent isolation, TM-21 S2). When set it is used directly
	// and TokenPath is ignored; exactly one of the two should be set.
	SharedToken      string
	MaxResponseBytes int             // default 8 MiB
	MaxDepth         int             // default 64
	BreakerTimeout   time.Duration   //
	Transport        *http.Transport // optional; defaults to shared transport with MaxIdleConnsPerHost=64
	TLSConfig        *tls.Config     // optional; applied to default transport for HTTPS/mTLS upstreams (ARC-14)
}

// HTTPClient implements gateway.Upstream over Streamable HTTP.
type HTTPClient struct {
	url       string
	token     string
	maxBytes  int
	maxDepth  int
	client    *http.Client
	transport *http.Transport
	breaker   *gobreaker.CircuitBreaker[gateway.UpstreamResponse]
}

// NewHTTPClient validates cfg and returns an HTTPClient.
// Redirects are never followed and URL must use http or https (PROXY D3).
func NewHTTPClient(cfg HTTPConfig) (*HTTPClient, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("upstream URL must be a valid http or https URL, got %q", cfg.URL)
	}
	var token string
	switch {
	case cfg.SharedToken != "":
		token = cfg.SharedToken
	case cfg.TokenPath != "":
		raw, err := os.ReadFile(cfg.TokenPath)
		if err != nil {
			return nil, fmt.Errorf("read upstream token %q: %w", cfg.TokenPath, err)
		}
		token = strings.TrimSpace(string(raw))
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = DefaultMaxDepth
	}
	tr := cfg.Transport
	if tr == nil {
		var tlsCfg *tls.Config
		if cfg.TLSConfig != nil {
			tlsCfg = cfg.TLSConfig.Clone()
		}
		tr = &http.Transport{
			MaxIdleConnsPerHost: DefaultMaxIdleConnsPerHost,
			IdleConnTimeout:     DefaultIdleConnTimeout,
			TLSClientConfig:     tlsCfg,
		}
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &HTTPClient{
		url:       cfg.URL,
		token:     token,
		maxBytes:  cfg.MaxResponseBytes,
		maxDepth:  cfg.MaxDepth,
		client:    client,
		transport: tr,
		breaker:   newHTTPBreaker(cfg.BreakerTimeout),
	}, nil
}

// Send forwards one request upstream through the circuit breaker, enforcing size caps and strict JSON-RPC decoding.
func (c *HTTPClient) Send(ctx context.Context, req gateway.UpstreamRequest, onNotify func(*jsonrpc.Message) error) (gateway.UpstreamResponse, error) {
	res, err := c.breaker.Execute(func() (gateway.UpstreamResponse, error) {
		return c.sendOnce(ctx, req, onNotify)
	})
	return res, unwrapBreakerErr(err)
}

func (c *HTTPClient) sendOnce(ctx context.Context, req gateway.UpstreamRequest, onNotify func(*jsonrpc.Message) error) (gateway.UpstreamResponse, error) {
	if req.Msg == nil {
		return gateway.UpstreamResponse{}, fmt.Errorf("%w: nil request message", gateway.ErrUpstreamProtocol)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(req.Msg.Encode()))
	if err != nil {
		return gateway.UpstreamResponse{}, fmt.Errorf("%w: build request: %w", gateway.ErrUpstreamUnavailable, err)
	}
	c.applyHeaders(httpReq, req.Header, req.Session)
	if req.TraceParent != "" { // W3C trace context for the upstream hop; tracestate is never forwarded (PROXY D17)
		httpReq.Header.Set("traceparent", req.TraceParent)
	}
	if req.OperationID != "" {
		httpReq.Header.Set("X-Idempotency-Key", req.OperationID)
	}

	resp, err := c.client.Do(httpReq)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return gateway.UpstreamResponse{}, err
		}
		return gateway.UpstreamResponse{}, &breakerFailure{
			err: fmt.Errorf("%w: %w", gateway.ErrUpstreamUnavailable, err),
		}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return gateway.UpstreamResponse{HTTPStatus: resp.StatusCode}, fmt.Errorf("%w: upstream attempted redirect (%d)", gateway.ErrUpstreamProtocol, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout {
		return gateway.UpstreamResponse{HTTPStatus: resp.StatusCode}, &breakerFailure{
			err: fmt.Errorf("%w: upstream http %d", gateway.ErrUpstreamUnavailable, resp.StatusCode),
		}
	}
	if resp.StatusCode == http.StatusAccepted {
		return gateway.UpstreamResponse{
			SessionID:  resp.Header.Get(mcp.HeaderSession),
			HTTPStatus: resp.StatusCode,
		}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return gateway.UpstreamResponse{HTTPStatus: resp.StatusCode}, fmt.Errorf("%w: unexpected upstream http %d", gateway.ErrUpstreamProtocol, resp.StatusCode)
	}

	sessionID := resp.Header.Get(mcp.HeaderSession)
	ct := resp.Header.Get("Content-Type")
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return gateway.UpstreamResponse{HTTPStatus: resp.StatusCode}, fmt.Errorf("%w: invalid upstream Content-Type %q", gateway.ErrUpstreamProtocol, ct)
	}

	switch strings.ToLower(mt) {
	case "application/json":
		return c.readJSONResponse(resp.Body, sessionID, resp.StatusCode)
	case "text/event-stream":
		return c.readSSEResponse(resp.Body, req.Msg.ID, sessionID, resp.StatusCode, onNotify)
	default:
		return gateway.UpstreamResponse{HTTPStatus: resp.StatusCode}, fmt.Errorf("%w: unsupported upstream Content-Type %q", gateway.ErrUpstreamProtocol, mt)
	}
}

func (c *HTTPClient) readJSONResponse(body io.Reader, sessionID string, status int) (gateway.UpstreamResponse, error) {
	raw, err := io.ReadAll(io.LimitReader(body, int64(c.maxBytes)+1))
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return gateway.UpstreamResponse{HTTPStatus: status}, err
		}
		return gateway.UpstreamResponse{HTTPStatus: status}, &breakerFailure{
			err: fmt.Errorf("%w: read upstream body: %w", gateway.ErrUpstreamUnavailable, err),
		}
	}
	if len(raw) > c.maxBytes {
		return gateway.UpstreamResponse{HTTPStatus: status, Bytes: len(raw)}, fmt.Errorf("%w: response body exceeded %d bytes", gateway.ErrUpstreamTooLarge, c.maxBytes)
	}
	msg, err := jsonrpc.Parse(raw, jsonrpc.Limits{MaxBytes: c.maxBytes, MaxDepth: c.maxDepth})
	if err != nil {
		return gateway.UpstreamResponse{HTTPStatus: status, Bytes: len(raw)}, fmt.Errorf("%w: %v", gateway.ErrUpstreamProtocol, err)
	}
	return gateway.UpstreamResponse{
		Msg:        msg,
		SessionID:  sessionID,
		HTTPStatus: status,
		Bytes:      len(raw),
	}, nil
}

func (c *HTTPClient) readSSEResponse(body io.Reader, reqID jsonrpc.ID, sessionID string, status int, onNotify func(*jsonrpc.Message) error) (gateway.UpstreamResponse, error) {
	var finalMsg *jsonrpc.Message
	errStop := errors.New("final response received")

	totalBytes, err := parseSSE(body, c.maxBytes, c.maxBytes, func(data []byte) error {
		msg, perr := jsonrpc.Parse(data, jsonrpc.Limits{MaxBytes: c.maxBytes, MaxDepth: c.maxDepth})
		if perr != nil {
			return fmt.Errorf("%w: %v", gateway.ErrUpstreamProtocol, perr)
		}
		if msg.Kind == jsonrpc.KindResult || msg.Kind == jsonrpc.KindError {
			if reqID.IsZero() || msg.ID == reqID {
				finalMsg = msg
				return errStop
			}
			// Ignore unsolicited response IDs inside SSE stream.
			return nil
		}
		if onNotify != nil {
			return onNotify(msg)
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		if errors.Is(err, gateway.ErrUpstreamTooLarge) || errors.Is(err, gateway.ErrUpstreamProtocol) || errors.Is(err, context.Canceled) {
			return gateway.UpstreamResponse{HTTPStatus: status, Bytes: totalBytes}, err
		}
		return gateway.UpstreamResponse{HTTPStatus: status, Bytes: totalBytes}, &breakerFailure{
			err: fmt.Errorf("%w: read upstream SSE: %w", gateway.ErrUpstreamUnavailable, err),
		}
	}
	if finalMsg == nil {
		return gateway.UpstreamResponse{HTTPStatus: status, Bytes: totalBytes}, fmt.Errorf("%w: SSE stream ended without final response", gateway.ErrUpstreamProtocol)
	}
	return gateway.UpstreamResponse{
		Msg:        finalMsg,
		SessionID:  sessionID,
		HTTPStatus: status,
		Bytes:      totalBytes,
	}, nil
}

// Notify sends a client→server notification upstream (e.g. notifications/cancelled).
func (c *HTTPClient) Notify(ctx context.Context, _ core.Principal, era core.Era, session string, n *jsonrpc.Message) error {
	if n == nil {
		return nil
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(n.Encode()))
	if err != nil {
		return fmt.Errorf("%w: build notify: %w", gateway.ErrUpstreamUnavailable, err)
	}
	hdr := mcp.Header{}
	if mcp.HasVersionHeader(era) && era.Version != "" {
		hdr[mcp.HeaderProtocolVersion] = era.Version
	}
	c.applyHeaders(httpReq, hdr, session)

	resp, err := c.client.Do(httpReq)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		return fmt.Errorf("%w: %w", gateway.ErrUpstreamUnavailable, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("%w: upstream attempted redirect (%d)", gateway.ErrUpstreamProtocol, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("%w: upstream notify http %d", gateway.ErrUpstreamUnavailable, resp.StatusCode)
	}
	return nil
}

// CloseSession sends HTTP DELETE to terminate a stateful upstream session (PROXY D3).
func (c *HTTPClient) CloseSession(ctx context.Context, _ core.Principal, session string) error {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url, nil)
	if err != nil {
		return fmt.Errorf("%w: build delete: %w", gateway.ErrUpstreamUnavailable, err)
	}
	if session != "" {
		httpReq.Header.Set(mcp.HeaderSession, session)
	}
	if c.token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.client.Do(httpReq)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		return fmt.Errorf("%w: %w", gateway.ErrUpstreamUnavailable, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("%w: upstream attempted redirect (%d)", gateway.ErrUpstreamProtocol, resp.StatusCode)
	}
	return nil
}

// CloseIdleConnections closes idle connections on the shared transport.
func (c *HTTPClient) CloseIdleConnections() {
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

func (c *HTTPClient) applyHeaders(r *http.Request, hdr mcp.Header, session string) {
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if session != "" {
		r.Header.Set(mcp.HeaderSession, session)
	}
	if c.token != "" {
		r.Header.Set("Authorization", "Bearer "+c.token)
	}
}

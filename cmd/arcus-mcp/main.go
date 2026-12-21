// Command arcus-mcp bridges one stateful stdio session to an Arcus HTTPS endpoint.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	maxRequest  = 1 << 20
	maxResponse = 8 << 20
)

type bridge struct {
	endpoint, tokenFile string
	client              *http.Client
	session, version    string
}

func main() {
	os.Exit(cli(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func validEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(endpoint, "?#")
}

func connect(endpoint, ca, cert, key, token string) (*bridge, error) {
	if !validEndpoint(endpoint) || token == "" {
		return nil, errors.New("provide an HTTPS endpoint without credentials, query or fragment and a token file")
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(ca) // #nosec G703 -- Local operator selects the trust bundle, never the MCP peer.
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("cannot load gateway CA")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, errors.New("cannot load client certificate and key")
	}
	// Fresh connections avoid automatic replays on stale pooled connections.
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}}
	return &bridge{endpoint: endpoint, tokenFile: token, client: &http.Client{
		Transport: tr, Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (b *bridge) request(method string, body io.Reader, version string) (*http.Response, error) {
	f, err := os.Open(b.tokenFile) // #nosec G703 -- Operator-selected credential path supports atomic rotation.
	if err != nil {
		return nil, errors.New("cannot open token file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	f.Close()
	token := strings.TrimSpace(string(raw))
	if err != nil || len(raw) > 65536 || token == "" || strings.ContainsAny(token, " \r\n\t") {
		return nil, errors.New("invalid token file")
	}
	req, err := http.NewRequestWithContext(context.Background(), method, b.endpoint, body) // #nosec G704 -- HTTPS URL supplied only by the operator and validated at startup.
	if err != nil {
		return nil, errors.New("invalid gateway request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Protocol-Version", version)
	if b.session != "" {
		req.Header.Set("Mcp-Session-Id", b.session)
	}
	resp, err := b.client.Do(req) // #nosec G704 -- Fixed operator endpoint with redirects and proxies disabled.
	if err != nil {
		return nil, errors.New("gateway connection failed or timed out")
	}
	return resp, nil
}

func (b *bridge) closeSession() {
	if b.session != "" {
		b.client.Timeout = 5 * time.Second
		if resp, err := b.request(http.MethodDelete, nil, b.version); err == nil {
			resp.Body.Close()
		}
	}
}

func (b *bridge) run(in io.Reader, out io.Writer) error {
	defer b.closeSession()
	scanner := bufio.NewScanner(in)
	scanner.Buffer(nil, maxRequest+2)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) > maxRequest {
			return errors.New("request too large")
		}
		if err := b.forward(line, out); err != nil {
			return err
		}
	}
	if scanner.Err() != nil {
		return errors.New("cannot read request or request too large")
	}
	return nil
}

type message struct {
	JSONRPC               string          `json:"jsonrpc"`
	Method                string          `json:"method"`
	ID                    json.RawMessage `json:"id"`
	Params, Result, Error json.RawMessage
}

func versionOf(data []byte) string {
	var v struct{ ProtocolVersion string }
	if json.Unmarshal(data, &v) != nil {
		return ""
	}
	return v.ProtocolVersion
}

func (b *bridge) forward(line []byte, out io.Writer) error {
	var req message
	if json.Unmarshal(line, &req) != nil || req.JSONRPC != "2.0" || req.Method == "" {
		return errors.New("expected a JSON-RPC request or notification")
	}
	version := b.version
	if req.Method == "initialize" {
		version = versionOf(req.Params)
		if b.session != "" || version == "" || req.ID == nil {
			return errors.New("invalid initialize")
		}
	} else if b.session == "" {
		return errors.New("initialize required")
	}
	resp, err := b.request(http.MethodPost, bytes.NewReader(line), version)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	failure := fmt.Errorf("invalid gateway response (HTTP %d)", resp.StatusCode)
	success := resp.StatusCode >= 200 && resp.StatusCode < 300
	if req.ID == nil {
		if success {
			return nil
		}
		return failure
	}
	typ, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || (typ != "application/json" && typ != "text/event-stream") {
		return failure
	}
	body := &io.LimitedReader{R: resp.Body, N: maxResponse + 1}
	delivered := false
	emit := func(data []byte) error {
		var reply message
		if delivered || body.N == 0 || json.Unmarshal(data, &reply) != nil || reply.JSONRPC != "2.0" {
			return failure
		}
		if reply.Method != "" {
			if reply.ID != nil || !strings.HasPrefix(reply.Method, "notifications/") || !success {
				return failure
			}
		} else {
			if !bytes.Equal(req.ID, reply.ID) || (reply.Error == nil) == (reply.Result == nil) || (!success && reply.Error == nil) {
				return failure
			}
			if req.Method == "initialize" && reply.Error == nil {
				b.session = resp.Header.Get("Mcp-Session-Id")
				b.version = versionOf(reply.Result)
				if b.session == "" || b.version == "" {
					return errors.New("gateway did not negotiate a stateful session")
				}
			}
			delivered = true
		}
		var frame bytes.Buffer
		if json.Compact(&frame, data) != nil {
			return failure
		}
		frame.WriteByte('\n')
		if _, err := frame.WriteTo(out); err != nil {
			return errors.New("cannot write client response")
		}
		return nil
	}
	if typ == "application/json" {
		data, err := io.ReadAll(body)
		if err != nil {
			return failure
		}
		if err := emit(data); err != nil {
			return err
		}
	} else {
		// Arcus writes one compact JSON message per SSE data line.
		events := bufio.NewScanner(body)
		events.Buffer(nil, maxResponse+1)
		for events.Scan() {
			if len(events.Bytes()) == 0 {
				continue
			}
			data, ok := bytes.CutPrefix(events.Bytes(), []byte("data:"))
			if !ok {
				return failure
			}
			if err := emit(data); err != nil {
				return err
			}
		}
		if events.Err() != nil || body.N == 0 {
			return failure
		}
	}
	if !delivered {
		return failure
	}
	return nil
}

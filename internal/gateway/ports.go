// Package gateway runs the broker pipeline (PROXY D8, D8b, D8c): it receives inbound MCP messages from a
// transport, verifies identity, applies protocol rules, policy, detectors and decisions, forwards allowed calls
// upstream, scans results, and audits everything. It depends only on the interfaces declared here (consumer-side,
// PROXY D18); cmd/broker wires the concrete implementations.
package gateway

import (
	"context"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
)

// ---- transport side (implemented by internal/transport) ----

// Inbound is one downstream message handed to the gateway by a transport, after the transport-level checks of
// PROXY D3 (body size and read budget, duplicate security headers, Origin, optional Host, Content-Type) and the
// strict decode of D2.
type Inbound struct {
	Msg        *jsonrpc.Message
	Header     mcp.Header // canonical keys, single values (empty on stdio)
	HTTP       bool       // arrived over Streamable HTTP (header checks apply)
	Token      string     // raw identity token from the TokenSource (PROXY D7); never logged
	Stream     string     // stdio stream id, "" for HTTP
	SessionID  string     // Mcp-Session-Id presented by the client (stateful HTTP), else ""
	ReceivedAt time.Time  // taken by the transport on arrival (no coordinated omission)
	// W3C trace context from the HTTP request headers, "" if absent or repeated (PROXY D17). The gateway falls back
	// to params._meta.traceparent / tracestate. Untrusted input: parsed strictly, never treated as identity.
	TraceParent, TraceState string
}

// Responder writes the answer to one inbound request. A transport implements it per request: over HTTP the first
// Notify switches the response to an SSE stream; over stdio messages are written as lines.
type Responder interface {
	// Notify sends a request-scoped notification (e.g. mapped notifications/progress) before the final reply.
	Notify(ctx context.Context, n *jsonrpc.Message) error
	// Reply sends the final message. status is the HTTP status (ignored on stdio); headers are extra response
	// headers such as Mcp-Session-Id or WWW-Authenticate. Reply may be called with a nil message for 202/405/etc.
	Reply(msg *jsonrpc.Message, status int, headers map[string]string) error
}

// Handler is what transports call; *Gateway implements it.
type Handler interface {
	Handle(ctx context.Context, in Inbound, out Responder)
}

// ---- identity (implemented by internal/identity) ----

// Authenticator verifies an identity token and returns the principal (PROXY D7).
// Errors wrap ErrIdentity so the gateway maps them to 401 / -33001 with a reason.
type Authenticator interface {
	Verify(ctx context.Context, token string, now time.Time) (core.Principal, error)
}

// ---- upstream (implemented by internal/upstream) ----

// UpstreamRequest is one message the gateway forwards. Msg already carries the broker-unique upstream ID and the
// re-encoded, stripped params; Header carries the standard MCP headers the gateway synthesised (PROXY D3).
type UpstreamRequest struct {
	Principal core.Principal
	Era       core.Era
	Session   string // upstream Mcp-Session-Id for this principal's stateful session, "" otherwise
	Msg       *jsonrpc.Message
	Header    mcp.Header
	// TraceParent is the W3C traceparent for the upstream hop ("" without trace context): the broker's span when
	// tracing is on, else the agent's relayed unchanged. tracestate is never sent upstream (PROXY D17).
	TraceParent string
	// OperationID is a broker-generated globally unique idempotency key for non-read calls ("" for reads and
	// non-tool requests), forwarded as X-Idempotency-Key over HTTP and params._meta["io.zerotrust/operation_id"].
	OperationID string
}

// UpstreamResponse is the final answer of the upstream to one request.
type UpstreamResponse struct {
	Msg        *jsonrpc.Message // final result or error; strictly decoded
	SessionID  string           // Mcp-Session-Id returned by an initialize (stateful era)
	HTTPStatus int              // upstream HTTP status (0 on stdio)
	Bytes      int              // cumulative bytes received for this request (PROXY D15 cap)
}

// Upstream forwards one request and returns the final response. onNotify receives each request-scoped
// notification (progress, log) before the final response; returning an error from it aborts the request.
// Implementations enforce the cumulative 8 MiB response cap, never follow redirects, isolate stdio children per
// principal (and per session in the stateful era), and honour ctx for the whole round trip (PROXY D3, D12, D15).
type Upstream interface {
	Send(ctx context.Context, req UpstreamRequest, onNotify func(*jsonrpc.Message) error) (UpstreamResponse, error)
	// Notify sends a client→server notification upstream (e.g. notifications/cancelled with a rewritten ID).
	Notify(ctx context.Context, p core.Principal, era core.Era, session string, n *jsonrpc.Message) error
	// CloseSession ends a stateful upstream session (HTTP DELETE or stdio child shutdown).
	CloseSession(ctx context.Context, p core.Principal, session string) error
}

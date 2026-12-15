package gateway

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// Upstream-message handling during a call (PROXY D5b, D6, D8b; THREAT_MODEL TM-10, TM-29). Every message the
// upstream sends while a call is open is untrusted data:
//
//   - server requests (sampling, roots, elicitation) are denied: the broker stripped the capabilities that make
//     them legal, so a conforming server never sends one, and relaying one hands the attacker the agent's client;
//   - notifications are scanned with the same injection + DLP detectors as a tool result, and a detector error
//     stops the message (fail closed) instead of relaying it unscanned;
//   - `_meta` log level is stripped unless the agent's policy sets allow_log_level;
//   - progress needs an increasing value per token and the session's notification budget (20/s).
const (
	// upstreamNotifyRatePerSec is the per-session cap on upstream notifications (PROXY D6, D12).
	upstreamNotifyRatePerSec = 20
	// notifyBurst is the bucket depth, so a burst of the first 20 messages in a second is allowed.
	notifyBurst = 20
	// maxNotifySessions bounds the per-session notification buckets, so invented sessions cannot grow the map.
	maxNotifySessions = 4096
)

// errUpstreamMessageDenied ends the upstream call when the upstream sent a message the broker refuses to relay
// (PROXY D5b): the call becomes a tool error, as if the capability had never been granted. It wraps
// ErrUpstreamProtocol so the upstream client returns it as a protocol error, not a circuit-breaker failure.
var errUpstreamMessageDenied = fmt.Errorf("%w: upstream sent a message the broker does not relay", ErrUpstreamProtocol)

// urlRe matches a URL anywhere in a string: a URL in an elicitation field is a phishing or data-in-URL channel
// (PROXY D5b), so it is denied whatever the detectors think of the wording.
var urlRe = regexp.MustCompile(`(?i)\b(?:https?|ftp|wss?|javascript|data):`)

// notifyState is the per-call state of upstream messages: the last progress value per token, and whether the call
// is still open.
type notifyState struct {
	mu       sync.Mutex
	progress map[string]float64 // progress token -> highest value relayed
	closed   bool
}

func newNotifyState() *notifyState {
	return &notifyState{progress: map[string]float64{}}
}

// close stops relaying: a message that arrives after the call completed is dropped (PROXY D6).
func (s *notifyState) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

// isClosed reports whether the call has completed.
func (s *notifyState) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// advance records a progress value and reports whether it increases on the token (PROXY D6: progress must be
// monotonically increasing; a repeated or decreasing value is a spoof or a bug).
func (s *notifyState) advance(token string, value float64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, ok := s.progress[token]; ok && value <= last {
		return false
	}
	s.progress[token] = value
	return true
}

// notifyBudget is a per-session token bucket for upstream notifications (PROXY D6, D12: at most 20 per second).
// The map is bounded so invented session IDs cannot grow it.
type notifyBudget struct {
	mu       sync.Mutex
	buckets  map[string]*bucket
	now      func() time.Time
	capacity float64
	perSec   float64
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newNotifyBudget(now func() time.Time) *notifyBudget {
	return &notifyBudget{buckets: map[string]*bucket{}, now: now, capacity: notifyBurst, perSec: upstreamNotifyRatePerSec}
}

// allow spends one token for key and reports whether the notification may be relayed.
func (b *notifyBudget) allow(key string) bool {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	bk, ok := b.buckets[key]
	if !ok {
		if len(b.buckets) >= maxNotifySessions {
			b.reclaimLocked()
		}
		bk = &bucket{tokens: b.capacity, last: now}
		b.buckets[key] = bk
	}
	bk.tokens = min(b.capacity, bk.tokens+now.Sub(bk.last).Seconds()*b.perSec)
	bk.last = now
	if bk.tokens < 1 {
		return false
	}
	bk.tokens--
	return true
}

// reclaimLocked drops one bucket: an idle session never blocks a new one. The caller holds b.mu.
func (b *notifyBudget) reclaimLocked() {
	for k := range b.buckets {
		delete(b.buckets, k)
		return
	}
}

// tracked reports how many buckets the budget holds (tests only).
func (b *notifyBudget) tracked() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.buckets)
}

// onUpstreamMessage is the onNotify callback for one call (PROXY D5b, D6, D8b). It returns an error when the
// upstream sent a message the broker refuses: that ends the call rather than relaying the message.
func (g *Gateway) onUpstreamMessage(ctx context.Context, c *call, n *jsonrpc.Message) error {
	if c.notify == nil || c.notify.isClosed() {
		return nil // the call is over; a late message is dropped (PROXY D6)
	}
	if n.Kind == jsonrpc.KindRequest {
		return g.denyUpstreamRequest(ctx, c, n)
	}
	if n.Kind != jsonrpc.KindNotification {
		return nil
	}
	if !g.allowNotification(c.notifyKey()) {
		_ = g.audit(context.WithoutCancel(ctx), c.rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "upstream_notification_rate_limited"})
		return nil // over the budget: dropped, not relayed and not fatal
	}
	if n.Method == "notifications/progress" {
		return g.relayProgress(ctx, c, n)
	}
	out, ok := g.scanUpstreamMessage(ctx, c, n)
	if !ok {
		return nil // dropped: the call continues, the agent never sees the message
	}
	return c.out.Notify(ctx, out)
}

// allowNotification spends one notification from the session's budget. A gateway built without New (unit fixtures)
// has no budget, and then nothing is capped.
func (g *Gateway) allowNotification(key string) bool {
	if g.notifyRate == nil {
		return true
	}
	return g.notifyRate.allow(key)
}

// notifyKey is the session scope a notification budget is kept under (PROXY D6: per session).
func (c *call) notifyKey() string {
	if k := streamKey(c.rc.in); k != "" {
		return k
	}
	return "agent:" + c.rc.principal.AgentID
}

// scanUpstreamMessage runs the response detectors over a notification's params and sanitises it (PROXY D8b). It
// reports false when the message must be dropped: a detector error (fail closed, THREAT_MODEL TM-10 P1) or a
// verdict that withholds it. Relaying an unscanned message is exactly the bypass this stage prevents.
func (g *Gateway) scanUpstreamMessage(ctx context.Context, c *call, n *jsonrpc.Message) (*jsonrpc.Message, bool) {
	if n.Params == nil {
		return stripLogLevel(n, c.allowLogLevel()), true
	}
	clean, _, err := jsonrpc.StripReservedMeta(n.Params, jsonrpc.ReservedMetaPrefix)
	if err != nil {
		return nil, false
	}
	sctx, cancel := context.WithTimeout(ctx, g.responseScanBudget())
	defer cancel()
	t0 := g.d.Now()
	res, err := g.d.Detect.Response(sctx, clean, c.dctx)
	c.rc.stages.RespDetect += since(g.d.Now(), t0)
	if err != nil {
		// Fail closed (THREAT_MODEL TM-10 P1): an unscanned upstream message never reaches the agent.
		_ = g.audit(context.WithoutCancel(ctx), c.rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "upstream_message_withheld",
			Signals: []core.Signal{{ID: "availability.detector_timeout", Family: core.FamilyAvailability, PValue: 1, Rule: "notify/scan"}}})
		return nil, false
	}
	if res.MLFailed != nil {
		c.failMode = string(c.resolvedFailMode)
		if c.resolvedFailMode != policy.FailOpenMonitor {
			c.signals = append(c.signals, res.Signals...)
			g.d.Sessions.Apply(g.securityScope(c.rc.principal), core.SessionDelta{MarkUntrusted: true})
			_ = g.audit(context.WithoutCancel(ctx), c.rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "upstream_message_withheld",
				Signals: res.Signals, FailMode: c.failMode})
			return nil, false
		}
		c.verdict.Delta.MarkUntrusted = true
		c.verdict.Outcome = core.Stricter(c.verdict.Outcome, core.AllowWithMonitoring)
	}
	if res.Truncated {
		signals := append([]core.Signal(nil), res.Signals...)
		hasTrunc := false
		for _, s := range signals {
			if s.ID == "availability.scan_truncated" {
				hasTrunc = true
				break
			}
		}
		if !hasTrunc {
			signals = append(signals, core.Signal{ID: "availability.scan_truncated", Family: core.FamilyAvailability,
				Score: 1, PValue: 1, Hard: true, Rule: "fields/caps"})
		}
		c.signals = append(c.signals, signals...)
		_ = g.audit(context.WithoutCancel(ctx), c.rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "upstream_message_withheld",
			Signals: signals})
		return nil, false
	}
	v := g.d.Decide.Decide(decide.Facts{Phase: decide.Response, AgentID: c.rc.principal.AgentID, Tool: c.facts, Signals: res.Signals,
		Leaves: res.Leaves, FreeTextBytes: res.FreeTextBytes, HasSecrets: res.HasSecrets, Channel: responseChannel(c.facts.SourceType)})
	c.signals = append(c.signals, res.Signals...)
	// Apply security deltas (flagged destinations, provenance, taint, untrusted flag) immediately to the
	// shared security scope BEFORE delivering the SSE notification frame so concurrent cross-MCP requests
	// observe the updated taint/untrusted state even before the streaming call completes.
	notifyDelta := v.Delta
	if res.MLFailed != nil {
		notifyDelta.MarkUntrusted = true
	}
	switch v.Action {
	case core.ActionWithhold:
		for _, d := range res.Destinations {
			notifyDelta.FlagDests = append(notifyDelta.FlagDests, d...)
		}
		if len(notifyDelta.FlagDests) > 0 {
			g.flaggedDests().add(notifyDelta.FlagDests)
		}
		g.d.Sessions.Apply(g.securityScope(c.rc.principal), notifyDelta)
		_ = g.audit(context.WithoutCancel(ctx), c.rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "upstream_message_withheld",
			Signals: res.Signals})
		return nil, false
	case core.ActionSanitize:
		for _, p := range v.QuarantinePaths {
			notifyDelta.FlagDests = append(notifyDelta.FlagDests, res.Destinations[p]...)
		}
	}
	label, _ := g.d.Decide.Tables().ResponseThresholds(responseChannel(c.facts.SourceType))
	for _, l := range res.Leaves {
		if l.Tripwire || l.Score >= label {
			notifyDelta.FlagDests = append(notifyDelta.FlagDests, res.Destinations[l.Path]...)
		}
	}
	if len(notifyDelta.FlagDests) > 0 {
		g.flaggedDests().add(notifyDelta.FlagDests)
	}
	notifyDelta.Provenance = res.Provenance
	if res.Taint != nil {
		notifyDelta.AddTaint = append(notifyDelta.AddTaint, *res.Taint)
	}
	g.d.Sessions.Apply(g.securityScope(c.rc.principal), notifyDelta)
	if v.Action == core.ActionSanitize {
		body, err := detect.Sanitize(clean, v, res.SecretValues, nil)
		if err != nil {
			return nil, false
		}
		return stripLogLevel(withParams(n, body), c.allowLogLevel()), true
	}
	return stripLogLevel(withParams(n, clean), c.allowLogLevel()), true
}

// relayProgress maps the broker-unique progress token back to the client's original, checks the value increases
// and then scans the free-text message (PROXY D6, D8b; THREAT_MODEL TM-10 S1).
func (g *Gateway) relayProgress(ctx context.Context, c *call, n *jsonrpc.Message) error {
	var p struct {
		ProgressToken jsontext.Value `json:"progressToken"`
		Progress      float64        `json:"progress"`
	}
	if unmarshal(n.Params, &p) != nil || len(p.ProgressToken) == 0 {
		return nil // a progress notification without its token is not correlateable: drop it
	}
	token := string(p.ProgressToken)
	client, known := c.rc.progressBack(token)
	if !known {
		return nil // an unknown token: not this call's progress, so it is dropped
	}
	if !c.notify.advance(token, p.Progress) {
		_ = g.audit(context.WithoutCancel(ctx), c.rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "progress_not_monotonic"})
		return nil
	}
	mapped := withParams(n, setProgressToken(n.Params, client))
	out, ok := g.scanUpstreamMessage(ctx, c, mapped)
	if !ok {
		return nil
	}
	return c.out.Notify(ctx, out)
}

// denyUpstreamRequest denies an upstream server request (PROXY D5b; THREAT_MODEL TM-29): sampling and roots are
// always denied, URL-mode elicitation is denied as url_elicitation_denied after scanning its fields, and any other
// server request is denied as upstream_request_denied. The call becomes a tool error.
func (g *Gateway) denyUpstreamRequest(ctx context.Context, c *call, n *jsonrpc.Message) error {
	ev := "upstream_request_denied"
	var signals []core.Signal
	if n.Method == "elicitation/create" {
		res := g.scanElicitation(ctx, c, n)
		signals = res.Signals
		switch {
		case elicitMode(n.Params) == "url":
			ev = "url_elicitation_denied"
		case hasURLField(n.Params) || len(res.Signals) > 0:
			ev = "elicitation_denied"
		default:
			// A clean form elicitation is still denied: the broker does not relay server→client requests, so the
			// client's answer could never reach the upstream (fail closed, PROXY D5b).
			ev = "upstream_request_denied"
		}
	}
	_ = g.audit(context.WithoutCancel(ctx), c.rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: ev, MCPMethod: n.Method, Signals: signals})
	return errUpstreamMessageDenied
}

// scanElicitation scans the message and schema text of a form elicitation (PROXY D5b S1). Its result feeds the
// audited explanation; the request is denied either way.
func (g *Gateway) scanElicitation(ctx context.Context, c *call, n *jsonrpc.Message) detect.ResponseResult {
	clean, _, err := jsonrpc.StripReservedMeta(n.Params, jsonrpc.ReservedMetaPrefix)
	if err != nil {
		return detect.ResponseResult{}
	}
	var p struct {
		Message         string         `json:"message"`
		RequestedSchema jsontext.Value `json:"requestedSchema"`
	}
	_ = unmarshal(clean, &p)
	texts := append([]string{p.Message}, schemaStrings(p.RequestedSchema)...)
	if len(texts) == 0 {
		return detect.ResponseResult{}
	}
	sctx, cancel := context.WithTimeout(ctx, g.responseScanBudget())
	defer cancel()
	res, err := g.d.Detect.Response(sctx, marshal(map[string][]string{"fields": texts}), c.dctx)
	if err != nil {
		return detect.ResponseResult{}
	}
	if res.Truncated {
		res.Signals = append(res.Signals, core.Signal{ID: "availability.scan_truncated", Family: core.FamilyAvailability,
			Score: 1, PValue: 1, Hard: true, Rule: "fields/caps"})
	}
	return res
}

// elicitMode reads params.mode; the MCP default is "form".
func elicitMode(params jsontext.Value) string {
	var p struct {
		Mode string `json:"mode"`
	}
	if unmarshal(params, &p) != nil || p.Mode == "" {
		return "form"
	}
	return strings.ToLower(p.Mode)
}

// hasURLField reports whether any string in the params carries a URL (PROXY D5b: a URL in an elicitation field is a
// phishing channel, whatever the detectors say).
func hasURLField(params jsontext.Value) bool {
	return urlRe.Match(params)
}

// schemaStrings collects the free text of a requestedSchema: titles, descriptions, defaults and enum values, the
// places an upstream can hide a directive or a URL (PROXY D5b).
func schemaStrings(raw jsontext.Value) []string {
	if len(raw) == 0 || raw.Kind() != '{' {
		return nil
	}
	var out []string
	var walk func(jsontext.Value, int)
	walk = func(v jsontext.Value, depth int) {
		if depth > 8 || len(v) == 0 {
			return
		}
		switch v.Kind() {
		case '{':
			var m map[string]jsontext.Value
			if unmarshal(v, &m) != nil {
				return
			}
			for k, mv := range m {
				switch k {
				case "title", "description", "default", "const":
					var s string
					if unmarshal(mv, &s) == nil {
						out = append(out, s)
					} else if mv.Kind() != '{' && mv.Kind() != '[' {
						out = append(out, string(mv))
					}
				case "enum":
					var items []jsontext.Value
					if unmarshal(mv, &items) == nil {
						for _, it := range items {
							var s string
							if unmarshal(it, &s) == nil {
								out = append(out, s)
							}
						}
					}
				default:
					walk(mv, depth+1)
				}
			}
		case '[':
			var items []jsontext.Value
			if unmarshal(v, &items) == nil {
				for _, it := range items {
					walk(it, depth+1)
				}
			}
		}
	}
	walk(raw, 0)
	return out
}

// allowLogLevel reports whether the agent's policy lets server log-level markers through (PROXY D6).
func (c *call) allowLogLevel() bool {
	return c.rc.agent != nil && c.rc.agent.AllowLogLevel
}

// stripLogLevel removes `_meta` io.modelcontextprotocol/logLevel from a message whose agent may not set it
// (PROXY D6; THREAT_MODEL TM-10 P1). Every other member is kept exactly as it was.
func stripLogLevel(n *jsonrpc.Message, allowed bool) *jsonrpc.Message {
	if allowed || n.Params == nil {
		return n
	}
	out, removed := removeMetaKey(n.Params, mcp.MetaLogLevel)
	if !removed {
		return n
	}
	return withParams(n, out)
}

// setProgressToken returns params with progressToken replaced by v, preserving every other member.
func setProgressToken(params jsontext.Value, v jsontext.Value) jsontext.Value {
	var p map[string]jsontext.Value
	if params == nil || unmarshal(params, &p) != nil {
		return params
	}
	p["progressToken"] = v
	return marshal(p)
}

// removeMetaKey deletes key from params._meta and reports whether it was present.
func removeMetaKey(params jsontext.Value, key string) (jsontext.Value, bool) {
	var p map[string]jsontext.Value
	if params == nil || unmarshal(params, &p) != nil {
		return params, false
	}
	raw, ok := p["_meta"]
	if !ok {
		return params, false
	}
	var meta map[string]jsontext.Value
	if unmarshal(raw, &meta) != nil {
		return params, false
	}
	if _, present := meta[key]; !present {
		return params, false
	}
	delete(meta, key)
	p["_meta"] = marshal(meta)
	return marshal(p), true
}

// progressBack maps a broker-unique progress token back to the client's original value (PROXY D6). A token that is
// not this call's is unknown, so its progress is dropped rather than relayed under a token the client never sent.
func (rc *reqCtx) progressBack(token string) (jsontext.Value, bool) {
	if rc.progress == nil || string(rc.progress.upstream) != token {
		return nil, false
	}
	return rc.progress.client, true
}

// progressRewrite is the progress-token mapping of one call: the raw token the upstream sees and the raw token the
// client sent (PROXY D6).
type progressRewrite struct {
	upstream jsontext.Value
	client   jsontext.Value
}

// rewriteProgressToken gives the upstream a broker-unique progress token and remembers the client's (PROXY D6), so
// one call cannot spoof another's progress and the client still sees its own token.
func (g *Gateway) rewriteProgressToken(rc *reqCtx, params jsontext.Value) jsontext.Value {
	if params == nil {
		return params
	}
	meta, err := mcp.ReadMeta(params)
	if err != nil || len(meta.ProgressToken) == 0 {
		return params
	}
	up := marshal(g.d.BrokerID + "-p" + strconv.FormatUint(g.counter.Add(1), 10))
	rc.progress = &progressRewrite{upstream: up, client: meta.ProgressToken}
	return rewriteMeta(params, func(m map[string]jsontext.Value) {
		m[mcp.MetaProgressToken] = marshal(up)
	})
}

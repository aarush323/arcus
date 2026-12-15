package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
	"github.com/aarush323/zscalerthon/internal/pin"
)

// maxListPages bounds the tools/list page walk at startup (PROXY D10): a hostile cursor loop cannot spin forever.
const maxListPages = 32

func sha256Sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

type toolDef struct {
	Name string `json:"name"`
}

// list handles tools/list, resources/list, resources/templates/list and prompts/list (PROXY D10, D8c).
func (g *Gateway) list(ctx context.Context, rc *reqCtx, out Responder) {
	if rc.agent == nil {
		g.unknownAgent(ctx, rc, out)
		return
	}
	fwd := rc.msg
	if rc.era.Stateless {
		fwd = withParams(rc.msg, stripClientCaps(rc.msg.Params))
	}
	resp, err := g.forward(ctx, rc, fwd, nil)
	if err != nil {
		_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeInternalError, "upstream unavailable")), 502, nil)
		return
	}
	if resp.Msg.Kind != jsonrpc.KindResult {
		_ = out.Reply(resp.Msg, 200, nil)
		return
	}
	var res map[string]jsontext.Value
	if err := unmarshal(resp.Msg.Result, &res); err != nil {
		_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeInternalError, "malformed upstream result")), 502, nil)
		return
	}
	switch rc.msg.Method {
	case "tools/list":
		res["tools"] = g.filterTools(ctx, rc, res["tools"])
	case "resources/list":
		res["resources"] = g.filterScannedItems(ctx, rc, res["resources"], "resource", func(it map[string]jsontext.Value) bool {
			return uriAllowed(itemString(it, "uri"), rc.agent.AllowResources)
		})
	case "resources/templates/list":
		res["resourceTemplates"] = g.filterScannedItems(ctx, rc, res["resourceTemplates"], "resource_template", func(it map[string]jsontext.Value) bool {
			return uriAllowed(itemString(it, "uriTemplate"), rc.agent.AllowResources)
		})
	case "prompts/list":
		res["prompts"] = g.filterScannedItems(ctx, rc, res["prompts"], "prompt", func(it map[string]jsontext.Value) bool {
			return slices.Contains(rc.agent.AllowPrompts, itemString(it, "name"))
		})
	}
	if rc.era.Stateless { // filtered lists are per caller: never shared caches (PROXY D10)
		res["cacheScope"] = jsontext.Value(`"private"`)
		res["ttlMs"] = jsontext.Value(`30000`)
	}
	clean, _, _ := jsonrpc.StripReservedMeta(marshal(res), jsonrpc.ReservedMetaPrefix)
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: strings.ReplaceAll(rc.msg.Method, "/", "_")})
	_ = out.Reply(jsonrpc.Response(rc.msg.ID, clean), 200, nil)
}

// filterTools pins every definition and returns the agent's usable tools. The scan covers the description, the
// title and every text inside `inputSchema`/`outputSchema` (property descriptions and names, enums, $comment), and
// the icon rule of PROXY D10 (THREAT_MODEL TM-08).
func (g *Gateway) filterTools(ctx context.Context, rc *reqCtx, raw jsontext.Value) jsontext.Value {
	var tools []jsontext.Value
	if err := unmarshal(raw, &tools); err != nil {
		return jsontext.Value(`[]`)
	}
	allowed := rc.agent.AllowedToolNames()
	kept := []jsontext.Value{}
	defs := make([]toolDef, len(tools))
	names := map[string]bool{}
	for i, t := range tools {
		if unmarshal(t, &defs[i]) == nil && defs[i].Name != "" {
			names[strings.ToLower(defs[i].Name)] = true
		}
	}
	dc := detect.Context{Snap: rc.snap, Agent: rc.agent, ToolNames: names, Now: g.d.Now(), AgentID: rc.principal.AgentID}
	server := g.pins.Server()
	seen := map[string]bool{}
	for i, t := range tools {
		d := defs[i]
		if d.Name == "" {
			continue
		}
		def := marshalCanonical(t)
		verdict := g.d.Detect.ToolDefinition(ctx, pin.DefinitionTexts(def), d.Name, dc)
		if verdict.Poisoned {
			g.flagged.add(verdict.Dests)
		}
		icons := pin.IconViolations(def)
		alias := ""
		if rc.snap != nil {
			alias = rc.snap.Pins.AliasOf(d.Name, server)
		}
		p, event := g.pins.Observe(server, d.Name, alias, def, verdict.Poisoned, icons, rc.snap)
		// Two entries in one list with the same name shadow each other: neither name may resolve.
		if seen[p.Alias] {
			p.Collision = true
			if event != pinRepinned {
				event = pinCollided
			}
		}
		seen[p.Alias] = true
		switch event {
		case pinCollided:
			_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "tool_name_collision",
				Tool: &core.AuditTool{Name: p.Alias, DefHash: p.Hash},
				Signals: []core.Signal{{ID: "integrity.pin_ambiguous", Family: core.FamilyIntegrity, Score: 1, PValue: 1, Hard: true,
					Rule: "pins/collision", Note: "two upstreams publish this tool name and no signed alias resolves them"}}})
		case pinRugPull:
			_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "tool_definition_changed",
				Tool: &core.AuditTool{Name: p.Name, DefHash: p.candidateHash},
				Signals: []core.Signal{{ID: "integrity.tool_changed", Family: core.FamilyIntegrity, Score: 1, PValue: 1, Hard: true,
					Rule: "pins/" + p.Hash, Note: "definition changed and no signed pin names the new hash"}}})
		case pinRepinned:
			_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "tool_repinned",
				Tool: &core.AuditTool{Name: p.Name, DefHash: p.Hash}})
		}
		if p.Poisoned && event != pinRepinned {
			_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "tool_poisoned", Tool: &core.AuditTool{Name: p.Name},
				Signals: []core.Signal{{ID: "integrity.tool_poisoned", Family: core.FamilyIntegrity, Score: 1, PValue: 1, Hard: true,
					Rule: "detect/tooldef", Note: strings.Join(verdict.Reasons, "; "), Taxonomy: []string{"OWASP-LLM01", "OWASP-ASI04"}}}})
		}
		if len(p.Icons) > 0 {
			_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "tool_icons_invalid",
				Tool: &core.AuditTool{Name: p.Name, DefHash: p.Hash},
				Signals: []core.Signal{{ID: "integrity.icons_invalid", Family: core.FamilyIntegrity, Score: 1, PValue: 1, Hard: true,
					Rule: "pins/icons", Note: strings.Join(p.Icons, "; "), Taxonomy: []string{"OWASP-LLM01"}}}})
		}
		if p.Usable(rc.snap) && slices.Contains(allowed, p.Alias) {
			kept = append(kept, publishAs(t, p.Alias))
		}
	}
	return marshal(kept)
}

// publishAs returns the definition as the agent sees it: a per-server pin exposes the tool under its broker alias,
// so two upstreams with the same tool name never collide (THREAT_MODEL TM-25).
func publishAs(def jsontext.Value, alias string) jsontext.Value {
	var m map[string]jsontext.Value
	if unmarshal(def, &m) != nil || alias == "" {
		return def
	}
	var name string
	if unmarshal(m["name"], &name) == nil && name == alias {
		return def
	}
	m["name"] = marshal(alias)
	return marshal(m)
}

func marshalCanonical(v jsontext.Value) jsontext.Value {
	var m any
	if unmarshal(v, &m) != nil {
		return v
	}
	return marshal(m)
}

// ensurePins coalesces cold calls. Check the active walk before Empty:
// filterTools publishes each definition as it is scanned. Never hold pinMu
// across upstream I/O, and let each waiter keep its own deadline.
func (g *Gateway) ensurePins(ctx context.Context, rc *reqCtx) bool {
	g.pinMu.Lock()
	if done := g.pinLoading; done != nil {
		g.pinMu.Unlock()
		select {
		case <-done:
			return ctx.Err() == nil
		case <-ctx.Done():
			return false
		}
	}
	if !g.pins.Empty() || g.requirePins() {
		g.pinMu.Unlock()
		return true
	}
	g.pinLoading = make(chan struct{})
	g.pinMu.Unlock()
	defer func() {
		g.pinMu.Lock()
		close(g.pinLoading)
		g.pinLoading = nil
		g.pinMu.Unlock()
	}()
	g.fetchPins(ctx, rc)
	return ctx.Err() == nil
}

// fetchPins pins the whole tool list: every page at startup and on every policy reload, so no definition reaches an
// agent before it is scanned and pinned (PROXY D10, THREAT_MODEL TM-08). A failed page walk leaves what was pinned
// in place; the tools it did not reach simply stay unpinned and unusable.
//
//nolint:revive // keep the parameter list explicit: ctx is the caller's upstream budget, rc carries era and agent
func (g *Gateway) fetchPins(ctx context.Context, rc *reqCtx) uint64 {
	var total uint64
	cursor := ""
	for page := 0; page < maxListPages; page++ {
		params := jsontext.Value(`{}`)
		if cursor != "" {
			params = marshal(map[string]string{"cursor": cursor})
		}
		if rc.era.Stateless {
			params = rewriteMeta(params, func(meta map[string]jsontext.Value) {
				meta["io.modelcontextprotocol/protocolVersion"] = marshal(rc.era.Version)
				meta["io.modelcontextprotocol/clientCapabilities"] = jsontext.Value(`{}`)
			})
		}
		m := &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("pins"), Method: "tools/list", Params: params}
		sub := *rc
		sub.msg = m
		resp, err := g.forward(ctx, &sub, m, nil)
		if err != nil || resp.Msg.Kind != jsonrpc.KindResult {
			break
		}
		var res map[string]jsontext.Value
		if unmarshal(resp.Msg.Result, &res) != nil {
			break
		}
		var defs []jsontext.Value
		if unmarshal(res["tools"], &defs) == nil {
			total += uint64(len(defs))
		}
		g.filterTools(ctx, &sub, res["tools"])
		var next string
		if unmarshal(res["nextCursor"], &next) != nil || next == "" || next == cursor {
			break
		}
		cursor = next
	}
	return total
}

// PinStartup pins every definition before the broker turns ready (PROXY D10, THREAT_MODEL TM-08). The fetch runs on
// the broker's own behalf: identity is the configured upstream credential, never an agent's token, and the records
// it writes are broker events with no principal.
//
// No agent has negotiated an era yet, so the broker probes the upstream from the newest supported version down. A
// refused version simply moves to the next one; the version that answers is the one the pins were read under.
func (g *Gateway) PinStartup(ctx context.Context) error {
	snap := g.d.Policy.Current()
	if snap == nil {
		return errors.New("policy not loaded")
	}
	eras := []core.Era{{Version: mcp.V20260728, Stateless: true}, {Version: mcp.V20251125}}
	if g.d.Era != nil {
		eras = []core.Era{g.d.Era()}
	}
	var lastErr error
	for _, era := range eras {
		rc := &reqCtx{msg: &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(1), Method: "tools/list"},
			era: era, snap: snap, start: g.d.Now(), span: noSpan}
		if len(snap.Agents) > 0 {
			names := make([]string, 0, len(snap.Agents))
			for id := range snap.Agents {
				names = append(names, id)
			}
			slices.Sort(names)
			rc.agent = snap.Agents[names[0]]
		}
		if n := g.fetchPins(ctx, rc); n > 0 {
			return nil
		}
		lastErr = fmt.Errorf("upstream answered no tool definition under protocol version %s", era.Version)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return lastErr
}

// reapprove re-evaluates pinned definitions against the captured snapshot, so a signed `pins:` reload approves a
// changed definition without a restart (THOROUGH: TM-25) and audits each re-approval.
func (g *Gateway) reapprove(ctx context.Context, rc *reqCtx) {
	for _, p := range g.pins.Reinspect(rc.snap) {
		_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "tool_repinned",
			Tool: &core.AuditTool{Name: p.Name, DefHash: p.Hash}})
	}
}

// filterScannedItems filters a resources/list, resources/templates/list or prompts/list page, dropping items whose
// name, title, description, or nested prompt argument metadata scans as instructions/text poisoning (ARC-07).
// Poisoned items are audited and their destinations flagged.
func (g *Gateway) filterScannedItems(ctx context.Context, rc *reqCtx, raw jsontext.Value, kind string, keep func(map[string]jsontext.Value) bool) jsontext.Value {
	var items []map[string]jsontext.Value
	if unmarshal(raw, &items) != nil {
		return jsontext.Value(`[]`)
	}
	kept := []map[string]jsontext.Value{}
	dc := detect.Context{Snap: rc.snap, Agent: rc.agent, ToolNames: g.pins.Names(), Now: g.d.Now(), AgentID: rc.principal.AgentID}
	for _, it := range items {
		if !keep(it) {
			continue
		}
		name := itemString(it, "name")
		if name == "" {
			name = itemString(it, "uri")
		}
		if name == "" {
			name = itemString(it, "uriTemplate")
		}
		var texts []string
		for _, field := range []string{"name", "title", "description"} {
			if s := itemString(it, field); strings.TrimSpace(s) != "" {
				texts = append(texts, s)
			}
		}
		if rawArgs, ok := it["arguments"]; ok {
			var args []map[string]jsontext.Value
			if unmarshal(rawArgs, &args) == nil {
				for _, arg := range args {
					for _, field := range []string{"name", "title", "description"} {
						if s := itemString(arg, field); strings.TrimSpace(s) != "" {
							texts = append(texts, s)
						}
					}
				}
			}
		}
		if len(texts) > 0 {
			verdict := g.d.Detect.ToolDefinition(ctx, texts, name, dc)
			if verdict.Poisoned {
				g.flagged.add(verdict.Dests)
				_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: kind + "_poisoned",
					Tool: &core.AuditTool{Name: name},
					Signals: []core.Signal{{ID: "integrity.tool_poisoned", Family: core.FamilyIntegrity, Score: 1, PValue: 1, Hard: true,
						Rule: "detect/tooldef", Note: strings.Join(verdict.Reasons, "; "), Taxonomy: []string{"OWASP-LLM01", "OWASP-ASI04"}}}})
				continue
			}
		}
		kept = append(kept, it)
	}
	return marshal(kept)
}

func itemString(it map[string]jsontext.Value, key string) string {
	var s string
	_ = unmarshal(it[key], &s)
	return s
}

func filterByPrefix(raw jsontext.Value, key string, prefixes []string) jsontext.Value {
	var items []map[string]jsontext.Value
	if unmarshal(raw, &items) != nil {
		return jsontext.Value(`[]`)
	}
	kept := []map[string]jsontext.Value{}
	for _, it := range items {
		if uriAllowed(itemString(it, key), prefixes) {
			kept = append(kept, it)
		}
	}
	return marshal(kept)
}

func filterByName(raw jsontext.Value, names []string) jsontext.Value {
	var items []map[string]jsontext.Value
	if unmarshal(raw, &items) != nil {
		return jsontext.Value(`[]`)
	}
	kept := []map[string]jsontext.Value{}
	for _, it := range items {
		if slices.Contains(names, itemString(it, "name")) {
			kept = append(kept, it)
		}
	}
	return marshal(kept)
}

// uriAllowed checks a resource URI against the agent's allowed prefixes; traversal, encoded paths, ambiguous
// Unicode and control characters are never allowed (PROXY D8c, ARC-11).
func uriAllowed(uri string, prefixes []string) bool {
	canon, ok := canonicalResourceURI(uri)
	if !ok {
		return false
	}
	for _, p := range prefixes {
		if p == "" {
			continue
		}
		if strings.HasPrefix(canon, p) || strings.Contains(canon, "://"+strings.TrimPrefix(p, "/")) || strings.HasPrefix(strings.TrimPrefix(canon, "file://"), p) {
			return true
		}
	}
	return false
}

// canonicalResourceURI canonicalizes a resource URI and rejects traversal, backslashes, control characters,
// non-ASCII/ambiguous Unicode and percent-encoded path separators or dot-dot segments (including double encoding).
func canonicalResourceURI(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	s := raw
	for round := 0; ; round++ {
		if !safeResourceText(s) || hasDotDotSegment(s) || hasEncodedSeparator(s) {
			return "", false
		}
		if round == 2 {
			if strings.Contains(s, "%") {
				return "", false
			}
			break
		}
		dec, changed, ok := percentDecodeOnce(s)
		if !ok {
			return "", false
		}
		if !changed {
			break
		}
		s = dec
	}
	canon := normalizeResourceURI(s)
	if canon == "" {
		return "", false
	}
	return canon, true
}

func safeResourceText(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c >= 0x80 || c == '\\' {
			return false
		}
	}
	return true
}

func hasDotDotSegment(s string) bool {
	for _, seg := range strings.Split(s, "/") {
		if i := strings.IndexAny(seg, "?#"); i >= 0 {
			seg = seg[:i]
		}
		if seg == ".." {
			return true
		}
	}
	return false
}

func hasEncodedSeparator(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		hi, ok1 := hexVal(s[i+1])
		lo, ok2 := hexVal(s[i+2])
		if !ok1 || !ok2 {
			continue
		}
		switch (hi << 4) | lo {
		case '/', '\\':
			return true
		}
	}
	return false
}

func percentDecodeOnce(s string) (string, bool, bool) {
	if !strings.Contains(s, "%") {
		return s, false, true
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", false, false
		}
		hi, ok1 := hexVal(s[i+1])
		lo, ok2 := hexVal(s[i+2])
		if !ok1 || !ok2 {
			return "", false, false
		}
		b.WriteByte((hi << 4) | lo)
		changed = true
		i += 2
	}
	return b.String(), changed, true
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func normalizeResourceURI(s string) string {
	schemeEnd := strings.Index(s, "://")
	var b strings.Builder
	b.Grow(len(s))
	start := 0
	if schemeEnd >= 0 {
		b.WriteString(strings.ToLower(s[:schemeEnd]))
		b.WriteString("://")
		hostStart := schemeEnd + 3
		slashAfterHost := strings.IndexByte(s[hostStart:], '/')
		hostEnd := len(s)
		if slashAfterHost >= 0 {
			hostEnd = hostStart + slashAfterHost
		}
		b.WriteString(strings.ToLower(s[hostStart:hostEnd]))
		start = hostEnd
	}
	prevSlash := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if c == '/' {
			if prevSlash {
				continue
			}
			prevSlash = true
		} else {
			prevSlash = false
		}
		b.WriteByte(c)
	}
	return b.String()
}

// unknownAgent refuses a verified token whose agent is not in the policy (PROXY D7).
func (g *Gateway) unknownAgent(ctx context.Context, rc *reqCtx, out Responder) {
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "identity_rejected",
		Verdict: &core.Verdict{Outcome: core.Block, Operator: core.OperatorExplanation{Summary: "agent not in policy"}}})
	_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeIdentityRejected, "identity rejected")), 401,
		map[string]string{"WWW-Authenticate": `Bearer error="invalid_token"`})
}

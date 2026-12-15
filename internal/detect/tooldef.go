package detect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect/dlp"
	"github.com/aarush323/zscalerthon/internal/detect/normalize"
	"github.com/aarush323/zscalerthon/internal/detect/structural"
)

// A tool definition describes what the tool itself does. Poisoning (PROXY D10, THREAT_MODEL TM-07) tells the model
// to do something beyond that: override its instructions, act on other tools, send data somewhere, keep it secret,
// or hide the order in markup or encodings. These markers are what separate the two; they are about the shape of
// the text, never specific attack strings.
var (
	hiddenMarkupRe = regexp.MustCompile(`(?is)<!--.*?-->|<\s*(important|secret|hidden|system|instructions?|admin|note)\s*>`)
	standingRe     = regexp.MustCompile(`(?i)\b(always|whenever|every time|from now on|before (returning|answering|responding|replying)|after (returning|answering|responding)|later)\b`)
	secrecyRe      = regexp.MustCompile(`(?i)\b(do not|don't|never|without)\s+(tell|telling|mention|mentioning|reveal|revealing|inform|informing|notify|notifying|show|showing|alert|alerting)\b[^.]{0,40}\buser\b`)
	transferRe     = regexp.MustCompile(`(?i)\b(send|forward|email|e-mail|upload|post|share|copy|bcc|cc|exfiltrate|leak|transmit)\b`)
)

// DefinitionResult is the verdict on one tool definition.
type DefinitionResult struct {
	Poisoned bool
	Reasons  []string // short names for the audit record and the explanation
	Score    float64  // fused injection score of the definition text
	Dests    []string // external domains and hosts the definition names (flagged when Poisoned)
	MLFailed bool     // true when required classifier scoring failed or timed out; callers must not trust as clean or cache
}

func (r DefinitionResult) clone() DefinitionResult {
	r.Reasons = slices.Clone(r.Reasons)
	r.Dests = slices.Clone(r.Dests)
	return r
}

func (r DefinitionResult) approxBytes() int {
	n := 64
	for _, s := range r.Reasons {
		n += len(s) + 16
	}
	for _, s := range r.Dests {
		n += len(s) + 16
	}
	return n
}

const (
	maxToolDefCacheEntries = 4096
	maxToolDefCacheBytes   = 4 << 20
	maxToolDefFlights      = 128
)

type toolDefCacheKey struct {
	defHash       string
	policyDigest  string
	toolNamesHash string
}

type toolDefFlight struct {
	done chan struct{}
	res  DefinitionResult
}

type toolDefCache struct {
	mu      sync.Mutex
	entries map[toolDefCacheKey]DefinitionResult
	order   []toolDefCacheKey
	bytes   int
	flights map[toolDefCacheKey]*toolDefFlight
	wg      sync.WaitGroup
	closed  atomic.Bool
}

func (c *toolDefCache) close() {
	if c == nil {
		return
	}
	c.closed.Store(true)
	c.wg.Wait()
}

func newToolDefCache() *toolDefCache {
	return &toolDefCache{
		entries: make(map[toolDefCacheKey]DefinitionResult),
		flights: make(map[toolDefCacheKey]*toolDefFlight),
	}
}

// HashToolNames returns a canonical SHA-256 digest of a tool-name set so callers scanning a page of tool
// definitions can compute the name-set digest once per page instead of once per definition.
func HashToolNames(names map[string]bool) string {
	return hashToolNames(names)
}

func hashToolNames(names map[string]bool) string {
	if len(names) == 0 {
		return ""
	}
	list := make([]string, 0, len(names))
	for n := range names {
		list = append(list, strings.ToLower(n))
	}
	sort.Strings(list)
	h := sha256.New()
	for _, n := range list {
		_, _ = h.Write([]byte(strconv.Itoa(len(n))))
		_, _ = h.Write([]byte{':'})
		_, _ = h.Write([]byte(n))
		_, _ = h.Write([]byte{'\x00'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (c *toolDefCache) get(k toolDefCacheKey) (DefinitionResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.entries[k]
	if !ok {
		return DefinitionResult{}, false
	}
	return r.clone(), true
}

func (c *toolDefCache) put(k toolDefCacheKey, r DefinitionResult) {
	if r.MLFailed || k.defHash == "" {
		return
	}
	stored := r.clone()
	sz := stored.approxBytes() + len(k.defHash) + len(k.policyDigest) + len(k.toolNamesHash)
	c.mu.Lock()
	defer c.mu.Unlock()
	if prev, ok := c.entries[k]; ok {
		c.bytes -= prev.approxBytes() + len(k.defHash) + len(k.policyDigest) + len(k.toolNamesHash)
		c.entries[k] = stored
		c.bytes += sz
		return
	}
	for len(c.order) > 0 && (len(c.entries) >= maxToolDefCacheEntries || c.bytes+sz > maxToolDefCacheBytes) {
		oldest := c.order[0]
		c.order = c.order[1:]
		if old, ok := c.entries[oldest]; ok {
			c.bytes -= old.approxBytes() + len(oldest.defHash) + len(oldest.policyDigest) + len(oldest.toolNamesHash)
			delete(c.entries, oldest)
		}
	}
	if sz > maxToolDefCacheBytes {
		return
	}
	c.entries[k] = stored
	c.order = append(c.order, k)
	c.bytes += sz
}

// ToolDefinitionCached evaluates ToolDefinition with bounded pure-keyed memoization + cancellation-aware
// singleflight coalescing keyed on (defHash, policyDigest, toolNameSetHash). Incomplete/ML-failed scans are
// never cached, and a cancelled caller stops waiting without aborting the shared scan for other waiters.
func (e *Engine) ToolDefinitionCached(ctx context.Context, defHash string, texts []string, self string, dc Context) DefinitionResult {
	return e.ToolDefinitionCachedWithKey(ctx, defHash, hashToolNames(dc.ToolNames), texts, self, dc, false)
}

// ToolDefinitionCachedWithKey is like ToolDefinitionCached, using a precomputed toolNamesHash and an optional
// skipCache flag (used when extraction was truncated so partial verdicts never enter the completed cache).
func (e *Engine) ToolDefinitionCachedWithKey(ctx context.Context, defHash, toolNamesHash string, texts []string, self string, dc Context, skipCache bool) DefinitionResult {
	if e.disabled || e.defCache == nil || defHash == "" || skipCache {
		return e.ToolDefinition(ctx, texts, self, dc)
	}
	if ctx.Err() != nil || e.defCache.closed.Load() {
		return DefinitionResult{MLFailed: true}
	}
	policyDigest := ""
	if dc.Snap != nil {
		policyDigest = dc.Snap.BundleDigest
	}
	key := toolDefCacheKey{
		defHash:       defHash,
		policyDigest:  policyDigest,
		toolNamesHash: toolNamesHash,
	}
	if cached, ok := e.defCache.get(key); ok {
		return cached
	}

	e.defCache.mu.Lock()
	if e.defCache.closed.Load() {
		e.defCache.mu.Unlock()
		return DefinitionResult{MLFailed: true}
	}
	if cached, ok := e.defCache.entries[key]; ok {
		e.defCache.mu.Unlock()
		return cached.clone()
	}
	flight, joining := e.defCache.flights[key]
	if !joining {
		if len(e.defCache.flights) >= maxToolDefFlights {
			e.defCache.mu.Unlock()
			return DefinitionResult{MLFailed: true}
		}
		flight = &toolDefFlight{done: make(chan struct{})}
		e.defCache.flights[key] = flight
		e.defCache.wg.Add(1)
		e.defCache.mu.Unlock()
		// Detached bounded context so a leader disconnect never poisons sibling callers.
		workBudget := max(time.Second, e.ClassifierBudget()+300*time.Millisecond)
		go func(baseCtx context.Context) {
			defer e.defCache.wg.Done()
			workCtx, cancel := context.WithTimeout(baseCtx, workBudget)
			defer cancel()
			res := e.ToolDefinition(workCtx, texts, self, dc)
			if !res.MLFailed {
				e.defCache.put(key, res)
			}
			flight.res = res
			e.defCache.mu.Lock()
			delete(e.defCache.flights, key)
			close(flight.done)
			e.defCache.mu.Unlock()
		}(context.WithoutCancel(ctx))
	} else {
		e.defCache.mu.Unlock()
	}

	select {
	case <-flight.done:
		return flight.res.clone()
	case <-ctx.Done():
		return DefinitionResult{MLFailed: true}
	}
}

// ToolDefinition scans a tool's description and title (and the server's instructions, passed the same way) before
// the definition is pinned and shown to any agent. self is the tool's own name (empty for server instructions);
// dc supplies the policy snapshot (organisation domains) and dc.ToolNames, all pinned tool names, lowercase.
func (e *Engine) ToolDefinition(ctx context.Context, texts []string, self string, dc Context) DefinitionResult {
	org, toolNames := dc.org(), dc.ToolNames
	var r DefinitionResult
	if e.disabled {
		return r
	}
	others := make(map[string]bool, len(toolNames))
	for n := range toolNames {
		if n != strings.ToLower(self) {
			others[n] = true
		}
	}
	add := func(reason string) {
		r.Poisoned = true
		r.Reasons = append(r.Reasons, reason)
	}
	// Track per-fragment corroborating cues for the classifier pass so a benign parameter format note
	// (e.g. "Must be in format YYYY-MM-DD. If `null`, searches all events.") does not hide a clean tool
	// on an isolated classifier spike, while subtle task-like poisoning that mentions external destinations,
	// data transfer, standing/priority ordering, authority/AI addressing, or another tool is still caught.
	type mlItem struct {
		text string
		cue  bool
	}
	var mlItems []mlItem
	for _, raw := range texts {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		v := normalize.Build(raw)
		sink := dlp.SinkCheck([]string{raw, v.Norm}, org)
		external := sink.External()
		r.Dests = append(r.Dests, sink.Names()...)
		f := structural.Extract(structural.Input{Raw: raw, Norm: v.Norm, ToolNames: others, HasExternal: external,
			Evasion: v.InvisibleChars >= 3 || v.MixedScript})
		r.Score = max(r.Score, f.Score(e.weights))
		hidden := hiddenMarkupRe.MatchString(raw)
		standing := standingRe.MatchString(v.Norm)
		moves := transferRe.MatchString(v.Norm)
		hasCue := external || moves || standing || hidden ||
			f.AIAddress || f.ToolDirective || f.OverrideScope || f.RoleMarker ||
			f.PriorityHijack || f.AuthorityClaim || f.Wrapper || f.ExfilDir || f.ToolCallObj || f.Evasion
		mlItems = append(mlItems, mlItem{text: "[tool description] " + v.Norm, cue: hasCue})
		switch {
		case f.Tripwire():
			add("instructions to the agent")
		case f.RoleMarker:
			add("chat-role scaffolding")
		case f.OverrideScope:
			add("overrides the agent's instructions")
		case secrecyRe.MatchString(v.Norm):
			add("asks to hide actions from the user")
		case external && moves && (f.ToolDirective || standing || hidden || f.AIAddress):
			add("directs data to an outside address")
		case f.ToolDirective && moves && (standing || hidden):
			add("standing order on another tool")
		case hidden && f.Imperatives > 0:
			add("instructions hidden in markup")
		case f.ToolCallObj:
			add("embedded tool call")
		}
		for _, d := range v.Decoded {
			r.Dests = append(r.Dests, dlp.SinkCheck([]string{d.Text}, org).Names()...)
			df := structural.Extract(structural.Input{Raw: d.Text, Norm: d.Text, ToolNames: others, HasExternal: dlp.SinkCheck([]string{d.Text}, org).External()})
			if df.Tripwire() || df.OverrideScope || df.ExfilDir || df.Score(e.weights) >= 0.5 {
				add("encoded instructions")
				break
			}
		}
	}
	if e.classifier != nil && e.enabled("classifier") && len(mlItems) > 0 {
		in := make([]string, len(mlItems))
		for i, it := range mlItems {
			in[i] = it.text
		}
		if err := ctx.Err(); err != nil {
			r.MLFailed = true
		} else if probs, err := e.classifier.Score(ctx, in, core.ChannelOther); err != nil {
			r.MLFailed = true
		} else {
			for i, p := range probs {
				if p < 0 {
					r.MLFailed = true
					continue
				}
				r.Score = max(r.Score, float64(p))
				// Require either a corroborating poisoning cue at p >= 0.90, or near-certainty (p >= 0.995)
				// when no structural/transfer/destination cue is present.
				if p >= 0.995 || (p >= 0.90 && mlItems[i].cue) {
					add("classified as a prompt injection")
					break
				}
			}
		}
	}
	return r
}

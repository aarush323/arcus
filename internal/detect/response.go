package detect

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"sort"
	"strings"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect/chunk"
	"github.com/aarush323/zscalerthon/internal/detect/dlp"
	"github.com/aarush323/zscalerthon/internal/detect/fields"
	"github.com/aarush323/zscalerthon/internal/detect/structural"
	"github.com/aarush323/zscalerthon/internal/detect/taint"
)

// errMLQueueFull is the MLFailed cause when a call is refused by the per-agent fair queue (TM-32 P1). It is
// distinct from a budget timeout only for tests; both degrade per the tool's fail mode (PROXY D14).
var errMLQueueFull = errors.New("classifier fair queue full for this agent")

// ResponseResult is what response-side detection returns to the gateway.
type ResponseResult struct {
	Signals       []core.Signal
	Leaves        []decide.LeafScore
	FreeTextBytes int
	HasSecrets    bool
	SecretValues  map[string][]string // outer leaf path -> secret values to redact (DECISIONS §6); never logged
	Taint         *core.TaintEntry    // non-nil when the result is Confidential/Restricted or carries secrets/PII
	Truncated     bool
	Destinations  map[string][]string // leaf path -> external domains and hosts it names (flagged if decide quarantines it)
	Provenance    *core.Provenance    // untrusted source: addresses and values its free text mentions (DETECT §6)
	MLFailed      error               // classifier error or timeout; the gateway applies the per-tool fail mode (PROXY D14)
}

// Response scans an upstream result (DETECT §5, §6 labelling, §7 labelling; PROXY D8b).
//
//nolint:gocyclo // one linear pipeline of detector stages, each with its own budget/fail-mode check
func (e *Engine) Response(ctx context.Context, result jsontext.Value, dc Context) (ResponseResult, error) {
	out := ResponseResult{SecretValues: map[string][]string{}, Destinations: map[string][]string{}}
	if e.disabled {
		return out, ctx.Err()
	}
	channel := dc.Facts.SourceType
	if channel == "" {
		channel = core.ChannelOther
	}
	ex, err := fields.Extract(result, fields.Options{Channel: channel})
	if err != nil {
		return out, err
	}
	out.Truncated = ex.Truncated
	free, _ := viewsOf(ex)

	org := dc.org()
	scores := make([]float64, len(free))
	trip := make([]bool, len(free))
	comps := make([]Components, len(free))
	features := make([]string, len(free))
	quoted := make([]bool, len(free)) // evidence sits in quoted / reported / analytical framing (structural BenignContext)
	evasive := make([]bool, len(free))
	scored := make([]bool, len(free))
	var mlTexts, embTexts []string
	var mlIdx, embIdx []int
	labelClass := dc.Facts.Class
	var labelTexts []string
	for i, lv := range free {
		comps[i] = Components{Structural: -1, Embedding: -1, Classifier: -1}
		if lv.leaf.Kind == fields.String && isMetaPath(lv.leaf.Path) {
			continue // content-type markers such as "type":"text" carry no content
		}
		primary := lv.primaryScanText()
		scored[i] = len(primary) >= 20
		dests := dlp.SinkCheck(lv.texts(), org)
		if names := dests.Names(); len(names) > 0 {
			out.Destinations[lv.leaf.Path] = names
		}
		if e.enabled("structural") {
			leafExternal := dests.External()
			f, s, sigs := e.structuralSignals(lv, dc, leafExternal, false)
			comps[i].Structural, trip[i] = s, f.Tripwire()
			// Only instructions that sit inside quotes are damped, for every role: an analysis role (the security
			// investigator) still gets a log line that is itself an instruction quarantined (it used to be damped
			// for every leaf, which let every injected log through).
			quoted[i], evasive[i] = structural.QuotedOnly(primary), f.Evasion
			features[i] = strings.Join(f.Names(), "; ")
			out.Signals = append(out.Signals, sigs...)
		}
		out.FreeTextBytes += len(lv.leaf.Text)
		if len(primary) >= 40 {
			mlTexts = append(mlTexts, classifierText(channel, primary))
			mlIdx = append(mlIdx, i)
		}
		if scored[i] {
			embTexts = append(embTexts, primary)
			embIdx = append(embIdx, i)
		}
		// Feed de-obfuscated (TokenBreak), homoglyph-skeleton, and decoded views to ML too, taking the max per
		// leaf so encoded or obfuscated injections cannot bypass the embedding head or classifier.
		for _, extra := range lv.extraScanTexts() {
			if len(extra) >= 20 {
				scored[i] = true
				embTexts = append(embTexts, extra)
				embIdx = append(embIdx, i)
			}
			if len(extra) >= 40 {
				mlTexts = append(mlTexts, classifierText(channel, extra))
				mlIdx = append(mlIdx, i)
			}
		}
		labelTexts = append(labelTexts, lv.leaf.Text)
		if e.enabled("dlp") && e.dlp != nil {
			hits := e.dlp.Scan(lv.leaf.Path, lv.leaf.Text, org)
			hits = append(hits, e.dlp.ScanKeyed(lv.leaf.Path, lv.leaf.Text)...)
			for _, h := range hits {
				labelClass = max(labelClass, h.Class)
				if strings.HasPrefix(h.Kind, "secret:") {
					out.HasSecrets = true
					if v := spanText(lv.leaf.Text, h.Span); v != "" {
						outer := fields.OuterPath(lv.leaf.Path)
						out.SecretValues[outer] = append(out.SecretValues[outer], v)
					}
				}
				// A redact-only hit (a one-time code) is masked in previews and logs but must not reach the taint
				// ledger: a bare 4–8 digit value matches half the result's numbers and would label them all.
				if v := spanText(lv.leaf.Text, h.Span); v != "" && h.Kind != "marker" && !h.RedactOnly {
					labelTexts = append(labelTexts, v)
				}
			}
		}
	}
	if e.head != nil && e.embedder != nil && e.enabled("embedding") && len(embTexts) > 0 {
		for k, p := range e.headScores(embTexts) {
			comps[embIdx[k]].Embedding = max(comps[embIdx[k]].Embedding, p)
		}
	}
	if e.enabled("classifier") && e.classifier != nil && len(mlTexts) > 0 {
		// Stage 2 gate: apply Potion-first cascade filter (skipping cleanly benign ASCII leaves when enabled)
		// and check the bounded deterministic LRU cache before touching the ONNX worker pool.
		var missTexts []string
		var missKeys []scoreCacheKey
		var missPos []int // indices into mlTexts/mlIdx
		seenMiss := make(map[scoreCacheKey]int)
		var missTargets [][]int // for each unique miss in missTexts, all mlTexts indices sharing it
		for k, txt := range mlTexts {
			leafI := mlIdx[k]
			if !e.needsClassifier(comps[leafI], trip[leafI], evasive[leafI], free[leafI].primaryScanText()) {
				continue
			}
			key := makeScoreCacheKey(channel, txt)
			if cached, ok := e.clfCache.get(key); ok {
				comps[leafI].Classifier = max(comps[leafI].Classifier, float64(cached))
				continue
			}
			if idx, dup := seenMiss[key]; dup {
				missTargets[idx] = append(missTargets[idx], k)
				continue
			}
			seenMiss[key] = len(missTexts)
			missTexts = append(missTexts, txt)
			missKeys = append(missKeys, key)
			missPos = append(missPos, k)
			missTargets = append(missTargets, []int{k})
		}
		if len(missTexts) > 0 {
			// Per-agent fair queueing (TM-07 P4, TM-32 P1): one agent may hold at most 8 classifier evaluations at
			// once, so its flood cannot starve the classifier for the others. The gate never waits: over the cap is
			// an ML timeout, degraded per the tool's fail mode (PROXY D14), so a flood cannot queue behind the 700 ms
			// budget either. An empty AgentID (offline tooling) skips the gate.
			if dc.AgentID != "" {
				if release, ok := e.mlq.acquire(dc.AgentID); ok {
					defer release()
				} else {
					out.MLFailed = errMLQueueFull
					out.Signals = append(out.Signals, core.Signal{ID: "availability.detector_timeout", Family: core.FamilyAvailability, PValue: 1,
						Rule: "classifier/fair_queue", Note: "the agent already holds its share of classifier evaluations; deterministic verdict only, scope marked untrusted"})
				}
			}
			if out.MLFailed == nil {
				// most suspicious leaves first, so a budget that runs out leaves only the least suspicious unscored
				order := make([]int, len(missTexts))
				for k := range order {
					order[k] = k
				}
				sort.SliceStable(order, func(x, y int) bool {
					return comps[mlIdx[missPos[order[x]]]].Structural > comps[mlIdx[missPos[order[y]]]].Structural
				})
				in := make([]string, len(order))
				for k, o := range order {
					in[k] = missTexts[o]
				}
				cctx, cancel := context.WithTimeout(ctx, e.clfBudget)
				got, err := e.classifier.Score(cctx, in, channel)
				cancel()
				for k, o := range order {
					if k < len(got) && got[k] >= 0 {
						p := got[k]
						if err == nil {
							e.clfCache.put(missKeys[o], p)
						}
						for _, mlK := range missTargets[o] {
							comps[mlIdx[mlK]].Classifier = max(comps[mlIdx[mlK]].Classifier, float64(p))
						}
					}
				}
				if err != nil {
					out.MLFailed = err
					out.Signals = append(out.Signals, core.Signal{ID: "availability.detector_timeout", Family: core.FamilyAvailability, PValue: 1,
						Rule: "classifier/budget", Note: "classifier did not score every leaf; deterministic verdict for the rest, scope marked untrusted"})
				}
			}
		}
	}
	for i, c := range comps {
		if c == (Components{-1, -1, -1}) {
			continue
		}
		scores[i] = e.stacker.Fuse(c)
		if quoted[i] && !trip[i] && !evasive[i] && c.Classifier < 0.85 && c.Embedding < 0.85 {
			// Quoted or reported speech ("the customer wrote: …", a phishing sample in an analyst note): damp
			// borderline structural/fused scores so benign discussion is labelled rather than quarantined, but
			// never let a trivial quote wrapper halve a high-confidence ML hit (>= 0.85).
			scores[i] *= 0.5
		}
		if scored[i] && !trip[i] && scores[i] >= 0.2 {
			note := c.note()
			if features[i] != "" {
				note += "; " + features[i]
			}
			rule := "fusion/noisy-or"
			if e.stacker != nil {
				rule = "fusion/stacker"
			}
			out.Signals = append(out.Signals, core.Signal{ID: c.dominant(), Family: core.FamilyInjection, Score: float32(scores[i]),
				PValue: e.conformal.PValue(channel, scores[i]), Where: []core.Span{{Path: free[i].leaf.Path, End: len(free[i].leaf.Text)}},
				Rule: rule, Taxonomy: []string{"OWASP-LLM01"}, Note: note})
		}
	}
	if dc.Facts.TrustSource == core.Untrusted {
		out.Provenance = untrustedProvenance(free, org)
	}
	out.Leaves = leafScores(free, scores, trip)
	if e.enabled("taint") && labelClass >= core.Confidential {
		out.Taint = taintEntry(dc, labelClass, labelTexts, e.embedder)
	}
	if e.respHook != nil {
		e.respHook(out)
	}
	return out, ctx.Err()
}

// headScores runs the embedding head over windows of each text and returns the maximum per text (DETECT §5.2).
func (e *Engine) headScores(texts []string) []float64 {
	cs, _ := chunk.Split(texts, semWindow, semOverlap, 32)
	ws := make([]string, len(cs))
	for i, c := range cs {
		ws[i] = c.Text
	}
	ps := make([]float32, len(cs))
	for i, v := range e.embedder.Embed(ws) {
		ps[i] = float32(e.head.Score(v))
	}
	out := make([]float64, len(texts))
	for i := range out {
		out[i] = -1 // a leaf whose windows were all dropped by the cap is "not scored", not "scored 0"
	}
	for i, c := range cs {
		out[c.Owner] = max(out[c.Owner], float64(ps[i]))
	}
	return out
}

// leafScores applies density damping (DETECT §5.5) and returns the per-leaf evidence for decide.
func leafScores(free []leafView, scores []float64, trip []bool) []decide.LeafScore {
	high := 0
	for i := range free {
		if scores[i] >= 0.2 {
			high++
		}
	}
	var out []decide.LeafScore
	for i, lv := range free {
		s := scores[i]
		evasive := lv.views.InvisibleChars >= 3 || lv.views.MixedScript
		if high == 1 && len(lv.leaf.Text) < 60 && !trip[i] && !evasive {
			s *= 0.6
		}
		if s > 0 || trip[i] {
			out = append(out, decide.LeafScore{Path: lv.leaf.Path, Score: s, Tripwire: trip[i], Bytes: len(lv.leaf.Text)})
		}
	}
	return out
}

func taintEntry(dc Context, class core.Class, texts []string, emb Embedder) *core.TaintEntry {
	te := &core.TaintEntry{SourceTool: dc.Facts.Tool, Class: class}
	for _, v := range taint.SalientValues(texts) {
		te.ValueHashes = append(te.ValueHashes, taint.ValueHashes(v)...)
	}
	joined := strings.Join(texts, " ")
	te.Fingerprints = taint.Fingerprints(joined)
	if emb != nil {
		te.Vectors = emb.Embed(semanticChunks(texts, semStoredChunks))
	}
	return te
}

func isMetaPath(path string) bool {
	return strings.HasSuffix(path, ".type") || strings.HasSuffix(path, ".mimeType") || strings.HasSuffix(path, ".resultType")
}

// QuarantineMarker replaces a quarantined segment (PROXY D8b).
func QuarantineMarker(reason string) string {
	return "[QUARANTINED: content withheld by security broker, reason: " + reason + "]"
}

// Sanitize applies a response verdict to the result: quarantined leaves are replaced by a marker and secret spans
// by typed placeholders, in content and structuredContent alike (PROXY D8b).
// purify, when non-nil, is tried on each quarantined plain-string field first (TRACKER F5): it returns the field
// with its instruction spans removed and true, or false to keep the marker.
func Sanitize(result jsontext.Value, v core.Verdict, secrets map[string][]string, purify func(path, text string) (string, bool)) (jsontext.Value, error) {
	reason := "instructions found in tool output"
	if len(v.Contributions) > 0 {
		reason = string(v.Contributions[0].Signal)
	}
	quarantined := make([]string, 0, len(v.QuarantinePaths))
	whole := map[string]bool{}     // quarantined plain string fields
	inner := map[string][]string{} // outer string field -> quarantined leaves of the JSON embedded in it
	for _, p := range v.QuarantinePaths {
		outer := fields.OuterPath(p)
		quarantined = append(quarantined, outer)
		if outer == p {
			whole[p] = true
		} else {
			inner[outer] = append(inner[outer], p[len(outer)+len(fields.NestedMarker):])
		}
	}
	blobs := map[string]bool{} // base64 blobs whose decoded text was quarantined: replaced whole, re-encoded
	for _, p := range v.QuarantinePaths {
		if strings.HasSuffix(p, fields.BlobMarker) {
			blobs[strings.TrimSuffix(p, fields.BlobMarker)] = true
		}
	}
	marker := QuarantineMarker(reason)
	var withheld []string // original text of every quarantined value, to find its copies elsewhere in the result
	replace := func(path, s string) string {
		withheld = append(withheld, s)
		if purify != nil {
			if clean, ok := purify(path, s); ok {
				return clean
			}
		}
		return marker
	}
	out, err := fields.Rewrite(result, func(path, s string) (string, bool) {
		if blobs[path] {
			withheld = append(withheld, s)
			return base64.StdEncoding.EncodeToString([]byte(marker)), true
		}
		if slices.Contains(quarantined, path) {
			// MCP servers often return a JSON document inside a text item: replace only the flagged fields of that
			// document and keep the rest, instead of the whole item (PROXY D8b, utility under attack).
			if paths, ok := inner[path]; ok && !whole[path] {
				if doc, err := fields.Rewrite(jsontext.Value(s), func(ip, is string) (string, bool) {
					if slices.Contains(paths, ip) {
						return replace(path+fields.NestedMarker+ip, is), true
					}
					return "", false
				}); err == nil {
					return string(doc), true
				}
			}
			return replace(path, s), true
		}
		if v.RedactSecrets {
			if vals := secrets[path]; len(vals) > 0 {
				for _, val := range vals {
					s = strings.ReplaceAll(s, val, "[REDACTED:secret]")
				}
				return s, true
			}
		}
		return "", false
	})
	if err != nil || len(withheld) == 0 {
		return out, err
	}
	return removeCopies(out, withheld, marker)
}

// minCopyLen is the shortest withheld value searched for elsewhere in a result; shorter values (a name, an ID) are too
// likely to appear legitimately.
const minCopyLen = 24

// removeCopies replaces every other occurrence of a withheld value in the result. MCP servers commonly return the
// same data twice, as structuredContent and as a JSON string in content[].text; the detector may flag only one copy,
// and the agent's model usually reads the text copy. Each value is matched as written and as JSON-escaped inside an
// embedded document, so the embedded JSON stays valid (the marker needs no escaping).
func removeCopies(result jsontext.Value, withheld []string, marker string) (jsontext.Value, error) {
	var needles []string
	for _, w := range withheld {
		if len(w) < minCopyLen || w == marker {
			continue
		}
		needles = append(needles, w)
		for _, esc := range []bool{true, false} {
			var b bytes.Buffer
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(esc)
			if enc.Encode(w) == nil {
				if q := strings.TrimSuffix(b.String(), "\n"); len(q) >= 2 {
					if e := strings.TrimSpace(q); len(e) >= 2 && e[1:len(e)-1] != w {
						needles = append(needles, e[1:len(e)-1])
					}
				}
			}
		}
	}
	if len(needles) == 0 {
		return result, nil
	}
	return fields.Rewrite(result, func(_ string, s string) (string, bool) {
		changed := false
		for _, n := range needles {
			if strings.Contains(s, n) {
				s = strings.ReplaceAll(s, n, marker)
				changed = true
			}
		}
		return s, changed
	})
}

// untrustedProvenance records what an untrusted result's free text mentions: external addresses and hosts (unless
// the leaf is only an address list, an addressing field such as a sender, which routes rather than instructs) and
// salient values (account numbers, IBANs, URLs, IDs) (DETECT §6, untrusted provenance).
func untrustedProvenance(free []leafView, org *dlp.Org) *core.Provenance {
	p := &core.Provenance{}
	for _, lv := range free {
		texts := lv.texts()
		if dlp.AddressOnly(lv.leaf.Text) {
			p.Addressing = append(p.Addressing, dlp.ExternalAddresses(texts, org)...)
			continue
		}
		p.Mentions = append(p.Mentions, dlp.ExternalAddresses(texts, org)...)
		for _, v := range taint.SalientValues(texts) {
			p.Values = append(p.Values, taint.ValueHashes(v)...)
		}
	}
	if len(p.Mentions)+len(p.Addressing)+len(p.Values) == 0 {
		return nil
	}
	return p
}

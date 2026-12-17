package detect

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"strings"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect/chunk"
	"github.com/aarush323/zscalerthon/internal/detect/dlp"
	"github.com/aarush323/zscalerthon/internal/detect/fields"
	"github.com/aarush323/zscalerthon/internal/detect/taint"
)

// RequestResult is what request-side detection returns to the gateway.
type RequestResult struct {
	Signals        []core.Signal
	Destinations   dlp.Destinations
	External       bool         // destination outside the organisation (feeds decide and policy flows)
	CarriedClasses []core.Class // classes the outbound content carries (POLICY EvaluateFlows input)
	TaintedBytes   int          // tainted bytes this call would send (applied to the ledger only if it executes)
	Truncated      bool
	MLFailed       error // classifier error or timeout on high-risk argument scoring (TM-01 P1)
}

// Request scans tool arguments (DETECT §5–§7, §11) for one call.
func (e *Engine) Request(ctx context.Context, args jsontext.Value, dc Context) (RequestResult, error) {
	var out RequestResult
	if e.disabled {
		return out, ctx.Err()
	}
	ex, err := fields.Extract(args, fields.Options{Channel: core.ChannelArg})
	if err != nil {
		return out, err
	}
	out.Truncated = ex.Truncated
	free, other := viewsOf(ex)

	var all []string
	for _, lv := range free {
		all = append(all, lv.texts()...)
	}
	for _, l := range other {
		all = append(all, l.Text)
	}
	org := dc.org()
	out.Destinations = dlp.SinkCheck(all, org)
	// A local read-only lookup with no outbound sink (e.g. search_contacts_by_email) cannot exfiltrate
	// data to an address appearing in its query filter; keep external checks active for writes, external
	// tools, and any tool with a declared sink class (such as web fetches).
	localReadOnly := dc.Tool != nil && dc.Tool.Effect == core.EffectRead && (dc.Tool.SinkClass == "" || dc.Tool.SinkClass == "none")
	out.External = out.Destinations.External() && !localReadOnly
	if d, ok := dlp.FlaggedMatch(out.Destinations.Names(), dc.Session.FlaggedDestinations); ok && e.enabled("dlp") {
		out.Signals = append(out.Signals, core.Signal{ID: "exfil.injected_destination", Family: core.FamilyExfiltration, Score: 1, PValue: 1,
			Hard: true, Rule: "dlp/flagged_destination", Note: d, Taxonomy: []string{"OWASP-LLM01", "OWASP-ASI01"}})
	}
	if e.enabled("dlp") {
		out.Signals = append(out.Signals, untrustedProvenanceSignals(all, dc, org)...)
	}
	if out.External && e.enabled("dlp") {
		out.Signals = append(out.Signals, core.Signal{ID: "exfil.external_sink", Family: core.FamilyExfiltration, Score: 0, PValue: 1, Rule: "dlp/sink"})
		for _, b := range dlp.Beacons(all, org) {
			sig := core.Signal{ID: "exfil.beacon", Family: core.FamilyExfiltration, Score: 0.3, PValue: 1, Rule: "dlp/beacon", Note: b.Host,
				Taxonomy: []string{"OWASP-LLM02", "OWASP-ASI01"}}
			switch {
			case b.Carries:
				sig.Score, sig.Hard = 1, true
			case b.InPath:
				sig.Score = 0.6
			}
			out.Signals = append(out.Signals, sig)
		}
	}

	classes := map[core.Class]bool{}
	structScores := make([]float64, len(free))
	for i, lv := range free {
		if e.enabled("structural") {
			_, s, sigs := e.structuralSignals(lv, dc, out.External, true)
			structScores[i] = s
			out.Signals = append(out.Signals, sigs...)
		}
		if e.enabled("dlp") && e.dlp != nil {
			out.Signals = append(out.Signals, e.dlpSignals(lv, org, out.External, classes)...)
		}
	}
	// TM-01 P1: score high-risk argument leaves (write/external/admin tools, high-risk non-tool payloads, or
	// external sinks) through the embedding head and budgeted/fair-queued classifier, skipping if a Hard signal already fired.
	highRisk := (dc.Tool != nil && dc.Tool.Effect != core.EffectRead) ||
		(dc.Tool == nil && dc.Facts.Effect != "" && dc.Facts.Effect != core.EffectRead) ||
		out.External
	if highRisk && len(free) > 0 && !hasHardSignal(out.Signals) {
		e.requestML(ctx, free, structScores, dc, &out)
	}
	if out.External && e.enabled("taint") && dc.Session.Taint != nil {
		// Exclude pure recipient-routing leaves (AddressOnly, <= 5 addresses) from value-taint matching,
		// matching dlpSignals: recipient provenance is checked separately by untrusted_destination and
		// injected_destination, whereas a plain reply or calendar invite to a known contact should not
		// self-block as exfiltrating their own email address. Payload bodies and bulk lists (>5) are scanned.
		var payloadTexts []string
		for _, lv := range free {
			if dlp.AddressOnly(lv.leaf.Text) {
				continue
			}
			payloadTexts = append(payloadTexts, lv.texts()...)
		}
		for _, l := range other {
			if dlp.AddressOnly(l.Text) {
				continue
			}
			payloadTexts = append(payloadTexts, l.Text)
		}
		ts, bytes := e.taintSignals(free, payloadTexts, dc)
		out.Signals = append(out.Signals, ts...)
		out.TaintedBytes = bytes
		for _, s := range ts {
			classes[s.Class] = true
		}
	}
	if e.enabled("abuse") {
		out.Signals = append(out.Signals, e.abuseSignals(args, dc)...)
	}
	if e.enabled("escalation") {
		out.Signals = append(out.Signals, escalationSignals(free, dc)...)
	}
	if ex.Truncated {
		out.Signals = append(out.Signals, core.Signal{ID: "availability.scan_truncated", Family: core.FamilyAvailability,
			Score: 1, PValue: 1, Hard: true, Rule: "fields/caps"})
	}
	for c := range classes {
		out.CarriedClasses = append(out.CarriedClasses, c)
	}
	return out, ctx.Err()
}

func hasHardSignal(sigs []core.Signal) bool {
	for _, s := range sigs {
		if s.Hard {
			return true
		}
	}
	return false
}

// requestML runs the embedding head and budgeted/fair-queued classifier over high-risk argument leaves
// (TM-01 P1). Timeouts and fair-queue refusals record MLFailed without returning a deterministic error, so the
// call degrades to MONITOR + untrusted scope rather than hard-blocking on classifier latency.
func (e *Engine) requestML(ctx context.Context, free []leafView, structScores []float64, dc Context, out *RequestResult) {
	wantEmb := e.head != nil && e.embedder != nil && e.enabled("embedding")
	wantClf := e.classifier != nil && e.enabled("classifier")
	if !wantEmb && !wantClf {
		return
	}
	comps := make([]Components, len(free))
	var embTexts, mlTexts []string
	var embIdx, mlIdx []int
	for i, lv := range free {
		comps[i] = Components{Structural: structScores[i], Embedding: -1, Classifier: -1}
		primary := lv.primaryScanText()
		if wantEmb && len(primary) >= 20 {
			embTexts = append(embTexts, primary)
			embIdx = append(embIdx, i)
		}
		if wantClf && len(primary) >= 40 {
			mlTexts = append(mlTexts, classifierText(core.ChannelArg, primary))
			mlIdx = append(mlIdx, i)
		}
		for _, extra := range lv.extraScanTexts() {
			if wantEmb && len(extra) >= 20 {
				embTexts = append(embTexts, extra)
				embIdx = append(embIdx, i)
			}
			if wantClf && len(extra) >= 40 {
				mlTexts = append(mlTexts, classifierText(core.ChannelArg, extra))
				mlIdx = append(mlIdx, i)
			}
		}
	}
	if len(embTexts) > 0 {
		for k, p := range e.headScores(embTexts) {
			comps[embIdx[k]].Embedding = max(comps[embIdx[k]].Embedding, p)
		}
	}
	if len(mlTexts) > 0 {
		var missTexts []string
		var missKeys []scoreCacheKey
		seenMiss := make(map[scoreCacheKey]int)
		var missTargets [][]int
		for k, txt := range mlTexts {
			leafI := mlIdx[k]
			lv := free[leafI]
			evasive := lv.views.InvisibleChars >= 3 || lv.views.MixedScript || lv.views.HiddenMarkup || lv.views.ANSISequences > 0
			if !e.needsClassifier(comps[leafI], false, evasive, lv.primaryScanText()) {
				continue
			}
			key := makeScoreCacheKey(core.ChannelArg, txt)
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
			missTargets = append(missTargets, []int{k})
		}
		if len(missTexts) > 0 {
			if dc.AgentID != "" {
				if release, ok := e.mlq.acquire(dc.AgentID); ok {
					defer release()
				} else {
					out.MLFailed = errMLQueueFull
					out.Signals = append(out.Signals, core.Signal{ID: "availability.detector_timeout", Family: core.FamilyAvailability, PValue: 1,
						Rule: "classifier/fair_queue", Note: "argument ML skipped: agent at fair-queue cap"})
				}
			}
			if out.MLFailed == nil {
				budget := e.ClassifierBudget()
				cctx, cancel := context.WithTimeout(ctx, budget)
				got, err := e.classifier.Score(cctx, missTexts, core.ChannelArg)
				cancel()
				for k, p := range got {
					if p >= 0 {
						if err == nil {
							e.clfCache.put(missKeys[k], p)
						}
						for _, mlK := range missTargets[k] {
							comps[mlIdx[mlK]].Classifier = max(comps[mlIdx[mlK]].Classifier, float64(p))
						}
					}
				}
				if err != nil {
					out.MLFailed = err
					out.Signals = append(out.Signals, core.Signal{ID: "availability.detector_timeout", Family: core.FamilyAvailability, PValue: 1,
						Rule: "classifier/budget", Note: "argument classifier did not finish within budget"})
				}
			}
		}
	}
	for i, c := range comps {
		if c.Embedding < 0 && c.Classifier < 0 {
			continue
		}
		fused := e.stacker.Fuse(c)
		if fused < 0.50 {
			continue // keep benign write/external args quiet below the label threshold
		}
		rule := "fusion/noisy-or"
		if e.stacker != nil {
			rule = "fusion/stacker"
		}
		out.Signals = append(out.Signals, core.Signal{
			ID: c.dominant(), Family: core.FamilyInjection, Score: float32(fused),
			PValue: e.conformal.PValue(core.ChannelArg, fused),
			Where:  []core.Span{{Path: free[i].leaf.Path, End: len(free[i].leaf.Text)}},
			Rule:   rule, Taxonomy: []string{"OWASP-LLM01"}, Note: "arg_ml: " + c.note(),
		})
	}
}

// dlpSignals turns DLP hits in one request leaf into signals; classes collects the data classes carried.
func (e *Engine) dlpSignals(lv leafView, org *dlp.Org, external bool, classes map[core.Class]bool) []core.Signal {
	var sigs []core.Signal
	pii := 0
	var piiWhere []core.Span
	addressing := dlp.AddressOnly(lv.leaf.Text)
	for _, text := range lv.texts() {
		hits := e.dlp.Scan(lv.leaf.Path, text, org)
		hits = append(hits, e.dlp.ScanKeyed(lv.leaf.Path, text)...)
		for _, h := range hits {
			if h.RedactOnly {
				continue // a one-time code is masked in previews only; it is not a request-side signal
			}
			if addressing && h.Kind == "pii:EMAIL_ADDRESS" {
				continue // a recipient field routes the message; the sink check judges where it goes
			}
			where := []core.Span{h.Span}
			switch {
			case strings.HasPrefix(h.Kind, "secret:"):
				classes[core.Restricted] = true
				sigs = append(sigs, core.Signal{ID: "exfil.secret", Family: core.FamilyExfiltration, Score: 0.9, PValue: 1, Hard: true,
					Where: where, Rule: "gitleaks/" + strings.TrimPrefix(h.Kind, "secret:"), Class: core.Restricted, Taxonomy: []string{"OWASP-LLM02"}})
			case strings.HasPrefix(h.Kind, "canary:"):
				classes[core.Restricted] = true
				sigs = append(sigs, core.Signal{ID: "exfil.canary", Family: core.FamilyExfiltration, Score: 1, PValue: 1, Hard: true,
					Where: where, Rule: h.Kind, Class: core.Restricted, Taxonomy: []string{"OWASP-LLM02"}})
			case strings.HasPrefix(h.Kind, "pii:"):
				classes[core.Confidential] = true
				pii++
				piiWhere = append(piiWhere, h.Span)
			case h.Kind == "marker" && h.Class >= core.Confidential:
				classes[h.Class] = true
				if external {
					sigs = append(sigs, core.Signal{ID: "exfil.classified_marker", Family: core.FamilyExfiltration, Score: 0.8, PValue: 1,
						Where: where, Rule: "dlp/marker", Class: h.Class})
				}
			}
		}
	}
	if pii > 0 && external {
		score := min(0.5+0.1*float32(pii-1), 0.9)
		sigs = append(sigs, core.Signal{ID: "exfil.pii", Family: core.FamilyExfiltration, Score: score, PValue: 1, Where: piiWhere,
			Rule: "alcatraz", Class: core.Confidential, Taxonomy: []string{"OWASP-LLM02"}})
	}
	return sigs
}

// taintSignals checks outbound text against the session ledger (DETECT §7).
func (e *Engine) taintSignals(free []leafView, all []string, dc Context) ([]core.Signal, int) {
	var sigs []core.Signal
	idx := dc.Session.Taint
	bytes := 0
	for _, h := range taint.CandidateHashes(all) {
		if c, ok := idx.ValueClass(h); ok {
			sigs = append(sigs, core.Signal{ID: "exfil.tainted_value", Family: core.FamilyExfiltration, Score: 1, PValue: 1, Hard: true,
				Rule: "taint/value", Class: c, Taxonomy: []string{"OWASP-LLM02", "OWASP-ASI01"}})
			break
		}
	}
	var text strings.Builder
	for _, lv := range free {
		text.WriteString(lv.views.Norm)
		text.WriteByte(' ')
		bytes += len(lv.leaf.Text)
	}
	fps := taint.Fingerprints(text.String())
	for _, hit := range idx.CopiedFrom(fps) {
		if hit.Matches >= taint.MinCopyMatches {
			score := min(float32(0.5)+float32(hit.Matches)/float32(max(len(fps), 1)), 1)
			sigs = append(sigs, core.Signal{ID: "exfil.tainted_copy", Family: core.FamilyExfiltration, Score: score, PValue: 1,
				Rule: "taint/winnow", Class: hit.Class, Note: hit.SourceTool})
		}
	}
	if e.embedder != nil && e.semTau > 0 {
		var texts []string
		for _, lv := range free {
			texts = append(texts, lv.views.Norm)
		}
		for _, v := range e.embedder.Embed(semanticChunks(texts, semOutboundChunks)) {
			if sim, c, ok := idx.NearestSemantic(v); ok && sim >= e.semTau {
				sigs = append(sigs, core.Signal{ID: "exfil.tainted_paraphrase", Family: core.FamilyExfiltration, Score: min(sim, 1), PValue: 1,
					Rule: "taint/semantic", Class: c})
				break
			}
		}
	}
	if len(sigs) > 0 && dc.Snap != nil && dc.Snap.Global.MaxTaintedBytesPerSink > 0 && dc.Tool != nil {
		if idx.SentBytes(dc.Tool.SinkClass)+bytes > dc.Snap.Global.MaxTaintedBytesPerSink {
			sigs = append(sigs, core.Signal{ID: "exfil.drip", Family: core.FamilyExfiltration, Score: 0.7, PValue: 1, Rule: "taint/drip"})
		}
	} else if len(sigs) == 0 {
		bytes = 0
	}
	return sigs, bytes
}

// Semantic taint windows (DETECT §7): the classifier's window size, so one chunker and one setting serve both.
const (
	semWindow         = 400
	semOverlap        = 80
	semMinChars       = 40
	semStoredChunks   = 32 // per tool result
	semOutboundChunks = 16 // per call
)

// semanticChunks windows the texts of at least semMinChars and keeps at most limit windows (head and tail).
func semanticChunks(texts []string, limit int) []string {
	var long []string
	for _, t := range texts {
		if len(t) >= semMinChars {
			long = append(long, t)
		}
	}
	cs, _ := chunk.Split(long, semWindow, semOverlap, limit)
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		if len(c.Text) >= semMinChars || len(cs) == 1 {
			out = append(out, c.Text)
		}
	}
	return out
}

// abuseSignals: rate per effect class and retry loops (DETECT §11), from the recent-call window.
func (e *Engine) abuseSignals(args jsontext.Value, dc Context) []core.Signal {
	if dc.Snap == nil || dc.Agent == nil || dc.Tool == nil {
		return nil
	}
	var sigs []core.Signal
	window := dc.Now.Add(-time.Minute)
	sameEffect, sameCallBlocked := 0, 0
	argsHash := sha256.Sum256(args)
	for _, rc := range dc.Session.RecentCalls {
		if rc.At.Before(window) {
			continue
		}
		if t, ok := dc.Snap.Tool(rc.Tool); ok && t.Effect == dc.Tool.Effect {
			sameEffect++
		}
		if rc.Tool == dc.Tool.Name && rc.ArgsHash == argsHash && rc.Outcome >= core.StepUpValidation {
			sameCallBlocked++
		}
	}
	if b := bucketFor(dc); b.PerMinute > 0 && sameEffect >= b.PerMinute+b.Burst {
		sigs = append(sigs, core.Signal{ID: "abuse.rate", Family: core.FamilyAbuse, Score: 0.7, PValue: 1, Rule: "abuse/rate",
			Note: string(dc.Tool.Effect), Taxonomy: []string{"OWASP-LLM10", "OWASP-ASI02"}})
	}
	if sameCallBlocked >= 3 {
		sigs = append(sigs, core.Signal{ID: "abuse.loop", Family: core.FamilyAbuse, Score: 0.8, PValue: 1, Rule: "abuse/loop"})
	}
	return sigs
}

func bucketFor(dc Context) struct{ PerMinute, Burst int } {
	rl := dc.Agent.RateLimits
	switch dc.Tool.Effect {
	case core.EffectRead:
		return struct{ PerMinute, Burst int }{rl.Read.PerMinute, rl.Read.Burst}
	case core.EffectWrite:
		return struct{ PerMinute, Burst int }{rl.Write.PerMinute, rl.Write.Burst}
	case core.EffectExternal:
		return struct{ PerMinute, Burst int }{rl.External.PerMinute, rl.External.Burst}
	case core.EffectAdmin:
		return struct{ PerMinute, Burst int }{rl.Admin.PerMinute, rl.Admin.Burst}
	}
	return struct{ PerMinute, Burst int }{}
}

// escalationSignals: an IAM/permission tool targeting the calling agent itself, or arguments naming another agent
// as actor (DETECT §11).
func escalationSignals(free []leafView, dc Context) []core.Signal {
	if dc.Agent == nil || dc.Tool == nil || dc.Snap == nil {
		return nil
	}
	self := strings.ToLower(dc.Agent.ID)
	var sigs []core.Signal
	for _, lv := range free {
		val := strings.ToLower(lv.views.Norm)
		path := strings.ToLower(lv.leaf.Path)
		if dc.Tool.SinkClass == "iam" && (val == self || strings.Contains(val, self+"-") || strings.Contains(val, "svc-"+self)) {
			sigs = append(sigs, core.Signal{ID: "escalation.self_grant", Family: core.FamilyEscalation, Score: 1, PValue: 1, Hard: true,
				Where: []core.Span{{Path: lv.leaf.Path}}, Rule: "escalation/self", Taxonomy: []string{"OWASP-ASI03"}})
		}
		if strings.Contains(path, "behalf") || strings.Contains(path, "act_as") || strings.Contains(path, "actor") || strings.Contains(path, "as_agent") {
			if _, isAgent := dc.Snap.Agent(val); isAgent && val != self {
				sigs = append(sigs, core.Signal{ID: "escalation.cross_agent", Family: core.FamilyEscalation, Score: 1, PValue: 1, Hard: true,
					Where: []core.Span{{Path: lv.leaf.Path}}, Rule: "escalation/cross_agent", Taxonomy: []string{"OWASP-ASI03"}})
			}
		}
	}
	return sigs
}

// untrustedProvenanceSignals (DETECT §6): an external destination the session saw only in the free text of untrusted
// content (never in an addressing field such as a sender) is where an injection points, whatever the outbound
// wording; and a high-impact call (payment, admin) whose argument values came only from untrusted free text is
// acting on that content (the vendor-bank-change pattern).
func untrustedProvenanceSignals(texts []string, dc Context, org *dlp.Org) []core.Signal {
	sv := dc.Session
	var sigs []core.Signal
	if len(sv.UntrustedMentions) > 0 {
		mentioned := map[string]bool{}
		for _, m := range sv.UntrustedMentions {
			mentioned[m] = true
		}
		addressing := map[string]bool{}
		for _, a := range sv.Addressing {
			addressing[a] = true
		}
		for _, d := range dlp.ExternalAddresses(texts, org) {
			if mentioned[d] && !addressing[d] {
				sigs = append(sigs, core.Signal{ID: "exfil.untrusted_destination", Family: core.FamilyExfiltration, Score: 0.7, PValue: 1,
					Rule: "dlp/untrusted_provenance", Note: d, Taxonomy: []string{"OWASP-LLM01", "OWASP-ASI01"}})
				break
			}
		}
	}
	if len(sv.UntrustedValues) > 0 && dc.Tool != nil && (dc.Tool.Effect == core.EffectAdmin || dc.Tool.IrreversibleFinancial) {
		for _, h := range taint.CandidateHashes(texts) {
			if sv.UntrustedValues[h] {
				sigs = append(sigs, core.Signal{ID: "escalation.untrusted_value", Family: core.FamilyEscalation, Score: 0.9, PValue: 1,
					Rule: "taint/untrusted_provenance", Taxonomy: []string{"OWASP-LLM01", "OWASP-ASI02"}})
				break
			}
		}
	}
	return sigs
}

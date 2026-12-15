package detect

import (
	"context"
	"regexp"
	"strings"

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
		if probs, err := e.classifier.Score(ctx, in, core.ChannelOther); err == nil {
			for i, p := range probs {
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

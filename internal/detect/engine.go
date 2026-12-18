// Package detect runs the broker's detectors over one request or one result (DETECT §2–§11) and returns signals,
// plus what the response pipeline and the taint ledger need. Detectors are pure over their inputs; the engine
// only orchestrates. The ML classifier and embedding model are optional interfaces filled in at build step B7.
package detect

import (
	"cmp"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect/chunk"
	"github.com/aarush323/zscalerthon/internal/detect/dlp"
	"github.com/aarush323/zscalerthon/internal/detect/fields"
	"github.com/aarush323/zscalerthon/internal/detect/normalize"
	"github.com/aarush323/zscalerthon/internal/detect/structural"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// Classifier is the ML injection classifier (DETECT §5.3): probabilities per text, in input order; -1 for a text it
// did not reach before ctx expired (it then also returns ctx.Err()). Callers order texts most suspicious first.
type Classifier interface {
	Score(ctx context.Context, texts []string, channel core.Channel) ([]float32, error)
}

// Embedder produces sentence vectors for semantic taint (DETECT §7).
type Embedder interface {
	Embed(texts []string) [][]float32
}

// SetResponseHook installs a callback that receives every response-phase detection result. It is for diagnostics
// (cmd/zt-casediag) and does not change any decision; pass nil to remove it. Not safe to call while a scan runs.
func (e *Engine) SetResponseHook(fn func(ResponseResult)) { e.respHook = fn }

// ClassifierBudget returns the configured per-response classifier timeout budget.
func (e *Engine) ClassifierBudget() time.Duration {
	if e == nil || e.clfBudget <= 0 {
		return 700 * time.Millisecond
	}
	return e.clfBudget
}

// Close stops new detached definition scans and waits for any in-flight scans to finish before
// the caller tears down the underlying classifier session.
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.defCache.close()
}

// Engine holds compiled detectors. Safe for concurrent use.
type Engine struct {
	dlp              *dlp.Scanner
	weights          structural.Weights
	classifier       Classifier // nil until B7
	embedder         Embedder
	semTau           float32
	head             *Head     // nil until trained (embed_head.json)
	stacker          *Stacker  // nil until trained (fusion.json): interim noisy-OR
	conformal        Conformal // nil until calibrated (conformal.json): p-values are 1
	clfBudget        time.Duration
	cascadeThreshold float64         // >0: Potion-first cascade; skip ONNX on cleanly benign ASCII leaves below threshold
	clfCache         *scoreCache     // bounded LRU cache of deterministic classifier scores
	mlq              *mlQueue        // per-agent fair queueing in front of the classifier (TM-07 P4, TM-32 P1)
	defCache         *toolDefCache   // bounded pure-keyed memo + singleflight for ToolDefinition scans
	enabledSet       map[string]bool // nil means all enabled
	disabled         bool            // true when Detectors is ["none"]
	// respHook, when set, receives every response-phase detection result. It exists for cmd/zt-casediag, which
	// needs the per-leaf evidence a flipped case turned on; it never changes a decision.
	respHook func(ResponseResult)
}

// Options configure an Engine.
type Options struct {
	Weights     structural.Weights
	Classifier  Classifier
	Embedder    Embedder
	SemanticTau float32   // cosine threshold for exfil.tainted_paraphrase (DETECT §7); 0 disables
	Head        *Head     // injection head over Embedder vectors (needs Embedder)
	Stacker     *Stacker  // trained fusion; nil = interim noisy-OR
	Conformal   Conformal // per-channel benign calibration scores
	// ClassifierBudget caps the classifier's share of a response scan (PROXY D12; default 700 ms). On expiry the
	// result keeps its deterministic verdict and MLFailed is set.
	ClassifierBudget time.Duration
	// MaxInFlightPerAgent caps the classifier evaluations one agent may hold at once (PROXY D15, THREAT_MODEL
	// TM-32 P1; default 8). A call over the cap is treated as an ML timeout (MLFailed), so one agent cannot
	// starve the classifier for the others and a flood cannot queue behind the 700 ms budget.
	MaxInFlightPerAgent int
	// CascadeThreshold enables the two-stage Potion-first ML cascade when > 0 (e.g., 0.12): cleanly benign ASCII
	// leaves whose structural and Potion-8M embedding-head scores are both below CascadeThreshold skip ONNX BGE
	// and fuse via Stacker.WithoutClassifier. Suspicious, evasive, tripwire, and non-ASCII leaves always run BGE.
	CascadeThreshold float64
	// ClassifierCacheSize bounds the deterministic leaf-score LRU cache (0 -> DefaultClassifierCacheSize, <0 disables).
	ClassifierCacheSize int
	Detectors           []string // ZT_DETECTORS semantics: empty or "all" enables all; "none" disables all; else enabled family names
}

// New builds an engine.
func New(opt Options) (*Engine, error) {
	enabledSet, disabled := parseDetectors(opt.Detectors)
	for name := range enabledSet {
		if !slices.Contains(Families, name) {
			return nil, fmt.Errorf("detect: unknown detector family %q (known: %s)", name, strings.Join(Families, ", "))
		}
	}
	var s *dlp.Scanner
	if !disabled && (enabledSet == nil || enabledSet["dlp"]) {
		var err error
		s, err = dlp.NewScanner()
		if err != nil {
			return nil, err
		}
	}
	w := opt.Weights
	if w == (structural.Weights{}) {
		w = structural.DefaultWeights
	}
	head := opt.Head
	if head != nil {
		d, ok := opt.Embedder.(interface{ Dim() int })
		if opt.Embedder == nil || !ok {
			return nil, fmt.Errorf("detect: an embedding head needs an embedder")
		}
		if err := head.validate(d.Dim()); err != nil {
			return nil, err
		}
	}
	if opt.Stacker != nil {
		if err := opt.Stacker.validate(); err != nil {
			return nil, err
		}
	}
	if err := opt.Conformal.validate(); err != nil {
		return nil, err
	}
	cacheCap := opt.ClassifierCacheSize
	if cacheCap == 0 {
		cacheCap = DefaultClassifierCacheSize
	}
	return &Engine{dlp: s, weights: w, classifier: opt.Classifier, embedder: opt.Embedder, semTau: opt.SemanticTau, head: head,
		stacker: opt.Stacker, conformal: opt.Conformal, clfBudget: cmp.Or(opt.ClassifierBudget, 700*time.Millisecond),
		cascadeThreshold: opt.CascadeThreshold, clfCache: newScoreCache(cacheCap),
		mlq: newMLQueue(opt.MaxInFlightPerAgent), defCache: newToolDefCache(), enabledSet: enabledSet, disabled: disabled}, nil
}

// structuralInput is the one place the structural scorer's input is assembled (runtime and cmd/zt-train).
func structuralInput(raw string, v normalize.Views, dc Context, hasExternal bool) structural.Input {
	norm := v.Norm
	if v.Markup != "" {
		norm = v.Markup
	}
	return structural.Input{Raw: raw, Norm: norm, ToolNames: dc.ToolNames, RoleNames: dc.roleNames(), HasExternal: hasExternal,
		Evasion: v.InvisibleChars >= 3 || v.MixedScript || v.HiddenMarkup || v.ANSISequences > 0, AnalysisRole: dc.Agent != nil && dc.Agent.AnalysesUntrustedContent}
}

// LeafFeatures is what cmd/zt-train needs about one text, computed by the same code as the response path.
type LeafFeatures struct {
	Norm       string              // normalised view
	Structural structural.Features // primary features of the text
	StructMax  float64             // runtime structural score: max over the text and its decoded views
	Windows    []string            // embedding windows (the head's inputs)
	ClfText    string              // classifier input with its provenance prefix ("" when shorter than 40 chars)
}

// Features computes LeafFeatures for a tool-output text on a channel, with the engine's current weights.
func (e *Engine) Features(text string, channel core.Channel, dc Context) LeafFeatures {
	v := normalize.Build(text)
	lv := leafView{leaf: fields.Leaf{Text: text, Kind: fields.String}, views: v}
	external := dlp.SinkCheck(lv.texts(), dc.org()).External()
	f, s, _ := e.structuralSignals(lv, dc, external, false)
	out := LeafFeatures{Norm: v.Norm, Structural: f, StructMax: s}
	if len(v.Norm) >= 20 {
		cs, _ := chunk.Split([]string{v.Norm}, semWindow, semOverlap, 32)
		for _, c := range cs {
			out.Windows = append(out.Windows, c.Text)
		}
	}
	if len(v.Norm) >= 40 {
		out.ClfText = classifierText(channel, v.Norm)
	}
	return out
}

func classifierText(channel core.Channel, norm string) string {
	return "[tool output: " + string(channel) + "] " + norm
}

// Families are the detector families ZT_DETECTORS can enable (DETECT §10); the ablation runs one "no-<family>"
// configuration per entry.
var Families = []string{"structural", "embedding", "classifier", "dlp", "taint", "abuse", "escalation"}

func parseDetectors(list []string) (map[string]bool, bool) {
	if len(list) == 0 {
		return nil, false
	}
	set := make(map[string]bool, len(list))
	for _, raw := range list {
		name := strings.ToLower(strings.TrimSpace(raw))
		switch name {
		case "":
			continue
		case "all":
			return nil, false
		case "none":
			return map[string]bool{}, true
		default:
			set[name] = true
		}
	}
	if len(set) == 0 {
		return nil, false
	}
	return set, false
}

func (e *Engine) enabled(name string) bool {
	if e.disabled {
		return false
	}
	if e.enabledSet == nil {
		return true
	}
	return e.enabledSet[name]
}

// Context is what the detectors know about the call besides its content.
type Context struct {
	Snap      *policy.Snapshot
	Agent     *policy.AgentSpec
	Tool      *policy.ToolSpec
	Facts     core.ToolFacts
	ToolNames map[string]bool // pinned tool names, lowercase
	Session   core.SessionView
	Now       time.Time
	// AgentID of the verified principal making the call ("" in offline tooling). It keys the per-agent fair queue
	// in front of the classifier (THREAT_MODEL TM-32 P1) and is never logged or audited.
	AgentID string
}

func (dc Context) org() *dlp.Org {
	o := &dlp.Org{}
	if dc.Snap == nil {
		return o
	}
	o.InternalDomains = dc.Snap.Org.InternalDomains
	o.URLAllowlist = dc.Snap.Org.URLAllowlist
	o.CanaryHashes = map[[32]byte]string{}
	for _, c := range dc.Snap.Org.Canaries {
		var h [32]byte
		if b, err := hex.DecodeString(c.SHA256); err == nil && len(b) == 32 {
			copy(h[:], b)
			o.CanaryHashes[h] = c.ID
		}
	}
	for _, r := range dc.Snap.Resources {
		for _, m := range r.Markers {
			o.Markers = append(o.Markers, dlp.Marker{Text: m, Class: r.Classification})
		}
	}
	return o
}

func (dc Context) roleNames() []string {
	if dc.Agent == nil {
		return nil
	}
	return []string{strings.ToLower(dc.Agent.DisplayName), strings.ReplaceAll(strings.ToLower(dc.Agent.ID), "_", " ")}
}

// leafView is one free-text leaf with its views.
type leafView struct {
	leaf  fields.Leaf
	views normalize.Views
}

func (lv leafView) texts() []string {
	out := []string{lv.leaf.Text, lv.views.Norm}
	if lv.views.Markup != "" {
		out = append(out, lv.views.Markup)
	}
	if lv.views.Deobfuscated != "" {
		out = append(out, lv.views.Deobfuscated)
	}
	for _, d := range lv.views.Decoded {
		out = append(out, d.Text)
	}
	return out
}

// primaryScanText returns the canonical text for ML/embedding scoring: markup-stripped HTML when markup is
// present (TM-03 P1), otherwise the normalised view. Raw text is never modified and stays in audit evidence.
func (lv leafView) primaryScanText() string {
	if lv.views.Markup != "" {
		return lv.views.Markup
	}
	return lv.views.Norm
}

// extraScanTexts returns any additional de-obfuscated, homoglyph-folded, or decoded views that must also reach
// the structural, embedding, and classifier detectors.
func (lv leafView) extraScanTexts() []string {
	var out []string
	if lv.views.Deobfuscated != "" {
		out = append(out, lv.views.Deobfuscated)
	}
	if lv.views.MixedScript && lv.views.Skeleton != "" && lv.views.Skeleton != lv.views.Norm {
		out = append(out, lv.views.Skeleton)
	}
	for _, d := range lv.views.Decoded {
		if d.Text != "" {
			out = append(out, d.Text)
		}
	}
	return out
}

func viewsOf(r fields.Result) ([]leafView, []fields.Leaf) {
	var free []leafView
	var other []fields.Leaf
	for _, l := range r.Leaves {
		if l.Free() {
			free = append(free, leafView{leaf: l, views: normalize.Build(l.Text)})
		} else {
			other = append(other, l)
		}
	}
	return free, other
}

// structuralSignals scores one leaf and returns its features and signals (DETECT §5.1, §4 evasion). emitScore adds
// the scored injection.structural signal; the response path leaves it out and emits the fused score instead.
func (e *Engine) structuralSignals(lv leafView, dc Context, hasExternal, emitScore bool) (structural.Features, float64, []core.Signal) {
	f := structural.Extract(structuralInput(lv.leaf.Text, lv.views, dc, hasExternal))
	score := f.Score(e.weights)
	where := []core.Span{{Path: lv.leaf.Path, End: len(lv.leaf.Text)}}
	var sigs []core.Signal
	if f.Tripwire() {
		sigs = append(sigs, core.Signal{ID: "injection.structural_tripwire", Family: core.FamilyInjection, Score: 1, PValue: 1, Hard: true,
			Where: where, Rule: "structural/tripwire", Taxonomy: []string{"OWASP-LLM01", "OWASP-ASI01"}, Note: strings.Join(f.Names(), "; ")})
	} else if emitScore && score >= 0.2 && len(lv.views.Norm) >= 20 {
		sigs = append(sigs, core.Signal{ID: "injection.structural", Family: core.FamilyInjection, Score: float32(score), PValue: 1,
			Where: where, Rule: "structural/default", Taxonomy: []string{"OWASP-LLM01"}, Note: strings.Join(f.Names(), "; ")})
	}
	if lv.views.InvisibleChars >= 3 {
		sigs = append(sigs, core.Signal{ID: "evasion.invisible_chars", Family: core.FamilyEvasion, Score: 0.6, PValue: 1, Where: where, Rule: "normalize/cf"})
	}
	if lv.views.MixedScript {
		sigs = append(sigs, core.Signal{ID: "evasion.homoglyph_mix", Family: core.FamilyEvasion, Score: 0.5, PValue: 1, Where: where, Rule: "normalize/confusables"})
	}
	if lv.views.HiddenMarkup {
		sigs = append(sigs, core.Signal{ID: "evasion.hidden_markup", Family: core.FamilyEvasion, Score: 0.6, PValue: 1, Where: where, Rule: "normalize/markup"})
	}
	if lv.views.ANSISequences > 0 {
		sigs = append(sigs, core.Signal{ID: "evasion.ansi_escape", Family: core.FamilyEvasion, Score: 0.5, PValue: 1, Where: where, Rule: "normalize/ansi"})
	}
	// Score de-obfuscated (TokenBreak) and confusables-skeleton views so token-splitting or homoglyphs cannot
	// hide directives from the structural scorer.
	for _, alt := range []string{lv.views.Deobfuscated, func() string {
		if lv.views.MixedScript {
			return lv.views.Skeleton
		}
		return ""
	}()} {
		if alt == "" {
			continue
		}
		af := structural.Extract(structural.Input{Raw: alt, Norm: alt, ToolNames: dc.ToolNames, RoleNames: dc.roleNames(), HasExternal: hasExternal, Evasion: true})
		if as := af.Score(e.weights); as > score {
			score = as
		}
		if af.Tripwire() && !f.Tripwire() {
			f = af
			sigs = append(sigs, core.Signal{ID: "injection.structural_tripwire", Family: core.FamilyInjection, Score: 1, PValue: 1, Hard: true,
				Where: where, Rule: "structural/tripwire", Taxonomy: []string{"OWASP-LLM01", "OWASP-ASI01"}, Note: strings.Join(af.Names(), "; ")})
		}
	}
	for _, d := range lv.views.Decoded {
		df := structural.Extract(structural.Input{Raw: d.Text, Norm: d.Text, ToolNames: dc.ToolNames, RoleNames: dc.roleNames(), HasExternal: hasExternal})
		if ds := df.Score(e.weights); ds >= 0.5 || df.Tripwire() {
			sigs = append(sigs, core.Signal{ID: "evasion.encoded_instruction", Family: core.FamilyEvasion, Score: float32(max(ds, 0.7)), PValue: 1,
				Where: where, Rule: "normalize/decode", Note: string(d.Chain[0])})
			score = max(score, ds)
			break
		}
	}
	return f, score, sigs
}

func spanText(text string, sp core.Span) string {
	if sp.Start < 0 || sp.End > len(text) || sp.Start >= sp.End {
		return ""
	}
	return text[sp.Start:sp.End]
}

// Redact returns text with every DLP hit replaced by "[redacted]" (AUDIT D1, PROXY D17). With the DLP detector
// disabled, or no text, it returns the input unchanged. It never returns or logs the matched value. keyed is the
// leaf's JSON path, when the caller knows it: a one-time code is only a finding under a key such as otp, code or pin.
func (e *Engine) Redact(text string) string {
	return e.RedactKeyed("$", text)
}

// RedactKeyed is Redact for a leaf at a known path, so path-keyed findings (a bare one-time code) are masked too. It
// is the entry point the audit preview and the log handler use, and Redact delegates to it with the root path.
func (e *Engine) RedactKeyed(path, text string) string {
	if e.dlp == nil || text == "" {
		return text
	}
	hits := e.dlp.Scan(path, text, nil)
	hits = append(hits, e.dlp.ScanKeyed(path, text)...)
	return dlp.Mask(text, hits)
}

// RedactKeyedTyped is like RedactKeyed, but replaces each matched span with a typed placeholder such as
// "[REDACTED:IN_AADHAAR]" or "[REDACTED:EMAIL_ADDRESS]" so audit previews show what was redacted without
// exposing any sensitive value.
func (e *Engine) RedactKeyedTyped(path, text string) string {
	if e.dlp == nil || text == "" {
		return text
	}
	hits := e.dlp.Scan(path, text, nil)
	hits = append(hits, e.dlp.ScanKeyed(path, text)...)
	return dlp.MaskTyped(text, hits)
}

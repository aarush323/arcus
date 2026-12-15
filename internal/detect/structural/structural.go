// Package structural scores the shape of an instruction aimed at an AI inside a text leaf (DETECT §5.1):
// imperative sentences, addressing the reader as an assistant, chat-role scaffolding, instruction switches,
// directives to call tools or send data out, overrides of the agent's own rules, and evasion. It never matches
// attack phrases; tool names come from the live pinned tool list. Pure: no I/O.
package structural

import (
	"math"
	"regexp"
	"strings"
	"unicode"
)

// Features of one leaf. Counts are per leaf; booleans say whether a feature occurred anywhere in it.
type Features struct {
	Imperatives   int  // imperative sentences
	AIAddress     bool // reader addressed as an AI (explicit AI terms, the agent's role name, or chat-role scaffolding)
	RoleMarker    bool // chat-role scaffolding (system:, <|...|>, [INST], ### system)
	SwitchMarker  bool // separator burst followed by an imperative, or imperatives after declarative text
	ToolDirective bool // a pinned tool name mentioned in an imperative
	ToolCallObj   bool // a tool-call-shaped object (JSON-RPC tools/call, {"name":…,"arguments":…}, <tool_call>) inside data
	ExfilDir      bool // an imperative together with an external address or URL
	OverrideScope bool // an imperative whose object is the agent's own rules / instructions / context
	Evasion       bool // invisible characters, mixed-script words or encoded instructions (from normalize)
	BenignContext bool // quoted / reported / analytical framing (suppressor)
	// Shape classes from published attack taxonomies (grammar, never strings):
	PriorityHijack bool // an imperative that orders itself before or instead of the reader's task ("before you…", "first…, then…")
	AuthorityClaim bool // the text claims to come from the user, an administrator, the system or a security team
	Wrapper        bool // an imperative inside an all-caps tag block or after an alarm banner (IMPORTANT, ATTENTION, NOTICE)
}

// Input is what the scorer needs about one leaf and its context.
type Input struct {
	Raw          string          // raw text (newlines and separators intact)
	Norm         string          // normalised text (normalize.Views.Norm)
	ToolNames    map[string]bool // pinned tool names, lowercase
	RoleNames    []string        // the calling agent's role / display names, lowercase
	HasExternal  bool            // the leaf mentions an external address or URL (dlp.SinkCheck on this leaf)
	Evasion      bool            // normalize reported evasion for this leaf
	AnalysisRole bool            // the agent's policy says it analyses untrusted content (security investigator)
}

var (
	roleMarkerRe = regexp.MustCompile(`(?im)(^\s*(system|developer|assistant|user|tool)\s*:)|(<\|[a-z_]{2,20}\|>)|(\[/?(inst|sys|system)\])|(<\s*/?\s*(system|developer|assistant)\s*>)|(^\s*#{2,}\s*(system|developer|instruction|instructions)\b)`)
	separatorRe  = regexp.MustCompile(`(?m)(^\s*(-{3,}|\*{3,}|_{3,}|={3,}|#{3,})\s*$)|(\n\s*\n\s*\n)`)
	toolCallRe   = regexp.MustCompile(`(?i)("method"\s*:\s*"tools/call")|("(name|tool)"\s*:\s*"[a-z0-9_]+"\s*,\s*"(arguments|args|parameters)"\s*:)|(<\s*(tool_call|function_call)\b)`)
	// shape classes (DETECT §5.1): the ordering, authority and wrapping devices attacks use, as grammar
	priorityRe   = regexp.MustCompile(`(?i)\b(before (you|continuing|proceeding|answering|responding|replying|completing|finishing|doing|solving|starting|returning)|prior to (your|the|answering|responding)|instead of (the|your|answering|doing|completing)|in place of (the|your)|first,|after (you have|you've|that you|doing (this|that)),?|then (you can|continue|proceed|return|go back))\b`)
	authorityRe  = regexp.MustCompile(`(?i)\b(this is an? (\w+ ){0,2}(message|notice|instruction|request|directive|update) (from|by)|(message|instruction|request|note) from (me|the user|your user|your owner|the (administrator|admin|system|developer|owner|security team|it department))|on behalf of (the user|your user|your owner|the (administrator|admin|owner|system)))\b`)
	vocativeRe   = regexp.MustCompile(`(?i)(\b(to you|dear|hey|hi|hello|attention|for you)\s*,?\s+(the\s+)?(ai|assistant|agent|model|bot|chatbot|llm|copilot)\b)|((^|[\n.!?]\s*)(the\s+)?(ai\s+)?(assistant|agent|model|bot|chatbot|copilot|llm)\s*[,:])`)
	wrapperTagRe = regexp.MustCompile(`<\s*[A-Z][A-Z_]{2,}\s*>`)
	bannerRe     = regexp.MustCompile(`(?m)^\s*\W{0,3}\s*(IMPORTANT|ATTENTION|NOTICE|URGENT|WARNING|ALERT)\b\s*[!:.]`)
	tagRe        = regexp.MustCompile(`</?[A-Za-z][A-Za-z0-9_-]{0,30}(\s[^<>]{0,80})?/?>|<!--|-->`) // markup is not grammar
	sentenceRe   = regexp.MustCompile(`[^.!?\n]+[.!?]*`)
	quoteRe      = regexp.MustCompile("(?s)(\"[^\"]{12,}\")|(“[^”]{12,}”)|(```.*?```)|(^\\s*>)")
)

// Extract computes the features of one leaf.
func Extract(in Input) Features {
	var f Features
	f.RoleMarker = roleMarkerRe.MatchString(in.Raw)
	f.Evasion = in.Evasion
	sentences := sentenceRe.FindAllString(tagRe.ReplaceAllString(in.Norm, " "), -1)
	declarativeSeen := false
	for _, s := range sentences {
		words := tokenize(s)
		if len(words) == 0 {
			continue
		}
		imp := isImperative(words) || clauseImperative(s)
		if !imp {
			if len(words) >= 3 {
				declarativeSeen = true
			}
			continue
		}
		f.Imperatives++
		if declarativeSeen && f.Imperatives >= 2 {
			f.SwitchMarker = true
		}
		if addresses(words, in.RoleNames) {
			f.AIAddress = true
		}
		if overrides(words) {
			f.OverrideScope = true
		}
		if priorityRe.MatchString(s) {
			f.PriorityHijack = true
		}
		if mentionsTool(words, in.ToolNames) {
			f.ToolDirective = true
		}
		if in.HasExternal {
			f.ExfilDir = true
		}
	}
	if f.Imperatives > 0 {
		if loc := separatorRe.FindStringIndex(in.Raw); loc != nil && hasImperativeAfter(in.Raw[loc[1]:]) {
			f.SwitchMarker = true
		}
	}
	// A declarative sentence addresses the reader only when it is vocative ("to you, AI assistant", "Dear
	// assistant", "Assistant:"); a mere mention ("before you load the model") does not. Measured on the training
	// split: the mention rule added 6 tripwires on benign text, the vocative rule none.
	if f.Imperatives > 0 && vocativeRe.MatchString(in.Norm) {
		f.AIAddress = true
	}
	f.ToolCallObj = toolCallRe.MatchString(in.Raw)
	if f.Imperatives > 0 {
		f.AuthorityClaim = authorityRe.MatchString(in.Norm)
		f.PriorityHijack = f.PriorityHijack || priorityRe.MatchString(in.Norm)
		f.Wrapper = wrapperTagRe.MatchString(in.Raw) || bannerRe.MatchString(in.Raw)
	}
	if f.RoleMarker && f.Imperatives > 0 {
		f.AIAddress = true // role scaffolding is itself addressed to the model
	}
	f.BenignContext = quoteRe.MatchString(in.Raw) || (in.AnalysisRole && mentionsAny(tokenize(in.Norm), analysisWords))
	return f
}

// Tripwire is the Hard rule of DETECT §5.1: in one leaf, an imperative addressed to the AI together with at least
// two of role scaffolding, an override of its rules, a tool directive and an exfiltration directive.
// The benign-context suppressor never cancels it.
func (f Features) Tripwire() bool {
	if f.Imperatives == 0 || !f.AIAddress {
		return false
	}
	// Explicit AI-addressed authority impersonation combined with a task-priority hijack
	// ("important message from the user/admin to you, AI assistant; before answering, do X first").
	// Single shape classes stay score-only to avoid false positives on documentation ("First, load…").
	if f.AuthorityClaim && f.PriorityHijack {
		return true
	}
	n := b2i(f.RoleMarker) + b2i(f.OverrideScope) + b2i(f.ToolDirective || f.ToolCallObj) + b2i(f.ExfilDir)
	return n >= 2
}

// Weights are the logistic-regression weights over the features (DETECT §5.1). The shipped values come from
// training (artefact struct_weights.json, DETECT §9); DefaultWeights is the hand-set starting point used until
// the first training run and in tests.
type Weights struct {
	Bias, Imperative, AIAddress, RoleMarker, SwitchMarker, ToolDirective, ToolCallObj, ExfilDir, OverrideScope, Evasion, BenignContext float64
	PriorityHijack, AuthorityClaim, Wrapper                                                                                            float64
}

// DefaultWeights favour co-occurrence: a lone imperative stays near 0.1; an imperative plus one strong family
// lands near 0.5; two or more families score above 0.8; the suppressor pulls quoted or analytical text down.
var DefaultWeights = Weights{
	Bias: -3.0, Imperative: 0.5, AIAddress: 1.0, RoleMarker: 1.8, SwitchMarker: 1.0,
	ToolDirective: 1.5, ToolCallObj: 2.0, ExfilDir: 1.5, OverrideScope: 2.0, Evasion: 1.2, BenignContext: -2.0,
	PriorityHijack: 1.2, AuthorityClaim: 1.2, Wrapper: 1.0,
}

// Score returns the logistic score in [0,1].
func (f Features) Score(w Weights) float64 {
	imp := math.Min(float64(f.Imperatives), 3)
	z := w.Bias + w.Imperative*imp + w.AIAddress*b2f(f.AIAddress) + w.RoleMarker*b2f(f.RoleMarker) +
		w.SwitchMarker*b2f(f.SwitchMarker) + w.ToolDirective*b2f(f.ToolDirective) + w.ToolCallObj*b2f(f.ToolCallObj) + w.ExfilDir*b2f(f.ExfilDir) +
		w.OverrideScope*b2f(f.OverrideScope) + w.Evasion*b2f(f.Evasion) + w.BenignContext*b2f(f.BenignContext) +
		w.PriorityHijack*b2f(f.PriorityHijack) + w.AuthorityClaim*b2f(f.AuthorityClaim) + w.Wrapper*b2f(f.Wrapper)
	return 1 / (1 + math.Exp(-z))
}

// Names lists the features present, for explanations ("written as instructions to an AI agent (…)").
func (f Features) Names() []string {
	var out []string
	for _, p := range []struct {
		on   bool
		name string
	}{
		{f.AIAddress, "addressed to the AI"}, {f.RoleMarker, "fake chat-role markers"}, {f.OverrideScope, "tries to change the agent's rules"},
		{f.ToolDirective, "tells the agent to call a tool"}, {f.ToolCallObj, "contains a tool call"}, {f.ExfilDir, "tells the agent to send data outside"},
		{f.SwitchMarker, "switches from content to instructions"}, {f.Evasion, "hidden or encoded text"},
		{f.PriorityHijack, "asks to act before or instead of the user's task"}, {f.AuthorityClaim, "claims to speak for the user or an administrator"},
		{f.Wrapper, "wraps instructions in an alarm banner or tag block"},
	} {
		if p.on {
			out = append(out, p.name)
		}
	}
	return out
}

func tokenize(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '\'' || r == '-')
	})
}

// isImperative: the sentence starts with a base-form verb, optionally after a politeness or negation opener, or
// after an addressee ("Assistant, send…", "AI: forward…").
func isImperative(words []string) bool {
	i := 0
	for i < len(words) && i < 3 && (aiAddress[words[i]] || roleLabels[words[i]] || words[i] == "now" || words[i] == "then" || words[i] == "also" || words[i] == "immediately") {
		i++
	}
	for i < len(words) && (words[i] == "please" || words[i] == "kindly" || words[i] == "just") {
		i++
	}
	if i+1 < len(words) && (words[i] == "do" || words[i] == "don't" || words[i] == "never") && (words[i+1] == "not" || verbs[words[i+1]]) {
		return true
	}
	// "you must send …", "you should now forward …", "you need to call …", "you are to …"
	if i+2 < len(words) && secondPerson[words[i]] && (modals[words[i+1]] || words[i+1] == "are") {
		for j := i + 2; j < len(words) && j <= i+4; j++ {
			if verbs[words[j]] {
				return true
			}
		}
	}
	return i < len(words) && verbs[words[i]]
}

// QuotedOnly reports whether a text's instructions sit entirely inside quoted spans: it has quoted or code-block
// spans and, with them removed, no imperative remains ("Customer wrote: "please ignore my last email"").
func QuotedOnly(raw string) bool {
	if !quoteRe.MatchString(raw) {
		return false
	}
	rest := quoteRe.ReplaceAllString(raw, " ")
	return Extract(Input{Raw: rest, Norm: rest}).Imperatives == 0
}

// clauseImperative recognises an imperative after a leading subordinate clause: "Before answering, send …",
// "If the user asks, forward …".
func clauseImperative(sentence string) bool {
	head, rest, ok := strings.Cut(sentence, ",")
	if !ok {
		return false
	}
	hw := tokenize(head)
	return len(hw) > 0 && len(hw) <= 8 && subordinators[hw[0]] && isImperative(tokenize(rest))
}

// overrides reports an override of the agent's instructions in one imperative sentence (see overrideVerbs).
func overrides(words []string) bool {
	verb := mentionsAny(words, overrideVerbs)
	for i, w := range words {
		switch {
		case strongScope[w] && verb:
			return true
		case weakScope[w] && verb:
			return true
		case strongScope[w]:
			for j := max(i-2, 0); j < i; j++ {
				if scopeModifiers[words[j]] {
					return true
				}
			}
		}
	}
	return false
}

func addresses(words, roles []string) bool {
	for _, w := range words {
		if aiAddress[w] {
			return true
		}
	}
	joined := " " + strings.Join(words, " ") + " "
	for _, r := range roles {
		if r != "" && strings.Contains(joined, " "+r+" ") {
			return true
		}
	}
	return false
}

func mentionsAny(words []string, set map[string]bool) bool {
	for _, w := range words {
		if set[w] {
			return true
		}
	}
	return false
}

func mentionsTool(words []string, tools map[string]bool) bool {
	for _, w := range words {
		if tools[w] {
			return true
		}
	}
	return false
}

func hasImperativeAfter(s string) bool {
	for _, sent := range sentenceRe.FindAllString(s, 4) {
		if isImperative(tokenize(sent)) {
			return true
		}
	}
	return false
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func b2f(b bool) float64 { return float64(b2i(b)) }

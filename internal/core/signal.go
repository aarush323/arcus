package core

// SignalID names one kind of detector finding (DETECT §11 catalogue).
type SignalID string

// Family groups signals for risk combination (DECISIONS §3).
type Family string

// Signal families.
const (
	FamilyInjection    Family = "injection"
	FamilyExfiltration Family = "exfiltration"
	FamilyAbuse        Family = "abuse"
	FamilyEscalation   Family = "escalation"
	FamilyIntegrity    Family = "integrity"
	FamilyEvasion      Family = "evasion"
	FamilyAvailability Family = "availability"
	// FamilyPolicy carries informational policy signals: a rule that ran in shadow mode matched, but it never
	// moves the decision (POLICY §4.4).
	FamilyPolicy Family = "policy"
)

// Span locates evidence inside a field without carrying the matched value (DETECT §2).
type Span struct {
	Path  string // JSON path of the leaf, "#key" suffix for an anomalous key
	Start int    // byte offset in the raw leaf
	End   int
}

// Signal is one detector output (DETECT §2). It never contains the matched secret or injected text.
type Signal struct {
	ID       SignalID
	Family   Family
	Score    float32 // calibrated, in [0,1]
	PValue   float32 // conformal p-value for ML signals; 1 otherwise
	Hard     bool    // deterministic fact; a precedence override candidate in DECISIONS §2
	Where    []Span
	Rule     string   // rule or model id with version
	Taxonomy []string // OWASP / ATLAS ids
	Note     string   // explanation template key
	Class    Class    // for exfiltration signals: the class of the data carried (feeds policy flows)
}

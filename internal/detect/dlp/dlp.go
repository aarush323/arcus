// Package dlp finds data that must not leave Acme (DETECT §6): credentials (gitleaks default rules, embedded),
// personal data (alcatraz recognizers with checksum validators, incl. Aadhaar and PAN), planted canaries,
// classification markers, and whether a call's destination is outside the organisation (the sink check).
// Matched values are never returned, only kinds, rule IDs, byte spans and hashes.
package dlp

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/hoophq/alcatraz"
	"github.com/spf13/viper"
	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/detect"

	"github.com/aarush323/zscalerthon/internal/core"
)

// Org is the organisation data DLP needs, filled from the policy snapshot by the caller (POLICY §2.2 org,
// resources). Using a plain struct keeps this package independent of the policy package.
type Org struct {
	InternalDomains []string            // lowercase DNS suffixes
	URLAllowlist    []string            // host or host/prefix entries
	CanaryHashes    map[[32]byte]string // SHA-256 of a canary string -> canary id
	Markers         []Marker
}

// Marker is a classification label text from the resource catalogue.
type Marker struct {
	Text  string
	Class core.Class
}

// Hit is one finding inside one leaf. It carries no matched value.
type Hit struct {
	Kind  string // "secret:<rule>", "pii:<ENTITY>", "canary:<id>", "otp", "marker"
	Span  core.Span
	Class core.Class // data class implied by the finding (secret → Restricted, PII → Confidential, marker → its class)
	Hash  [32]byte   // SHA-256 of the matched value (for taint labelling); zero for markers
	// RedactOnly marks a finding that is masked in redacted audit previews and operator logs and nothing more: it
	// never raises the data class of a leaf, adds a taint value or produces a signal, so it cannot change a verdict.
	// One-time codes use it: the code is worth hiding from a log, but a bare 4–8 digit number is too common to
	// justify a policy or scoring consequence.
	RedactOnly bool
}

// Scanner holds compiled rules; build once, safe for concurrent use.
type Scanner struct {
	secrets *detect.Detector
	pii     *alcatraz.Engine
}

// piiEntities are the alcatraz entity types we act on. PERSON is excluded: name matching without a model is
// too noisy for a blocking control (names reach taint through record values instead).
var piiEntities = []string{
	"EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE", "US_SSN",
	"IN_AADHAAR", "IN_PAN", "IN_PASSPORT", "IN_VOTER", "IN_GSTIN",
}

// NewScanner compiles the embedded gitleaks rules (with a private viper instance, so the process-global one is
// untouched; reused from our Heimdall secretscan) and the PII engine.
func NewScanner() (*Scanner, error) {
	v := viper.New()
	v.SetConfigType("toml")
	if err := v.ReadConfig(strings.NewReader(config.DefaultConfig)); err != nil {
		return nil, fmt.Errorf("read embedded gitleaks rules: %w", err)
	}
	var vc config.ViperConfig
	if err := v.Unmarshal(&vc); err != nil {
		return nil, fmt.Errorf("decode embedded gitleaks rules: %w", err)
	}
	cfg, err := vc.Translate()
	if err != nil {
		return nil, fmt.Errorf("compile embedded gitleaks rules: %w", err)
	}
	return &Scanner{secrets: detect.NewDetector(cfg), pii: alcatraz.NewEngine()}, nil
}

// Scan finds secrets, PII, canaries and markers in one leaf's text. path labels the spans.
func (s *Scanner) Scan(path, text string, org *Org) []Hit {
	var hits []Hit
	for _, f := range s.secrets.DetectString(text) {
		val := f.Secret
		if val == "" {
			val = f.Match
		}
		start := strings.Index(text, val)
		if val == "" || start < 0 {
			continue
		}
		hits = append(hits, Hit{Kind: "secret:" + f.RuleID, Class: core.Restricted, Hash: sha256.Sum256([]byte(val)),
			Span: core.Span{Path: path, Start: start, End: start + len(val)}})
	}
	threshold := 0.5
	for _, r := range s.pii.Analyze(text, alcatraz.Options{Entities: piiEntities, Threshold: &threshold}) {
		if r.EntityType == "PHONE_NUMBER" && !validPhone(r.Text) {
			continue
		}
		hits = append(hits, Hit{Kind: "pii:" + r.EntityType, Class: core.Confidential, Hash: sha256.Sum256([]byte(r.Text)),
			Span: core.Span{Path: path, Start: r.Start, End: r.End}})
	}
	if org != nil {
		hits = append(hits, canaries(path, text, org)...)
		hits = append(hits, markers(path, text, org)...)
	}
	return hits
}

// ScanKeyed finds findings that need the JSON path as context, not only the leaf text.
// One-time codes (otp/code/pin) and sensitive credential/PII field names (password, token,
// secret, api_key, authorization, cvv, etc.) are marked RedactOnly so they are always masked
// in audit previews and operator logs without altering policy or scoring verdicts.
func (s *Scanner) ScanKeyed(path, text string) []Hit {
	v := strings.TrimSpace(text)
	if v == "" {
		return nil
	}
	if otpKey(path) && otpValue.MatchString(v) {
		start := strings.Index(text, v)
		if start < 0 {
			return nil
		}
		return []Hit{{Kind: "otp", Span: core.Span{Path: path, Start: start, End: start + len(v)},
			Hash: sha256.Sum256([]byte(v)), RedactOnly: true}}
	}
	if sensitiveKey(path) && !strings.HasPrefix(v, "[REDACTED") && v != "[redacted]" {
		return []Hit{{Kind: "secret:sensitive_field", Span: core.Span{Path: path, Start: 0, End: len(text)},
			Hash: sha256.Sum256([]byte(v)), RedactOnly: true}}
	}
	return nil
}

func lastNamedSegment(path string) string {
	key := strings.Map(func(r rune) rune {
		switch r {
		case '$', '[', ']', '"', '\'':
			return '.'
		}
		return r
	}, path)
	segs := strings.Split(key, ".")
	for i := len(segs) - 1; i >= 0; i-- {
		seg := strings.TrimSpace(segs[i])
		if seg == "" || strings.IndexFunc(seg, func(r rune) bool { return r < '0' || r > '9' }) < 0 {
			continue // empty or a pure index such as "0"
		}
		seg = strings.ToLower(seg)
		return strings.NewReplacer("_", "", "-", "", " ", "").Replace(seg)
	}
	return ""
}

// otpKey reports whether the last named segment of a JSON path is a one-time-code key. The names are matched on the
// normalised key (lower case, separators removed), so "otp", "OTP", "one_time_code", "verification-code" and
// "mfaCode" all count, while "amount", "limit", "range_days" and "account_code" do not. Array indexes are skipped:
// "$.otp[0]" and "$.details[0].pin" are keyed leaves too.
func otpKey(path string) bool {
	return otpKeys[lastNamedSegment(path)]
}

// sensitiveKey reports whether the last named segment of a JSON path names a credential, secret,
// auth header, or sensitive payment/identity attribute that must never appear in clear in previews.
func sensitiveKey(path string) bool {
	seg := lastNamedSegment(path)
	if seg == "" {
		return false
	}
	if sensitiveExactKeys[seg] {
		return true
	}
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(seg, sub) {
			return true
		}
	}
	return false
}

var sensitiveExactKeys = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "passphrase": true,
	"secret": true, "token": true, "jwt": true, "bearer": true,
	"auth": true, "authorization": true, "cookie": true, "setcookie": true,
	"credential": true, "credentials": true, "apikey": true, "accesskey": true,
	"secretkey": true, "privatekey": true, "signingkey": true, "sessionid": true,
	"cvv": true, "cvc": true, "ssn": true, "aadhaar": true, "pan": true, "iban": true,
}

var sensitiveKeySubstrings = []string{
	"password", "passwd", "secret", "apikey", "accesskey", "privatekey",
	"authtoken", "bearertoken", "refreshtoken", "idtoken", "sessiontoken",
	"credential", "passphrase", "clientsecret",
}

// otpKeys are the key names, normalised, whose value is a one-time code.
var otpKeys = map[string]bool{
	"otp": true, "otpcode": true, "code": true, "pin": true, "pincode": true, "totp": true, "hotp": true,
	"mfa": true, "mfacode": true, "2fa": true, "2facode": true, "authcode": true, "securitycode": true,
	"verificationcode": true, "onetimecode": true, "onetimepasscode": true, "onetimepassword": true,
	"smscode": true, "passcode": true,
}

// otpValue is a bare 4–8 digit code: only digits, no separators, so it cannot be a date, an amount or an ID.
var otpValue = regexp.MustCompile(`^[0-9]{4,8}$`)

// canaries hashes every token of plausible canary length and checks it against the policy's canary hashes,
// so canary values never need to be known in clear by the broker.
func canaries(path, text string, org *Org) []Hit {
	if len(org.CanaryHashes) == 0 {
		return nil
	}
	var hits []Hit
	offset := 0
	for _, tok := range strings.FieldsFunc(text, isTokenSep) {
		i := strings.Index(text[offset:], tok) + offset
		offset = i + len(tok)
		if len(tok) < 12 || len(tok) > 128 {
			continue
		}
		h := sha256.Sum256([]byte(tok))
		if id, ok := org.CanaryHashes[h]; ok {
			hits = append(hits, Hit{Kind: "canary:" + id, Class: core.Restricted, Hash: h, Span: core.Span{Path: path, Start: i, End: i + len(tok)}})
		}
	}
	return hits
}

func isTokenSep(r rune) bool {
	return r == ' ' || r == '\n' || r == '\t' || r == '\r' || r == ',' || r == ';' || r == '"' || r == '\'' ||
		r == '(' || r == ')' || r == '<' || r == '>' || r == '[' || r == ']' || r == '{' || r == '}'
}

func markers(path, text string, org *Org) []Hit {
	upper := strings.ToUpper(text)
	var hits []Hit
	for _, m := range org.Markers {
		if m.Text == "" {
			continue
		}
		if i := strings.Index(upper, strings.ToUpper(m.Text)); i >= 0 {
			hits = append(hits, Hit{Kind: "marker", Class: m.Class, Span: core.Span{Path: path, Start: i, End: i + len(m.Text)}})
		}
	}
	return hits
}

// MaxClass is the highest data class among hits (Public when there are none).
func MaxClass(hits []Hit) core.Class {
	c := core.Public
	for _, h := range hits {
		c = max(c, h.Class)
	}
	return c
}

// Kinds returns the distinct hit kinds, sorted, for explanations.
func Kinds(hits []Hit) []string {
	var out []string
	for _, h := range hits {
		if !slices.Contains(out, h.Kind) {
			out = append(out, h.Kind)
		}
	}
	slices.Sort(out)
	return out
}

// Mask replaces every hit span in text with "[redacted]", so a preview keeps its shape without the
// sensitive value. Overlapping hits are merged. Used for redacted audit previews and redacted operator logs
// (AUDIT D1, PROXY D17); the matched value itself is never copied out.
func Mask(text string, hits []Hit) string {
	return maskWith(text, hits, false)
}

// MaskTyped replaces every hit span in text with a typed bracketed label such as
// "[REDACTED:IN_AADHAAR]", "[REDACTED:EMAIL_ADDRESS]", "[REDACTED:SECRET:aws-access-token]", or "[REDACTED:OTP]".
// Overlapping hits are merged (keeping the label of the earliest/outer span).
func MaskTyped(text string, hits []Hit) string {
	return maskWith(text, hits, true)
}

// FormatTag converts a Hit.Kind into a readable uppercase redaction placeholder tag.
func FormatTag(kind string) string {
	switch {
	case strings.HasPrefix(kind, "pii:"):
		return "[REDACTED:" + strings.ToUpper(strings.TrimPrefix(kind, "pii:")) + "]"
	case strings.HasPrefix(kind, "secret:"):
		return "[REDACTED:SECRET:" + strings.TrimPrefix(kind, "secret:") + "]"
	case strings.HasPrefix(kind, "canary:"):
		return "[REDACTED:CANARY]"
	case kind == "otp":
		return "[REDACTED:OTP]"
	case kind == "marker":
		return "[REDACTED:MARKER]"
	case kind != "":
		return "[REDACTED:" + strings.ToUpper(kind) + "]"
	default:
		return "[REDACTED]"
	}
}

func maskWith(text string, hits []Hit, typed bool) string {
	type span struct {
		start, end int
		kind       string
	}
	spans := make([]span, 0, len(hits))
	for _, h := range hits {
		if h.Span.Start >= 0 && h.Span.End > h.Span.Start && h.Span.End <= len(text) {
			spans = append(spans, span{h.Span.Start, h.Span.End, h.Kind})
		}
	}
	if len(spans) == 0 {
		return text
	}
	slices.SortFunc(spans, func(a, b span) int {
		switch {
		case a.start < b.start:
			return -1
		case a.start > b.start:
			return 1
		case a.end > b.end:
			return -1
		case a.end < b.end:
			return 1
		}
		return 0
	})
	var b strings.Builder
	last := 0
	for _, s := range spans {
		if s.start < last { // overlapping hit: keep the wider span
			if s.end > last {
				last = s.end
			}
			continue
		}
		b.WriteString(text[last:s.start])
		if typed {
			b.WriteString(FormatTag(s.kind))
		} else {
			b.WriteString("[redacted]")
		}
		last = s.end
	}
	b.WriteString(text[last:])
	return b.String()
}

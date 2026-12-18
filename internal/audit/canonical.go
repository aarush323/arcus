package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"
)

const maxJSONDepth = 64

// ErrChainBroken is returned by VerifyChain on the first record that fails verification.
var ErrChainBroken = errors.New("hash chain broken")

// CheckStrictJSON validates that raw is a single strict-integer UTF-8 JSON object (AUDIT D2):
//   - valid UTF-8 and no lone or reversed UTF-16 surrogate escapes (\uD800..\uDFFF);
//   - no duplicate object keys;
//   - all object keys match [A-Za-z0-9_]+;
//   - all numbers are base-10 integers without leading zeros, fractions, or exponents;
//   - nesting depth <= 64 and no trailing tokens after the root object.
//
// It streams tokens through encoding/json/jsontext (duplicate names rejected by the decoder itself) with byte-level
// key and number checks: one pass, no per-token allocation for names and numbers.
func CheckStrictJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("is not valid UTF-8")
	}
	if err := checkStringEscapes(raw); err != nil {
		return err
	}
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.ReadToken()
	if err != nil {
		return fmt.Errorf("is not JSON: %w", err)
	}
	if tok.Kind() != '{' {
		return errors.New("must be a JSON object")
	}
	for dec.StackDepth() > 0 {
		if dec.StackDepth() > maxJSONDepth {
			return fmt.Errorf("JSON nesting depth exceeds %d", maxJSONDepth)
		}
		tok, err := dec.ReadToken()
		if err != nil {
			return fmt.Errorf("is not JSON: %w", err)
		}
		switch tok.Kind() {
		case '"':
			if kind, n := dec.StackIndex(dec.StackDepth()); kind == '{' && n%2 == 1 && !validKey(tok.String()) {
				return fmt.Errorf("key %q must match [A-Za-z0-9_]+", tok.String())
			}
		case '0':
			if !strictInt(tok.String()) {
				return fmt.Errorf("number %s must be an integer written without a leading zero", tok.String())
			}
		}
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return errors.New("has data after the object")
	}
	return nil
}

func validKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// strictInt matches 0|-?[1-9][0-9]*.
func strictInt(n string) bool {
	if n == "0" {
		return true
	}
	if n != "" && n[0] == '-' {
		n = n[1:]
	}
	if n == "" || n[0] < '1' || n[0] > '9' {
		return false
	}
	for i := 1; i < len(n); i++ {
		if n[i] < '0' || n[i] > '9' {
			return false
		}
	}
	return true
}

// checkStringEscapes scans JSON string literals in raw and rejects lone or reversed
// UTF-16 surrogate pairs (closing the gowebpki/jcs#5 vector at parse time).
func checkStringEscapes(raw []byte) error {
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= len(raw) {
			return errors.New("unterminated escape sequence")
		}
		next := raw[i+1]
		if next != 'u' {
			i++
			continue
		}
		if i+6 > len(raw) {
			return errors.New("truncated \\u escape")
		}
		u1, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
		if err != nil {
			return fmt.Errorf("invalid \\u escape %q", raw[i:i+6])
		}
		code := uint16(u1)
		switch {
		case code >= 0xDC00 && code <= 0xDFFF:
			// Low surrogate without a preceding high surrogate (also catches reversed pairs).
			return fmt.Errorf("lone or reversed low surrogate \\u%04X", code)
		case code >= 0xD800 && code <= 0xDBFF:
			// High surrogate must be immediately followed by \uDC00..\uDFFF.
			if i+12 > len(raw) || raw[i+6] != '\\' || raw[i+7] != 'u' {
				return fmt.Errorf("lone high surrogate \\u%04X", code)
			}
			u2, err := strconv.ParseUint(string(raw[i+8:i+12]), 16, 16)
			if err != nil {
				return fmt.Errorf("invalid trailing \\u escape %q", raw[i+6:i+12])
			}
			low := uint16(u2)
			if low < 0xDC00 || low > 0xDFFF {
				return fmt.Errorf("high surrogate \\u%04X followed by non-low surrogate \\u%04X", code, low)
			}
			i += 11
		default:
			i += 5
		}
	}
	return nil
}

// recordWithoutHash mirrors Record without the Hash field so Canonical omits "hash".
type recordWithoutHash struct {
	SchemaVersion     int               `json:"schema_version"`
	Seq               int64             `json:"seq"`
	ID                string            `json:"id"`
	DecisionID        string            `json:"decision_id"`
	EventType         string            `json:"event_type"`
	TS                string            `json:"ts"`
	TimeMS            int64             `json:"time_ms"`
	Kind              string            `json:"kind"`
	BrokerID          string            `json:"broker_id"`
	TraceID           string            `json:"trace_id"`
	SpanID            string            `json:"span_id"`
	PrevHash          *Hash             `json:"prev_hash"`
	Principal         PrincipalRef      `json:"principal"`
	MCPMethod         string            `json:"mcp_method"`
	Tool              *ToolRef          `json:"tool"`
	Policy            PolicyRef         `json:"policy"`
	Decision          string            `json:"decision"`
	Outcome           string            `json:"outcome"`
	UpstreamIsError   bool              `json:"upstream_is_error"`
	ResponseAction    string            `json:"response_action"`
	RiskMilli         int               `json:"risk_milli"`
	TrustBeforeMilli  int               `json:"trust_before_milli"`
	TrustMilli        int               `json:"trust_milli"`
	ArtefactDigests   map[string]string `json:"artefact_digests"`
	PolicyReload      *PolicyReloadRef  `json:"policy_reload"`
	Signals           []SignalRef       `json:"signals"`
	Explanation       ExplanationRef    `json:"explanation"`
	StepUp            *StepUpRef        `json:"step_up"`
	ResultSHA256      string            `json:"result_sha256"`
	ResultRedacted    map[string]string `json:"result_redacted,omitempty"`
	QuarantineSHA256  string            `json:"quarantine_sha256"`
	TaintLabels       []string          `json:"taint_labels"`
	LatencyUS         int64             `json:"latency_us"`
	StageUS           StageTiming       `json:"stage_us"`
	FailModeTriggered string            `json:"fail_mode_triggered"`
	Rotate            *RotateRef        `json:"rotate"`
	OCSF              OCSFView          `json:"ocsf"`
}

func toRecordWithoutHash(r Record) recordWithoutHash {
	if r.Policy.MatchedRules == nil {
		r.Policy.MatchedRules = []string{}
	}
	if r.ArtefactDigests == nil {
		r.ArtefactDigests = map[string]string{}
	}
	if r.Signals == nil {
		r.Signals = []SignalRef{}
	}
	if r.TaintLabels == nil {
		r.TaintLabels = []string{}
	}
	if r.Tool != nil && r.Tool.ArgsShape == nil {
		r.Tool.ArgsShape = map[string]string{}
	}
	if r.PolicyReload != nil && r.PolicyReload.PrivilegeDiff == nil {
		r.PolicyReload.PrivilegeDiff = []string{}
	}
	if r.OCSF.Authorizations == nil {
		r.OCSF.Authorizations = []OCSFAuthorization{}
	}
	if r.OCSF.Attacks == nil {
		r.OCSF.Attacks = []OCSFAttack{}
	}
	return recordWithoutHash{
		SchemaVersion:     r.SchemaVersion,
		Seq:               r.Seq,
		ID:                r.ID,
		DecisionID:        r.DecisionID,
		EventType:         r.EventType,
		TS:                r.TS,
		TimeMS:            r.TimeMS,
		Kind:              r.Kind,
		BrokerID:          r.BrokerID,
		TraceID:           r.TraceID,
		SpanID:            r.SpanID,
		PrevHash:          r.PrevHash,
		Principal:         r.Principal,
		MCPMethod:         r.MCPMethod,
		Tool:              r.Tool,
		Policy:            r.Policy,
		Decision:          r.Decision,
		Outcome:           r.Outcome,
		UpstreamIsError:   r.UpstreamIsError,
		ResponseAction:    r.ResponseAction,
		RiskMilli:         r.RiskMilli,
		TrustBeforeMilli:  r.TrustBeforeMilli,
		TrustMilli:        r.TrustMilli,
		ArtefactDigests:   r.ArtefactDigests,
		PolicyReload:      r.PolicyReload,
		Signals:           r.Signals,
		Explanation:       r.Explanation,
		StepUp:            r.StepUp,
		ResultSHA256:      r.ResultSHA256,
		ResultRedacted:    r.ResultRedacted,
		QuarantineSHA256:  r.QuarantineSHA256,
		TaintLabels:       r.TaintLabels,
		LatencyUS:         r.LatencyUS,
		StageUS:           r.StageUS,
		FailModeTriggered: r.FailModeTriggered,
		Rotate:            r.Rotate,
		OCSF:              r.OCSF,
	}
}

// canonicalize applies RFC 8785 JCS to strict-checked JSON with the standard library (jsontext.Value.Canonicalize).
// For strict-integer records it is byte-identical to gowebpki/jcs, checked by a differential test.
func canonicalize(raw []byte) ([]byte, error) {
	v := jsontext.Value(bytes.Clone(raw))
	if err := v.Canonicalize(); err != nil {
		return nil, err
	}
	return v, nil
}

// Canonical returns the RFC 8785 JCS canonical bytes of r (without "hash") after
// strict UTF-8 and strict-JSON validation (AUDIT D2).
func Canonical(r Record) ([]byte, error) {
	if err := validateRecordUTF8(r); err != nil {
		return nil, err
	}
	raw, err := encodeNoEscape(toRecordWithoutHash(r))
	if err != nil {
		return nil, fmt.Errorf("marshal record: %w", err)
	}
	if err := CheckStrictJSON(raw); err != nil {
		return nil, fmt.Errorf("strict JSON check: %w", err)
	}
	canon, err := canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("jcs transform: %w", err)
	}
	return canon, nil
}

// CanonicalWithAdapter builds the canonical bytes for r, optionally augmenting the
// top-level JSON object via adapter before strict validation and JCS canonicalization.
func CanonicalWithAdapter(r Record, adapter SandboxAdapter) ([]byte, error) {
	if adapter == nil {
		return Canonical(r)
	}
	if _, ok := adapter.(NoopAdapter); ok {
		return Canonical(r)
	}
	if err := validateRecordUTF8(r); err != nil {
		return nil, err
	}
	raw, err := encodeNoEscape(toRecordWithoutHash(r))
	if err != nil {
		return nil, fmt.Errorf("marshal record: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var base map[string]any
	if err := dec.Decode(&base); err != nil {
		return nil, fmt.Errorf("decode base object: %w", err)
	}
	if err := adapter.Augment(base, r); err != nil {
		return nil, fmt.Errorf("sandbox augment: %w", err)
	}
	delete(base, "hash")
	augmented, err := encodeNoEscape(base)
	if err != nil {
		return nil, fmt.Errorf("marshal augmented record: %w", err)
	}
	if err := CheckStrictJSON(augmented); err != nil {
		return nil, fmt.Errorf("strict JSON check: %w", err)
	}
	canon, err := canonicalize(augmented)
	if err != nil {
		return nil, fmt.Errorf("jcs transform: %w", err)
	}
	return canon, nil
}

// CanonicalRaw validates a raw JSONL record line strictly, removes the top-level "hash"
// field, and returns the RFC 8785 JCS canonical bytes. Reordering keys or adding
// whitespace in the input produces identical canonical output.
func CanonicalRaw(raw []byte) ([]byte, error) {
	if err := CheckStrictJSON(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("decode object: %w", err)
	}
	delete(obj, "hash")
	stripped, err := encodeNoEscape(obj)
	if err != nil {
		return nil, fmt.Errorf("encode object without hash: %w", err)
	}
	canon, err := canonicalize(stripped)
	if err != nil {
		return nil, fmt.Errorf("jcs transform: %w", err)
	}
	return canon, nil
}

// ChainCanonical computes SHA-256(prev_32B || canon) (AUDIT D3).
func ChainCanonical(prev Hash, canon []byte) Hash {
	h := sha256.New()
	h.Write(prev[:])
	h.Write(canon)
	var out Hash
	copy(out[:], h.Sum(nil))
	return out
}

// Chain returns SHA-256(prev_32B || Canonical(r)) (AUDIT D3).
func Chain(prev Hash, r Record) (Hash, error) {
	canon, err := Canonical(r)
	if err != nil {
		return Hash{}, err
	}
	return ChainCanonical(prev, canon), nil
}

// VerifyChain checks a slice of records in sequence order (genesis seq=1 with prev_hash=null).
func VerifyChain(records []Record) error {
	var prev Hash
	for i, r := range records {
		want := int64(i + 1)
		if err := checkLink(i, r, want, prev); err != nil {
			return fmt.Errorf("%w: seq %d: %w", ErrChainBroken, want, err)
		}
		h, err := Chain(prev, r)
		if err != nil {
			return fmt.Errorf("%w: seq %d: canonical form: %w", ErrChainBroken, want, err)
		}
		if r.Hash != h {
			return fmt.Errorf("%w: seq %d: hash %s does not match expected %s", ErrChainBroken, want, r.Hash, h)
		}
		prev = r.Hash
	}
	return nil
}

func checkLink(i int, r Record, want int64, prev Hash) error {
	if r.Seq != want {
		return fmt.Errorf("found seq %d at position %d", r.Seq, i+1)
	}
	if i == 0 {
		if r.PrevHash != nil {
			return errors.New("genesis record has a previous hash")
		}
		return nil
	}
	if r.PrevHash == nil {
		return errors.New("previous hash is missing")
	}
	if *r.PrevHash != prev {
		return fmt.Errorf("previous hash %s is not the hash of seq %d", *r.PrevHash, want-1)
	}
	return nil
}

// encodeNoEscape encodes v as compact JSON without HTML escaping and without trailing newline.
func encodeNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

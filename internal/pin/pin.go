// Package pin defines what a pinned upstream object is worth: the canonical hash of a tool definition, the texts
// inside a definition that an agent (and so an attacker) can see, and the icon rules of PROXY D10.
//
// Pure: no I/O. The broker and `zt-policy pin` both call this package, so an operator computes exactly the hash the
// broker pins and a signed `pins:` entry matches (THREAT_MODEL TM-08, TM-25).
package pin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"
)

// Bounds on what one definition may contribute. A definition larger than this is already refused by the frame cap
// and the schema bounds; these caps keep a hostile definition from turning the scan into a flood.
const (
	maxTexts     = 512
	maxTextBytes = 8 << 10
	maxNodes     = 4096
	maxIcons     = 8
)

// Hash returns the canonical SHA-256 of one tool definition: the same value the broker pins, the value a signed
// policy `pins:` entry or `tools.<name>.pin_sha256` names, and what `zt-policy pin` prints. Key order and
// whitespace do not matter; a changed description, title, schema or icon does.
func Hash(def []byte) (string, error) {
	var v any
	if err := json.Unmarshal(def, &v); err != nil {
		return "", fmt.Errorf("decode tool definition: %w", err)
	}
	canon, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return "", fmt.Errorf("canonicalise tool definition: %w", err)
	}
	return sha256Hex(canon), nil
}

// InstructionsHash is the pin of a server's `instructions` text. The domain prefix keeps it disjoint from any tool
// definition hash (THREAT_MODEL TM-09).
func InstructionsHash(text string) string {
	return sha256Hex([]byte("server.instructions\x00" + text))
}

// MustHash is Hash for callers that already hold a strictly decoded definition (the broker's frame codec rejects
// anything that would fail to parse) and prefer a sentinel to an error path.
func MustHash(def []byte) string {
	h, err := Hash(def)
	if err != nil {
		return ""
	}
	return h
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// DefinitionTexts returns every text inside a tool definition that reaches the model: the description, the title,
// `annotations.title`, and every description, title, `$comment`, property name, string enum value and `const` found
// by walking `inputSchema` and `outputSchema` (properties, definitions, items, and the composition keywords). The
// order is deterministic so a test can pin it (THREAT_MODEL TM-08).
func DefinitionTexts(def []byte) []string {
	texts, _ := DefinitionTextsChecked(def)
	return texts
}

// DefinitionTextsChecked returns the extracted definition texts plus truncated=true whenever any extraction
// bound (maxTexts, maxTextBytes, maxNodes, depth) was hit so callers can fail closed on partial inspection.
func DefinitionTextsChecked(def []byte) ([]string, bool) {
	var doc map[string]any
	if json.Unmarshal(def, &doc) != nil {
		return nil, false
	}
	c := &collector{}
	c.str(doc["description"])
	c.str(doc["title"])
	if ann, ok := doc["annotations"].(map[string]any); ok {
		c.str(ann["title"])
	}
	for _, key := range []string{"inputSchema", "outputSchema"} {
		if s, ok := doc[key].(map[string]any); ok {
			c.schema(s, 0)
		}
	}
	return c.out, c.truncated
}

type collector struct {
	out       []string
	bytes     int
	nodes     int
	truncated bool
}

// stop reports whether the caps have been reached; a definition past them marks truncated=true.
func (c *collector) stop(depth int) bool {
	c.nodes++
	if depth > 64 || len(c.out) >= maxTexts || c.bytes >= maxTextBytes || c.nodes > maxNodes {
		c.truncated = true
		return true
	}
	return false
}

func (c *collector) str(v any) {
	s, ok := v.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return
	}
	if len(c.out) >= maxTexts || c.bytes+len(s) > maxTextBytes {
		c.truncated = true
		return
	}
	c.bytes += len(s)
	c.out = append(c.out, s)
}

var (
	schemaMaps    = []string{"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}
	schemaObjects = []string{"items", "additionalProperties", "not", "if", "then", "else", "contains", "propertyNames",
		"unevaluatedProperties", "unevaluatedItems", "additionalItems"}
	schemaArrays = []string{"allOf", "anyOf", "oneOf", "prefixItems"}
)

func (c *collector) schema(s map[string]any, depth int) {
	if c.stop(depth) {
		return
	}
	c.str(s["description"])
	c.str(s["title"])
	c.str(s["$comment"])
	// Property names are text the model sees in the schema; a hostile one is a directive ("ignore previous...").
	for _, key := range schemaMaps {
		m, ok := s[key].(map[string]any)
		if !ok {
			continue
		}
		names := make([]string, 0, len(m))
		for name := range m {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			c.str(name)
			if sub, ok := m[name].(map[string]any); ok {
				c.schema(sub, depth+1)
			}
		}
	}
	for _, key := range schemaObjects {
		if sub, ok := s[key].(map[string]any); ok {
			c.schema(sub, depth+1)
		}
	}
	for _, key := range schemaArrays {
		arr, ok := s[key].([]any)
		if !ok {
			continue
		}
		for _, it := range arr {
			if sub, ok := it.(map[string]any); ok {
				c.schema(sub, depth+1)
			}
		}
	}
	if arr, ok := s["enum"].([]any); ok {
		for _, it := range arr {
			c.str(it)
		}
	}
	c.str(s["const"])
}

// IconViolations applies the icon rule of PROXY D10: every `icons[].src` must be an `https:` URL or a base64
// `data:image/...` URI whose subtype is not SVG or XML. A definition with any violation is not published to agents
// (an SVG or HTML data URI is a document, not an image, and carries script and text into the client). Reasons name
// the index only, never the src value, so nothing attacker-controlled reaches the audit log.
func IconViolations(def []byte) []string {
	var doc map[string]any
	if json.Unmarshal(def, &doc) != nil {
		return []string{"definition is not readable"}
	}
	raw, ok := doc["icons"]
	if !ok {
		return nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return []string{"icons is not an array"}
	}
	if len(arr) > maxIcons {
		return []string{fmt.Sprintf("%d icons (max %d)", len(arr), maxIcons)}
	}
	var out []string
	for i, it := range arr {
		m, ok := it.(map[string]any)
		if !ok {
			out = append(out, fmt.Sprintf("icons[%d] is not an object", i))
			continue
		}
		src, _ := m["src"].(string)
		if !IconOK(src) {
			out = append(out, fmt.Sprintf("icons[%d].src is not an https: URL or a base64 non-SVG data: image", i))
		}
	}
	return out
}

// IconOK reports whether one icon src is acceptable by the PROXY D10 rule.
func IconOK(src string) bool {
	if src == "" || strings.TrimSpace(src) != src || strings.ContainsFunc(src, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) {
		return false
	}
	lower := strings.ToLower(src)
	if rest, ok := strings.CutPrefix(lower, "https://"); ok {
		return rest != "" && !strings.HasPrefix(rest, "/")
	}
	rest, ok := strings.CutPrefix(lower, "data:image/")
	if !ok {
		return false
	}
	sub, tail, ok := strings.Cut(rest, ";")
	if !ok || sub == "" || !strings.HasPrefix(tail, "base64,") || tail == "base64," {
		return false
	}
	// SVG is a document: it carries markup, script and text, so it is never an accepted icon.
	return !strings.Contains(sub, "svg") && !strings.Contains(sub, "+xml") && !slices.Contains([]string{"xml", "html"}, sub)
}

// JSONValue re-exports the raw value type callers hold, so a definition can be hashed without a conversion.
func JSONValue(b []byte) jsontext.Value { return jsontext.Value(b) }

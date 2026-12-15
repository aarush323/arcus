// Package fields flattens JSON arguments and results into scannable leaves (DETECT §3): every string leaf
// with its JSON path and channel; numbers and booleans kept for DLP and taint but not sent to ML; ordinary
// object keys skipped, anomalous keys turned into leaves of their own. Pure: no I/O.
package fields

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/aarush323/zscalerthon/internal/core"
)

// Caps from DETECT §3.
const (
	MaxLeaves     = 2000
	MaxTotalBytes = 1 << 20
	MaxNormalKey  = 64
)

// Leaf is one scannable value.
type Leaf struct {
	Path    string       // JSON path, e.g. $.content[2].text; "#key" suffix for an anomalous key
	Channel core.Channel // arg for requests, the tool's source type for results
	Text    string       // string value (or the key itself for an anomalous key)
	Kind    LeafKind
}

// LeafKind says what a leaf holds.
type LeafKind uint8

// Leaf kinds.
const (
	String LeafKind = iota
	Number
	Bool
	AnomalousKey
	Binary // an encoded blob kept for DLP and hashing but not scanned as text (its decoded text is its own leaf)
)

// Free reports whether the leaf is free text worth sending to ML detectors.
func (l Leaf) Free() bool { return l.Kind == String || l.Kind == AnomalousKey }

// Result of an extraction.
type Result struct {
	Leaves    []Leaf
	Truncated bool // caps were hit; the rest gets T0 only and a scan_truncated signal (DETECT §3)
}

// Options control extraction.
type Options struct {
	Channel core.Channel
	// DeclaredKeys, when non-nil, is the set of property names declared in the pinned schema; a key outside it
	// is anomalous. Nil means "no schema": only the shape rules decide.
	DeclaredKeys map[string]bool
}

// Extract flattens v. Invalid JSON returns an error (callers pass already-strict values).
func Extract(v jsontext.Value, opt Options) (Result, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(v))
	w := walker{dec: dec, opt: opt}
	err := w.value("$")
	if errors.Is(err, errCap) {
		w.res.Truncated = true
		err = nil
	}
	return w.res, err
}

var errCap = errors.New("cap reached")

type walker struct {
	dec      *jsontext.Decoder
	opt      Options
	res      Result
	bytes    int
	inNested bool
}

func (w *walker) add(l Leaf) error {
	if len(w.res.Leaves) >= MaxLeaves || w.bytes+len(l.Text) > MaxTotalBytes {
		return errCap
	}
	w.bytes += len(l.Text)
	l.Channel = w.opt.Channel
	w.res.Leaves = append(w.res.Leaves, l)
	return nil
}

func (w *walker) value(path string) error {
	tok, err := w.dec.ReadToken()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	switch tok.Kind() {
	case '{':
		return w.object(path)
	case '[':
		for i := 0; w.dec.PeekKind() != ']'; i++ {
			if err := w.value(path + "[" + strconv.Itoa(i) + "]"); err != nil {
				return err
			}
		}
		_, err := w.dec.ReadToken()
		return err
	case '"':
		s := tok.String()
		if err := w.add(Leaf{Path: path, Text: s, Kind: String}); err != nil {
			return err
		}
		return w.nested(path, s)
	case '0':
		return w.add(Leaf{Path: path, Text: tok.String(), Kind: Number})
	case 't', 'f':
		return w.add(Leaf{Path: path, Text: tok.String(), Kind: Bool})
	}
	return nil // null
}

func (w *walker) object(path string) error {
	for w.dec.PeekKind() != '}' {
		tok, err := w.dec.ReadToken()
		if err != nil {
			return err
		}
		key := tok.String()
		child := path + "." + key
		if !isPlainKey(key) {
			child = path + "[" + strconv.Quote(key) + "]"
		}
		if Anomalous(key, w.opt.DeclaredKeys) {
			if err := w.add(Leaf{Path: child + "#key", Text: key, Kind: AnomalousKey}); err != nil {
				return err
			}
		}
		if key == "blob" && w.dec.PeekKind() == '"' {
			if err := w.blob(child); err != nil {
				return err
			}
			continue
		}
		if err := w.value(child); err != nil {
			return err
		}
	}
	_, err := w.dec.ReadToken()
	return err
}

// BlobMarker suffixes the path of the text decoded from a base64 resource blob (THREAT_MODEL TM-04).
const BlobMarker = "#blob"

// maxBlobBytes bounds the decoded size of one blob that is scanned as text.
const maxBlobBytes = 256 << 10

// blob reads a base64 resource.blob. Text inside it (an instruction hidden in a "binary" document, a JSON or SVG
// payload) becomes a leaf of its own at path+BlobMarker so every detector sees it; real binary content, recognised
// by its magic bytes or by not being UTF-8 text, is kept only as a Binary leaf. A "blob" that is not valid base64 is
// plain text the server put in the wrong field, so it is kept as a String leaf and scanned like any other value.
func (w *walker) blob(path string) error {
	tok, err := w.dec.ReadToken()
	if err != nil {
		return err
	}
	raw := tok.String()
	if len(raw) > maxBlobBytes*4/3+4 {
		prefix, ok := decodeBase64Prefix(strings.TrimSpace(raw), 64)
		if !ok || !hasKnownBinaryMagic(prefix) {
			w.res.Truncated = true
		}
		return w.add(Leaf{Path: path, Text: "", Kind: Binary})
	}
	dec, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if derr != nil {
		dec, derr = base64.RawStdEncoding.DecodeString(strings.TrimSpace(raw))
	}
	if derr != nil {
		// Not base64 at all: the value is plain text in a field that promised binary. Dropping it would hide
		// whatever it holds, including an injected instruction, so it is emitted as a string leaf and scanned.
		return w.add(Leaf{Path: path, Text: raw, Kind: String})
	}
	if err := w.add(Leaf{Path: path, Text: "", Kind: Binary}); err != nil {
		return err
	}
	if !TextLike(dec) {
		return nil
	}
	return w.add(Leaf{Path: path + BlobMarker, Text: string(dec), Kind: String})
}

var knownBinaryMagics = [][]byte{
	{0x89, 'P', 'N', 'G'},
	{0xFF, 0xD8, 0xFF},
	[]byte("GIF8"),
	[]byte("%PDF"),
	[]byte("PK\x03\x04"),
	{0x1F, 0x8B},
	[]byte("RIFF"),
}

func hasKnownBinaryMagic(b []byte) bool {
	for _, magic := range knownBinaryMagics {
		if bytes.HasPrefix(b, magic) {
			return true
		}
	}
	return false
}

// decodeBase64Prefix decodes up to maxDecoded bytes from the start of a base64 string, ignoring CR/LF line breaks.
func decodeBase64Prefix(raw string, maxDecoded int) ([]byte, bool) {
	need := ((maxDecoded + 2) / 3) * 4
	buf := make([]byte, 0, need)
	for i := 0; i < len(raw) && len(buf) < need; i++ {
		c := raw[i]
		if c == '\r' || c == '\n' {
			continue
		}
		buf = append(buf, c)
	}
	n := (len(buf) / 4) * 4
	if n == 0 {
		return nil, false
	}
	dec := make([]byte, base64.StdEncoding.DecodedLen(n))
	written, err := base64.StdEncoding.Decode(dec, buf[:n])
	if err != nil {
		return nil, false
	}
	if written > maxDecoded {
		written = maxDecoded
	}
	return dec[:written], true
}

// TextLike reports whether decoded bytes are text rather than a binary format: no known binary magic number,
// valid UTF-8, and almost entirely printable.
func TextLike(b []byte) bool {
	if hasKnownBinaryMagic(b) {
		return false
	}
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	bad := 0
	for _, r := range string(b) {
		if r < 0x20 && r != '\n' && r != '\r' && r != '\t' {
			bad++
		}
	}
	return bad*20 < len(b)
}

// NestedMarker separates a string leaf's path from the paths inside JSON embedded in that string.
const NestedMarker = "#json"

// nested extracts the leaves of JSON embedded in a string value (MCP servers often return a JSON document inside a
// text content item), so escaped line breaks don't hide sentence structure. One level deep.
func (w *walker) nested(path, s string) error {
	if w.inNested || !looksJSON(s) {
		return nil
	}
	v := jsontext.Value(s)
	if !v.IsValid() {
		return nil
	}
	sub := walker{dec: jsontext.NewDecoder(bytes.NewReader(v)), opt: w.opt, res: w.res, bytes: w.bytes, inNested: true}
	err := sub.value(path + NestedMarker + "$")
	w.res, w.bytes = sub.res, sub.bytes
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func looksJSON(s string) bool {
	t := strings.TrimSpace(s)
	return len(t) >= 2 && ((t[0] == '{' && t[len(t)-1] == '}') || (t[0] == '[' && t[len(t)-1] == ']'))
}

// OuterPath maps a nested leaf path (embedded JSON or decoded blob) back to the string leaf that contains it.
func OuterPath(path string) string {
	cut := len(path)
	for _, m := range []string{NestedMarker, BlobMarker} {
		if i := strings.Index(path, m); i >= 0 && i < cut {
			cut = i
		}
	}
	return path[:cut]
}

// Anomalous reports whether an object key should be scanned as content (DETECT §3): whitespace, longer than
// 64 bytes, non-ASCII or invisible characters, or not declared in the schema when one is known.
func Anomalous(key string, declared map[string]bool) bool {
	if len(key) > MaxNormalKey || key == "" {
		return true
	}
	for _, r := range key {
		if r > unicode.MaxASCII || unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	if declared != nil && !declared[key] && !strings.HasPrefix(key, "_") {
		return true
	}
	return false
}

func isPlainKey(k string) bool {
	if k == "" {
		return false
	}
	for _, r := range k {
		if !(r == '_' || r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r)) || r > unicode.MaxASCII {
			return false
		}
	}
	return true
}

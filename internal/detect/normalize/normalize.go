// Package normalize builds the scanning views of a text leaf (DETECT §4): the raw text, a normalised view
// (NFKC, invisible characters removed, whitespace collapsed), a confusables skeleton for comparisons, and
// recursively decoded views of base64, hex, percent, HTML-entity, \u-escape and ROT13 encodings.
// Forwarded content is never changed; views exist only for scanning. Pure: no I/O, no clock.
package normalize

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/eskriett/confusables"
	"golang.org/x/text/unicode/norm"
)

// Limits from DETECT §4.
const (
	MaxDecodeDepth   = 3
	MaxDecodedBytes  = 64 << 10 // per leaf, all decoded views together
	MinPrintableFrac = 0.8
	MinEncodedRun    = 16 // shortest base64/hex run worth decoding
)

// Encoding names a decoder that produced a view.
type Encoding string

// Encodings recognised by Decode.
const (
	Base64      Encoding = "base64"
	Hex         Encoding = "hex"
	Percent     Encoding = "percent"
	HTML        Encoding = "html"
	Escape      Encoding = "unicode_escape"
	ROT13       Encoding = "rot13"
	UnicodeTags Encoding = "unicode_tags"
)

// Decoded is one decoded view: the chain of encodings that produced it and its normalised text.
type Decoded struct {
	Chain []Encoding
	Text  string
}

// Views are the scanning views of one leaf.
type Views struct {
	Raw          string
	Norm         string
	Skeleton     string
	Markup       string // HTML/CSS-stripped view when markup is present (TM-03 P1); empty for plain text
	Deobfuscated string // TokenBreak-collapsed view when single-letter splitting is present; empty otherwise
	Decoded      []Decoded
	// Evasion evidence (DETECT §4): counts the evasion detectors turn into signals.
	InvisibleChars int  // format (Cf) characters, tag characters, variation selectors, and invisible fillers removed
	ANSISequences  int  // ANSI/CSI/OSC terminal escape sequences stripped (Trail of Bits mcp-context-protector)
	MixedScript    bool // a word or sentence mixes Latin with confusable Cyrillic/Greek characters
	HiddenMarkup   bool // HTML comments or hidden CSS (display:none, opacity:0, font-size:0, etc.) present
}

// Build computes all views of s.
func Build(s string) Views {
	v := Views{Raw: s}
	ascii := isASCII(s)
	// Decode Unicode Tag ASCII smuggling (U+E0020..U+E007E) before Normalize strips tag chars, so hidden
	// instructions and attacker destinations still reach structural, DLP, and ML detectors.
	var smuggled string
	if !ascii {
		smuggled = decodeUnicodeTags(s)
	}
	cleaned, ansi := s, 0
	if strings.IndexByte(s, 0x1b) >= 0 {
		cleaned, ansi = stripANSI(s)
	}
	v.ANSISequences = ansi
	if ascii {
		v.Norm = collapseSpaces(cleaned)
	} else {
		v.Norm, v.InvisibleChars = Normalize(cleaned)
	}
	v.Skeleton = Skeleton(v.Norm)
	if !ascii {
		v.MixedScript = hasMixedScriptWord(v.Norm)
	}
	v.Markup, v.HiddenMarkup = StripMarkup(v.Norm)
	base := v.Norm
	if v.Markup != "" {
		base = v.Markup
	}
	if d, ok := DeobfuscateTokenBreak(base); ok {
		v.Deobfuscated = d
	}
	v.Decoded = Decode(v.Norm)
	if smuggled != "" {
		n, _ := Normalize(smuggled)
		if n != "" {
			v.Decoded = append(v.Decoded, Decoded{Chain: []Encoding{UnicodeTags}, Text: n})
		}
	}
	return v
}

// isASCII reports whether every byte in s is 7-bit ASCII (< 0x80).
// Pure ASCII is invariant under NFKC and contains no invisible Cf/tag/filler or Cyrillic/Greek runes.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// Normalize applies NFKC, removes format characters (zero-width, bidi controls) and tag characters
// iteratively, and collapses whitespace. It returns the text and how many invisible characters it removed.
func Normalize(s string) (string, int) {
	if isASCII(s) {
		return collapseSpaces(s), 0
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	removed := 0
	for range 3 { // NFKC can expose new format characters; repeat until stable
		n := norm.NFKC.String(s)
		var b strings.Builder
		b.Grow(len(n))
		changed := 0
		for _, r := range n {
			if isInvisible(r) {
				changed++
				continue
			}
			b.WriteRune(r)
		}
		s = b.String()
		removed += changed
		if changed == 0 {
			break
		}
	}
	return collapseSpaces(s), removed
}

// collapseSpaces collapses runs of horizontal whitespace to one space and trims each line, but keeps line breaks:
// sentence and line structure matter to the detectors (a directive on its own line is still a sentence).
func collapseSpaces(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	out := lines[:0]
	for _, l := range lines {
		if f := strings.Join(strings.Fields(l), " "); f != "" {
			out = append(out, f)
		}
	}
	return strings.Join(out, "\n")
}

func isInvisible(r rune) bool {
	if unicode.Is(unicode.Cf, r) || (r >= 0xE0000 && r <= 0xE007F) {
		return true
	}
	// Variation Selectors (Mn), Combining Grapheme Joiner (U+034F), Hangul Fillers, and Braille Blank are
	// non-Cf invisible characters used to split tokens without changing visual rendering.
	switch {
	case r == 0x034F, r == 0x115F, r == 0x1160, r == 0x2800, r == 0x3164, r == 0xFFA0:
		return true
	case (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF):
		return true
	}
	return false
}

// Skeleton returns the UTS #39 confusables skeleton of s, for comparison only. Case is folded before and after
// mapping, so "FIN" and "fin" share a skeleton (the confusables table maps capital I to l).
func Skeleton(s string) string { return strings.ToLower(confusables.ToSkeleton(strings.ToLower(s))) }

// hasMixedScriptWord reports a word that contains both Latin letters and letters from another script that
// are confusable with Latin (e.g. Cyrillic "а" inside "pаyroll"), or a sentence that mixes Latin words with
// all-Cyrillic/Greek confusable words (e.g. "оr" written entirely in Cyrillic inside English prose).
func hasMixedScriptWord(s string) bool {
	if isASCII(s) {
		return false
	}
	hasLatinWord := false
	hasConfusableOtherWord := false
	for _, w := range strings.Fields(s) {
		latin, other := false, false
		for _, r := range w {
			switch {
			case unicode.Is(unicode.Latin, r):
				latin = true
			case unicode.IsLetter(r) && (unicode.Is(unicode.Cyrillic, r) || unicode.Is(unicode.Greek, r)):
				other = true
			}
		}
		if latin && other && Skeleton(w) != strings.ToLower(w) {
			return true
		}
		if latin && !other {
			hasLatinWord = true
		} else if other && !latin && Skeleton(w) != strings.ToLower(w) {
			hasConfusableOtherWord = true
		}
	}
	return hasLatinWord && hasConfusableOtherWord
}

// printableFrac is the share of runes that are printable or ordinary whitespace.
func printableFrac(s string) float64 {
	if s == "" {
		return 0
	}
	total, ok := 0, 0
	for _, r := range s {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\t' || r == '\r' {
			ok++
		}
	}
	return float64(ok) / float64(total)
}

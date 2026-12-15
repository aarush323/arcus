// Package taint computes what a Confidential/Restricted result leaves behind in the session ledger and checks
// outbound text against it (DETECT §7): hashed salient values (with encoded forms), winnowing fingerprints that
// guarantee catching any copied run of ≥ 23 characters, and semantic vectors supplied by the embedding model.
// Pure: no I/O.
package taint

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"hash/fnv"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/aarush323/zscalerthon/internal/detect/normalize"
)

// Winnowing parameters (Schleimer, Wilkerson & Aiken 2003): k-grams of K characters, window W.
// Any shared run of at least K+W-1 = 23 characters shares at least one fingerprint.
const (
	K = 16
	W = 8
)

// MinCopyMatches is how many shared fingerprints flag a copy (DETECT §7: ≥ 3).
const MinCopyMatches = 3

var (
	emailRe = regexp.MustCompile(`(?i)[a-z0-9._%+'-]+@[a-z0-9.-]+\.[a-z]{2,}`)
	urlRe   = regexp.MustCompile(`(?i)\b(?:[a-z][a-z0-9+.-]*://[^\s<>"']+|www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[^\s<>"']*)?)`)
	idRe    = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9._/-]{4,}[A-Za-z0-9]`)
)

// Fingerprints returns the winnowed 64-bit fingerprints of s's skeleton with letters and digits only.
func Fingerprints(s string) []uint64 {
	text := compact(normalize.Skeleton(s))
	if len(text) < K {
		return nil
	}
	hashes := make([]uint64, 0, len(text)-K+1)
	for i := 0; i+K <= len(text); i++ {
		h := fnv.New64a()
		_, _ = h.Write([]byte(text[i : i+K]))
		hashes = append(hashes, h.Sum64())
	}
	return winnow(hashes)
}

// winnow keeps the minimum hash of every window of W hashes (rightmost on ties), each selected position once.
func winnow(h []uint64) []uint64 {
	if len(h) <= W {
		m := h[0]
		for _, x := range h {
			m = min(m, x)
		}
		return []uint64{m}
	}
	var out []uint64
	last := -1
	for start := 0; start+W <= len(h); start++ {
		mi := start
		for j := start; j < start+W; j++ {
			if h[j] <= h[mi] {
				mi = j
			}
		}
		if mi != last {
			out = append(out, h[mi])
			last = mi
		}
	}
	return out
}

func compact(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

// SalientValues extracts the values worth remembering from a sensitive result: emails, URLs and identifier-like
// tokens (≥ 6 chars containing a digit), plus any extra values (e.g. DLP hit hashes are added by the caller).
func SalientValues(texts []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.Trim(v, ".,;:()[]{}<>\"'")
		if len(v) >= 6 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, t := range texts {
		for _, m := range emailRe.FindAllString(t, -1) {
			add(m)
		}
		for _, m := range urlRe.FindAllString(t, -1) {
			add(m)
		}
		for _, m := range idRe.FindAllString(t, -1) {
			if strings.ContainsFunc(m, unicode.IsDigit) {
				add(m)
			}
		}
	}
	return out
}

// ValueHashes returns SHA-256 of the skeleton of v and of its common encodings (base64, hex, percent, reversed),
// so a value that leaves lightly transformed still matches (DETECT §7).
func ValueHashes(v string) [][32]byte {
	sk := normalize.Skeleton(v)
	forms := []string{
		sk,
		base64.StdEncoding.EncodeToString([]byte(v)),
		base64.RawURLEncoding.EncodeToString([]byte(v)),
		hex.EncodeToString([]byte(v)),
		url.QueryEscape(v),
		normalize.Skeleton(reverse(v)), // skeleton mapping has multi-character rules, so reverse before mapping
	}
	out := make([][32]byte, 0, len(forms))
	for _, f := range forms {
		out = append(out, sha256.Sum256([]byte(f)))
	}
	return out
}

// CandidateHashes hashes every token of outbound text in the forms ValueHashes stores, for lookup in the ledger.
// Encoded forms are matched by hashing the token as it appears (it may itself be the encoded form).
func CandidateHashes(texts []string) [][32]byte {
	var out [][32]byte
	seen := map[[32]byte]bool{}
	for _, t := range texts {
		for _, tok := range strings.FieldsFunc(t, isSep) {
			tok = strings.Trim(tok, ".,;:()[]{}<>\"'")
			if len(tok) < 6 {
				continue
			}
			for _, f := range []string{normalize.Skeleton(tok), tok} {
				h := sha256.Sum256([]byte(f))
				if !seen[h] {
					seen[h] = true
					out = append(out, h)
				}
			}
		}
	}
	return out
}

func isSep(r rune) bool {
	return unicode.IsSpace(r) || r == ',' || r == ';' || r == '"' || r == '\'' || r == '<' || r == '>' || r == '(' || r == ')'
}

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

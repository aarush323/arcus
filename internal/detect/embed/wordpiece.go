package embed

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// wordPiece is a BERT-uncased tokenizer matching Hugging Face `tokenizers` (BertNormalizer with clean_text,
// handle_chinese_chars and lowercase, accents stripped because lowercase is set; BertPreTokenizer; WordPiece).
// Special tokens such as "[CLS]" are matched literally before normalisation, as the reference does.
type wordPiece struct {
	vocab    map[string]int32
	unk      int32
	prefix   string
	maxChars int
	specials []special
}

type special struct {
	text string
	id   int32
}

type tokenizerFile struct {
	Model struct {
		Type                    string           `json:"type"`
		Vocab                   map[string]int32 `json:"vocab"`
		UnkToken                string           `json:"unk_token"`
		ContinuingSubwordPrefix string           `json:"continuing_subword_prefix"`
		MaxInputCharsPerWord    int              `json:"max_input_chars_per_word"`
	} `json:"model"`
	Normalizer struct {
		Type         string `json:"type"`
		Lowercase    bool   `json:"lowercase"`
		StripAccents *bool  `json:"strip_accents"`
	} `json:"normalizer"`
	PreTokenizer struct {
		Type string `json:"type"`
	} `json:"pre_tokenizer"`
	AddedTokens []struct {
		ID         int32  `json:"id"`
		Content    string `json:"content"`
		Normalized bool   `json:"normalized"`
	} `json:"added_tokens"`
}

func loadWordPiece(path string) (*wordPiece, error) {
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- model directory from the operator's configuration
	if err != nil {
		return nil, err
	}
	var f tokenizerFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("embed: tokenizer.json: %w", err)
	}
	// Refuse anything this implementation does not reproduce exactly.
	n := f.Normalizer
	if f.Model.Type != "WordPiece" || n.Type != "BertNormalizer" || !n.Lowercase || (n.StripAccents != nil && !*n.StripAccents) ||
		f.PreTokenizer.Type != "BertPreTokenizer" {
		return nil, fmt.Errorf("embed: unsupported tokenizer (model %q, normalizer %q, pre-tokenizer %q)", f.Model.Type, n.Type, f.PreTokenizer.Type)
	}
	unk, ok := f.Model.Vocab[f.Model.UnkToken]
	if !ok {
		return nil, fmt.Errorf("embed: unk token %q not in vocabulary", f.Model.UnkToken)
	}
	wp := &wordPiece{vocab: f.Model.Vocab, unk: unk, prefix: f.Model.ContinuingSubwordPrefix, maxChars: f.Model.MaxInputCharsPerWord}
	if wp.maxChars <= 0 {
		wp.maxChars = 100
	}
	for _, a := range f.AddedTokens {
		if !a.Normalized {
			wp.specials = append(wp.specials, special{a.Content, a.ID})
		}
	}
	return wp, nil
}

// encode returns token ids without [CLS]/[SEP] (model2vec encodes with add_special_tokens=False).
func (wp *wordPiece) encode(text string, out []int32) []int32 {
	for len(text) > 0 {
		at, sp := wp.nextSpecial(text)
		if at < 0 {
			return wp.encodePlain(text, out)
		}
		out = wp.encodePlain(text[:at], out)
		out = append(out, sp.id)
		text = text[at+len(sp.text):]
	}
	return out
}

func (wp *wordPiece) nextSpecial(text string) (int, special) {
	best, bestSp := -1, special{}
	for _, sp := range wp.specials {
		if i := strings.Index(text, sp.text); i >= 0 && (best < 0 || i < best || (i == best && len(sp.text) > len(bestSp.text))) {
			best, bestSp = i, sp
		}
	}
	return best, bestSp
}

func (wp *wordPiece) encodePlain(text string, out []int32) []int32 {
	if text == "" {
		return out
	}
	normalized := bertNormalize(text)
	start := -1
	flush := func(end int) {
		if start >= 0 {
			out = wp.wordPieces(normalized[start:end], out)
			start = -1
		}
	}
	for i, r := range normalized {
		switch {
		case isBertSpace(r):
			flush(i)
		case isBertPunct(r):
			flush(i)
			out = wp.wordPieces(string(r), out)
		default:
			if start < 0 {
				start = i
			}
		}
	}
	flush(len(normalized))
	return out
}

// wordPieces is greedy longest-match-first; a word that cannot be fully covered becomes a single [UNK].
func (wp *wordPiece) wordPieces(word string, out []int32) []int32 {
	if len(word) > wp.maxChars && utf8.RuneCountInString(word) > wp.maxChars {
		return append(out, wp.unk)
	}
	// Fast path: whole word matches vocab directly (no allocation, covers >80% of English tokens).
	if id, ok := wp.vocab[word]; ok {
		return append(out, id)
	}
	mark := len(out)
	var buf strings.Builder
	for start := 0; start < len(word); {
		end, found := len(word), int32(-1)
		for end > start {
			var cand string
			if start == 0 {
				cand = word[start:end]
			} else {
				buf.Reset()
				buf.WriteString(wp.prefix)
				buf.WriteString(word[start:end])
				cand = buf.String()
			}
			if id, ok := wp.vocab[cand]; ok {
				found = id
				break
			}
			_, size := utf8.DecodeLastRuneInString(word[start:end])
			end -= size
		}
		if found < 0 {
			return append(out[:mark], wp.unk)
		}
		out = append(out, found)
		start = end
	}
	return out
}

// bertNormalize applies clean_text, handle_chinese_chars, strip_accents (NFD then drop Mn) and lowercase, in the
// reference order.
func bertNormalize(s string) string {
	// Fast path for pure ASCII: no CJK spacing, no NFD accents to strip, just control filtering + lowercasing.
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		var b strings.Builder
		b.Grow(len(s))
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch {
			case c == '\t' || c == '\n' || c == '\r':
				b.WriteByte(' ')
			case c < 0x20 || c == 0x7f:
				// BERT clean_text drops ASCII control chars other than \t\n\r.
			case c >= 'A' && c <= 'Z':
				b.WriteByte(c + ('a' - 'A'))
			default:
				b.WriteByte(c)
			}
		}
		return b.String()
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		switch {
		case r == 0 || r == utf8.RuneError || isBertControl(r):
		case isBertSpace(r):
			b.WriteByte(' ')
		case isCJK(r):
			b.WriteByte(' ')
			b.WriteRune(r)
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	d := norm.NFD.String(b.String())
	b.Reset()
	for _, r := range d {
		if !unicode.Is(unicode.Mn, r) {
			b.WriteRune(r)
		}
	}
	return strings.ToLower(b.String())
}

func isBertSpace(r rune) bool {
	return r == '\t' || r == '\n' || r == '\r' || unicode.IsSpace(r) || unicode.Is(unicode.Zs, r)
}

// isBertControl mirrors the reference: any "Other" category (Cc, Cf, Co, Cs, unassigned) except \t \n \r.
func isBertControl(r rune) bool {
	if r == '\t' || r == '\n' || r == '\r' {
		return false
	}
	return unicode.In(r, unicode.C) || !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z)
}

func isBertPunct(r rune) bool {
	return (r >= 33 && r <= 47) || (r >= 58 && r <= 64) || (r >= 91 && r <= 96) || (r >= 123 && r <= 126) || unicode.IsPunct(r)
}

func isCJK(r rune) bool {
	return (r >= 0x4E00 && r <= 0x9FFF) || (r >= 0x3400 && r <= 0x4DBF) || (r >= 0x20000 && r <= 0x2A6DF) ||
		(r >= 0x2A700 && r <= 0x2B73F) || (r >= 0x2B740 && r <= 0x2B81F) || (r >= 0x2B820 && r <= 0x2CEAF) ||
		(r >= 0xF900 && r <= 0xFAFF) || (r >= 0x2F800 && r <= 0x2FA1F)
}

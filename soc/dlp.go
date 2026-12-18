package soc

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/aarush323/zscalerthon/internal/detect/dlp"
)

const maxDLPDemoBytes = 16 << 10

var (
	socDLPOnce       sync.Once
	socDLPScanner    *dlp.Scanner
	reRedactedTag    = regexp.MustCompile(`\[REDACTED:([A-Za-z0-9_:-]+)\]`)
	reBearerFallback = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	rePEMFallback    = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)
)

func getSOCDLP() *dlp.Scanner {
	socDLPOnce.Do(func() {
		s, err := dlp.NewScanner()
		if err == nil {
			socDLPScanner = s
		}
	})
	return socDLPScanner
}

// scrubArgsPreview re-runs the real Arcus DLP scanner over an audit record's
// args_redacted map before serving it via the SOC API. This guarantees that
// even if a raw audit line contained an unredacted secret or PII, the SOC
// dashboard never exposes the raw value — only typed [REDACTED:...] markers.
func scrubArgsPreview(raw map[string]string, maxKeys, maxRunes int) (map[string]string, []string) {
	if len(raw) == 0 {
		return nil, nil
	}
	scanner := getSOCDLP()
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if maxKeys > 0 && len(keys) > maxKeys {
		keys = keys[:maxKeys]
	}

	out := make(map[string]string, len(keys))
	entitySet := make(map[string]struct{})
	for _, k := range keys {
		v := raw[k]
		if v != "" {
			if rePEMFallback.MatchString(v) {
				v = rePEMFallback.ReplaceAllString(v, "[REDACTED:SECRET:private-key]")
				entitySet["SECRET:private-key"] = struct{}{}
			}
			if reBearerFallback.MatchString(v) {
				v = reBearerFallback.ReplaceAllString(v, "[REDACTED:SECRET:auth-token]")
				entitySet["SECRET:auth-token"] = struct{}{}
			}
			if scanner != nil {
				hits := scanner.Scan(k, v, nil)
				hits = append(hits, scanner.ScanKeyed(k, v)...)
				if len(hits) > 0 {
					v = dlp.MaskTyped(v, hits)
					for _, h := range hits {
						entitySet[entityLabel(h.Kind)] = struct{}{}
					}
				}
			}
		}
		for _, m := range reRedactedTag.FindAllStringSubmatch(v, -1) {
			if len(m) > 1 && m[1] != "" {
				entitySet[m[1]] = struct{}{}
			}
		}
		if maxRunes > 0 {
			v = truncateRunesSOC(v, maxRunes)
		}
		out[k] = v
	}

	entities := make([]string, 0, len(entitySet))
	for e := range entitySet {
		entities = append(entities, e)
	}
	slices.Sort(entities)
	return out, entities
}

func entityLabel(kind string) string {
	switch {
	case strings.HasPrefix(kind, "pii:"):
		return strings.ToUpper(strings.TrimPrefix(kind, "pii:"))
	case strings.HasPrefix(kind, "secret:"):
		return "SECRET:" + strings.TrimPrefix(kind, "secret:")
	case strings.HasPrefix(kind, "canary:"):
		return "CANARY"
	case kind == "otp":
		return "OTP"
	case kind == "marker":
		return "MARKER"
	default:
		return strings.ToUpper(kind)
	}
}

func truncateRunesSOC(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i] + "…"
		}
		n++
	}
	return s
}

// dlpRedactRequest is the JSON input for POST /api/dlp/redact.
type dlpRedactRequest struct {
	Text string `json:"text"`
	Path string `json:"path,omitempty"`
}

// dlpHitView describes one detected PII/secret span without returning the raw matched value.
type dlpHitView struct {
	Kind       string `json:"kind"`
	Entity     string `json:"entity"`
	Tag        string `json:"tag"`
	Class      string `json:"class"`
	StartU16   int    `json:"start_u16"`
	EndU16     int    `json:"end_u16"`
	Length     int    `json:"length"`
	SHA256     string `json:"sha256"`
	RedactOnly bool   `json:"redact_only,omitempty"`
}

// dlpRedactResponse is the JSON output of POST /api/dlp/redact.
type dlpRedactResponse struct {
	Redacted  string       `json:"redacted"`
	MaxClass  string       `json:"max_class"`
	HitCount  int          `json:"hit_count"`
	LatencyUS int64        `json:"latency_us"`
	Entities  []string     `json:"entities"`
	Hits      []dlpHitView `json:"hits"`
}

func byteOffsetToUTF16(s string, byteOff int) int {
	if byteOff <= 0 {
		return 0
	}
	if byteOff > len(s) {
		byteOff = len(s)
	}
	return len(utf16.Encode([]rune(s[:byteOff])))
}

// handleDLPRedact runs the broker's real DLP/PII scanner on operator-supplied demo text
// and returns the typed redacted output, entity summary, and UTF-16 span offsets.
func (s *Server) handleDLPRedact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxDLPDemoBytes)
	var req dlpRedactRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json body", http.StatusBadRequest)
		return
	}
	path := strings.TrimSpace(req.Path)
	if path == "" {
		path = "$.body"
	}

	scanner := getSOCDLP()
	if scanner == nil {
		http.Error(w, "dlp scanner unavailable", http.StatusServiceUnavailable)
		return
	}

	start := time.Now()
	hits := scanner.Scan(path, req.Text, nil)
	hits = append(hits, scanner.ScanKeyed(path, req.Text)...)
	redacted := dlp.MaskTyped(req.Text, hits)
	elapsed := time.Since(start).Microseconds()

	// Sort hits deterministically by span start, widest first.
	slices.SortFunc(hits, func(a, b dlp.Hit) int {
		if a.Span.Start != b.Span.Start {
			if a.Span.Start < b.Span.Start {
				return -1
			}
			return 1
		}
		if a.Span.End != b.Span.End {
			if a.Span.End > b.Span.End {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Kind, b.Kind)
	})

	entitySet := make(map[string]struct{}, len(hits))
	views := make([]dlpHitView, 0, len(hits))
	for _, h := range hits {
		ent := entityLabel(h.Kind)
		entitySet[ent] = struct{}{}
		startU16 := byteOffsetToUTF16(req.Text, h.Span.Start)
		endU16 := byteOffsetToUTF16(req.Text, h.Span.End)
		views = append(views, dlpHitView{
			Kind:       h.Kind,
			Entity:     ent,
			Tag:        dlp.FormatTag(h.Kind),
			Class:      h.Class.String(),
			StartU16:   startU16,
			EndU16:     endU16,
			Length:     max(0, h.Span.End-h.Span.Start),
			SHA256:     hex.EncodeToString(h.Hash[:])[:16],
			RedactOnly: h.RedactOnly,
		})
	}
	entities := make([]string, 0, len(entitySet))
	for e := range entitySet {
		entities = append(entities, e)
	}
	slices.Sort(entities)

	writeJSON(w, dlpRedactResponse{
		Redacted:  redacted,
		MaxClass:  dlp.MaxClass(hits).String(),
		HitCount:  len(views),
		LatencyUS: elapsed,
		Entities:  entities,
		Hits:      views,
	})
}

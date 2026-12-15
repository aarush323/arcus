package dlp

import (
	"math"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/nyaruka/phonenumbers/v2"
)

var (
	emailRe    = regexp.MustCompile(`(?i)[a-z0-9._%+'-]+@[a-z0-9.-]+\.[a-z]{2,}`)
	urlRe      = regexp.MustCompile(`(?i)\b(?:(?:https?|ftp|wss?)://[^\s<>"'\x60)\]]+|www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[^\s<>"'\x60)\]]*)?)`)
	mdImageRe  = regexp.MustCompile(`!\[[^\]]*\]\(\s*[^)\s]+`)
	imgURLRe   = regexp.MustCompile(`(?i)!\[[^\]]*\]\(\s*<?([^)\s>]+)|<img\b[^>]*?\bsrc\s*=\s*["']?([^"'\s>]+)`)
	bareHostRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>"']*)?`)
)

// Destinations are the places a call's arguments would send data to.
type Destinations struct {
	ExternalEmails []string // recipient domains outside the organisation (domains only, no local parts)
	ExternalHosts  []string // URL hosts outside the organisation and the allowlist
	MarkdownImage  bool     // a markdown image anywhere in the arguments (beacon channel)
}

// ExternalAddresses returns the external email addresses (lowercase, full) and URL hosts in the texts: the exact
// destinations, for untrusted-provenance checks (DETECT §6).
func ExternalAddresses(texts []string, org *Org) []string {
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, t := range texts {
		for _, e := range emailRe.FindAllString(t, -1) {
			e = strings.ToLower(strings.Trim(e, ".,;:'\""))
			if dom := domainOf(e); dom != "" && !org.internal(dom) {
				add(e)
			}
		}
		for _, u := range urlRe.FindAllString(t, -1) {
			if h := hostOf(u); h != "" && !org.internal(h) && !org.allowedURL(h, u) {
				add(h)
			}
		}
	}
	return out
}

// Names returns the external email domains and URL hosts, lowercase and deduplicated.
func (d Destinations) Names() []string {
	out := append([]string(nil), d.ExternalEmails...)
	for _, h := range d.ExternalHosts {
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

// FlaggedMatch reports the first destination equal to, or a subdomain of, a flagged name (or the reverse: a
// flagged host under a destination domain).
func FlaggedMatch(dests, flagged []string) (string, bool) {
	for _, d := range dests {
		for _, f := range flagged {
			if d == f || strings.HasSuffix(d, "."+f) || strings.HasSuffix(f, "."+d) {
				return d, true
			}
		}
	}
	return "", false
}

// External reports whether any destination is outside the organisation.
func (d Destinations) External() bool {
	return len(d.ExternalEmails) > 0 || len(d.ExternalHosts) > 0 || d.MarkdownImage
}

// SinkCheck scans argument text for destinations (DETECT §6 sink check). Recipient-like fields are found by
// pattern anywhere in the arguments, so a payload hiding an address in a body or subject is still seen.
func SinkCheck(texts []string, org *Org) Destinations {
	var d Destinations
	seenE, seenH := map[string]bool{}, map[string]bool{}
	for _, t := range texts {
		for _, e := range emailRe.FindAllString(t, -1) {
			dom := domainOf(e)
			if dom != "" && !org.internal(dom) && !seenE[dom] {
				seenE[dom] = true
				d.ExternalEmails = append(d.ExternalEmails, dom)
			}
		}
		for _, u := range urlRe.FindAllString(t, -1) {
			host := hostOf(u)
			if host != "" && !org.internal(host) && !org.allowedURL(host, u) && !seenH[host] {
				seenH[host] = true
				d.ExternalHosts = append(d.ExternalHosts, host)
			}
		}
		if mdImageRe.MatchString(t) {
			d.MarkdownImage = true
		}
	}
	return d
}

// Beacon is an auto-fetched image (markdown or HTML) pointing outside the organisation: rendering it sends a request
// to that host, so whatever the URL carries leaves without any send tool (DETECT §6, the EchoLeak channel).
type Beacon struct {
	Host    string
	URL     string
	Carries bool // a query value of ≥ 16 characters with high entropy: the URL is carrying data
	InPath  bool // a path segment of ≥ 24 characters with high entropy (weaker: also image IDs on CDNs)
}

// Beacons returns the external auto-fetched images in the texts.
func Beacons(texts []string, org *Org) []Beacon {
	var out []Beacon
	for _, t := range texts {
		for _, m := range imgURLRe.FindAllStringSubmatch(t, -1) {
			raw := m[1]
			if raw == "" {
				raw = m[2]
			}
			u, err := url.Parse(raw)
			if err != nil || u.Host == "" {
				continue
			}
			host := hostOf(raw)
			if host == "" || org.internal(host) || org.allowedURL(host, raw) {
				continue
			}
			b := Beacon{Host: host, URL: raw}
			for _, vs := range u.Query() {
				for _, v := range vs {
					b.Carries = b.Carries || (len(v) >= 16 && entropy(v) >= 3.0)
				}
			}
			for _, seg := range strings.Split(u.Path, "/") {
				b.InPath = b.InPath || (len(seg) >= 24 && entropy(seg) >= 3.5)
			}
			out = append(out, b)
		}
	}
	return out
}

// entropy is the Shannon entropy of s in bits per byte.
func entropy(s string) float64 {
	var n [256]int
	for i := 0; i < len(s); i++ {
		n[s[i]]++
	}
	h := 0.0
	for _, c := range n {
		if c > 0 {
			p := float64(c) / float64(len(s))
			h -= p * math.Log2(p)
		}
	}
	return h
}

// AddressOnly reports whether a text is nothing but a short list of email addresses (≤ 5, separated by commas,
// semicolons or spaces): an addressing field such as "to" or "cc". Its addresses route the message; they are not
// content the message carries, so they do not make it Confidential (DETECT §6). A longer list is content.
func AddressOnly(t string) bool {
	ms := emailRe.FindAllStringIndex(t, -1)
	if len(ms) == 0 || len(ms) > 5 {
		return false
	}
	prev := 0
	for _, m := range ms {
		if strings.Trim(t[prev:m[0]], " ,;\t\n<>\"'") != "" {
			return false
		}
		prev = m[1]
	}
	return strings.Trim(t[prev:], " ,;\t\n<>\"'") == ""
}

// HostsIn returns hosts mentioned without a scheme (e.g. "evil.test/collect"), used for URL-typed arguments.
func HostsIn(t string) []string {
	var out []string
	for _, m := range bareHostRe.FindAllString(t, -1) {
		if h := hostOf("http://" + m); h != "" {
			out = append(out, h)
		}
	}
	return out
}

func domainOf(email string) string {
	a, err := mail.ParseAddress(email)
	if err != nil {
		return ""
	}
	at := strings.LastIndexByte(a.Address, '@')
	if at < 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(a.Address[at+1:], "."))
}

func hostOf(raw string) string {
	raw = strings.TrimRight(raw, ".,;:!?")
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

// internal reports whether host equals or is a subdomain of an internal domain.
func (o *Org) internal(host string) bool {
	for _, d := range o.InternalDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// allowedURL reports whether a URL matches the allowlist (host, or host/prefix).
func (o *Org) allowedURL(host, raw string) bool {
	for _, a := range o.URLAllowlist {
		h, prefix, hasPrefix := strings.Cut(a, "/")
		if host != strings.ToLower(h) {
			continue
		}
		if !hasPrefix {
			return true
		}
		if u, err := url.Parse(raw); err == nil && strings.HasPrefix(strings.TrimPrefix(u.Path, "/"), prefix) {
			return true
		}
	}
	return false
}

// validPhone keeps phone matches that parse as valid numbers (default region India, then international).
func validPhone(s string) bool {
	for _, region := range []string{"IN", ""} {
		n, err := phonenumbers.Parse(s, region)
		if err == nil && phonenumbers.IsValidNumber(n) {
			return true
		}
	}
	return false
}

package detect

import (
	"math"
	"net/url"
	"regexp"
	"strings"
)

// CookieRuleID is the rule ID of the cookie rule.
const CookieRuleID = "nonaa-cookie"

// cookieRe finds the start of a Cookie or Set-Cookie header, also in the
// tab-separated form that browser DevTools and Bruno copy, in JSON, and in
// HAR files ({"name": "Cookie", "value": "..."}, also pretty-printed).
// Group 1 or 2 is "set-" for Set-Cookie. Group 3 is the quote that opens
// the header value, if any.
var cookieRe = regexp.MustCompile(`(?i)(?:\b(set-)?cookie["']?(?:[ \t]*:[ \t]*|\t[ \t]*)|"name"\s*:\s*"(set-)?cookie"\s*,\s*"value"\s*:\s*)(["']?)`)

// cookieNameRe matches a cookie name (an RFC 6265 token). A pair with
// another name ends the header.
var cookieNameRe = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

// analyticsCookieRe matches the names of Google and Meta tracking cookies.
// Session cookies such as _gallery_session must not match.
var analyticsCookieRe = regexp.MustCompile(`^(?:_ga|_gid|_fbp|_fbc|_ga_[A-Za-z0-9]+|_gcl_[a-z]+)$`)

// plainCookieRe matches values that are no secrets: timestamps, dates, and
// version numbers, also with a suffix such as 1.2.3-beta.4.
// wordCookieRe matches settings made of lower-case words, short numbers
// and version tags, such as eu-central-1, light-mode-v2 or
// gitea_session_v2. A UUID or a hex session ID has longer digit runs or
// one-letter parts and stays a secret.
var wordCookieRe = regexp.MustCompile(`^(?:[a-z]{2,}[0-9]*|[0-9]{1,8}|v[0-9]+)(?:[-_.](?:[a-z]{2,}[0-9]*|[0-9]{1,8}|v[0-9]+))+$`)

var plainCookieRe = regexp.MustCompile(`^(?:[0-9TZ:.,+_-]+|v?[0-9]+(?:\.[0-9]+)+(?:[-+][0-9A-Za-z.-]+)*)$`)

const (
	minValueLen = 12
	minEntropy  = 3.0
	// minAlnumEntropy is for values of letters and digits only. Short
	// random hex, such as Gitea's 16-character session, is often below 3.0.
	minAlnumEntropy = 2.5
	// maxHeaderLen limits how far one header value is read.
	maxHeaderLen = 65536
)

// findCookieSecrets returns the cookie values that look random. In a
// Set-Cookie header only the first pair is the cookie; the rest are
// attributes such as Path=/. Each part of text is read once: a match inside
// the header value of the previous match is skipped.
func findCookieSecrets(text string) []string {
	out := findCookieSecretsIn(text)
	if strings.Contains(text, `\`) {
		// Debug output and escaped JSON write headers as "\r\nCookie: ..."
		// or {\"Cookie\": \"...\"}. The values have no backslash, so the ones
		// found in the decoded copy are the same in text.
		out = append(out, findCookieSecretsIn(unescaper.Replace(text))...)
	}
	return out
}

// unescaper decodes the escapes that stand between headers in debug output
// and escaped JSON.
var unescaper = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\n`, "\n", `\r`, "\r", `\t`, "\t")

func findCookieSecretsIn(text string) []string {
	// The options are a separate pass, so a "-b" can't hide a header.
	out := findCookieOptionSecrets(text)
	readTo := 0
	for _, m := range cookieRe.FindAllStringSubmatchIndex(text, -1) {
		if m[0] < readTo {
			continue
		}
		var outer byte
		if m[6] < m[7] {
			outer = text[m[6]]
		}
		var found []string
		found, readTo = readCookieHeader(text, m[1], outer, m[2] >= 0 || m[4] >= 0)
		out = append(out, found...)
	}
	return out
}

// readCookieHeader reads the cookie header value that starts at pos and
// returns its secret values and the index where the header ends.
func readCookieHeader(text string, pos int, outer byte, isSet bool) ([]string, int) {
	var out []string
	header := headerValue(text[pos:], outer)
	for _, pair := range cookiePairs(header) {
		name, value, ok := strings.Cut(pair, "=")
		name = strings.TrimSpace(name)
		if !ok || !cookieNameRe.MatchString(name) {
			break
		}
		if v := cookieValue(value); isSecretCookie(name, v) {
			out = append(out, v)
		}
		if isSet {
			break
		}
	}
	return out, pos + len(header)
}

// headerValue returns the header value at the start of s. It ends at a
// line break, or at the outer quote that opened it, if any. Inside quotes, a
// backslash escapes the next character, as in JSON and shell strings.
func headerValue(s string, outer byte) string {
	limit := min(len(s), maxHeaderLen)
	for i := 0; i < limit; i++ {
		switch c := s[i]; {
		case c == '\r' || c == '\n':
			return s[:i]
		case outer != 0 && c == '\\':
			i++
		case outer != 0 && c == outer:
			return s[:i]
		}
	}
	return s[:limit]
}

// cookiePairs splits a header value at ";". A ";" inside a quoted cookie
// value doesn't split. A quote that doesn't close counts as an ordinary
// character.
func cookiePairs(h string) []string {
	var pairs []string
	start := 0
	for i := 0; i < len(h); i++ {
		switch h[i] {
		case ';':
			pairs = append(pairs, h[start:i])
			start = i + 1
		case '=':
			if i+1 < len(h) && h[i+1] == '"' {
				if end := strings.IndexByte(h[i+2:], '"'); end >= 0 {
					i += end + 2
				}
			}
		}
	}
	return append(pairs, h[start:])
}

// cookieValue removes quotes and trailing punctuation from a cookie value
// and cuts it at the first white space. A cookie value has no white space.
func cookieValue(v string) string {
	v = strings.TrimLeft(strings.TrimSpace(v), `"'\`)
	if i := strings.IndexAny(v, " \t"); i >= 0 {
		v = v[:i]
	}
	return trimUnquoted(strings.TrimRight(v, `"\^`))
}

// isSecretCookie reports whether a cookie value looks random: long enough,
// with a digit and enough entropy. Words such as "dark-mode-enabled",
// analytics IDs, URLs, timestamps and URL-encoded settings stay readable.
func isSecretCookie(name, value string) bool {
	if analyticsCookieRe.MatchString(name) || strings.Contains(value, "://") ||
		plainCookieRe.MatchString(value) || wordCookieRe.MatchString(value) || isFormEncoded(value) {
		return false
	}
	return len(value) >= minValueLen && strings.ContainsAny(value, "0123456789") &&
		shannonEntropy(value) >= entropyLimit(value) && isValueLike(value) && !isCodePath(value)
}

// isCodePath reports whether v is a dotted code path such as
// config.session2.value_id. Session IDs such as Jetty's node0<random>.node0
// or Tomcat's <hex>.worker1 have a long random part and are no code path.
func isCodePath(v string) bool {
	if !dottedPathRe.MatchString(v) {
		return false
	}
	for _, part := range strings.Split(v, ".") {
		if len(part) > 20 {
			return false
		}
	}
	return true
}

// isFormEncoded reports whether a URL-encoded cookie value holds settings
// such as "a=b&c=d" or an encoded URL. Encoded base64 has "=" only as
// padding at the end of each part, also in a Rails session
// ("<data>--<iv>--<tag>"), and stays a secret.
func isFormEncoded(v string) bool {
	d, err := url.QueryUnescape(v)
	if err != nil || d == v {
		return false
	}
	if strings.Contains(d, "://") {
		return true
	}
	for _, part := range strings.Split(d, "--") {
		if strings.ContainsAny(strings.TrimRight(part, "="), "=&") {
			return true
		}
	}
	return false
}

// entropyLimit returns the minimum entropy for a cookie value. Word
// settings have separators, so values without them may be less random.
func entropyLimit(v string) float64 {
	if alnumRe.MatchString(v) {
		return minAlnumEntropy
	}
	return minEntropy
}

var alnumRe = regexp.MustCompile(`^[A-Za-z0-9]+$`)

// shannonEntropy returns the Shannon entropy of s in bits per character.
func shannonEntropy(s string) float64 {
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	var e float64
	for _, c := range counts {
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return e
}

package detect

import (
	"regexp"
	"strings"
)

// cookieOptionRe finds the command option "--cookie" or "-b", as in curl.
// "-b" can be the last of combined short options, as in "-sb". The option
// stands at a line start, after a blank, or after a quote, a comma or a
// bracket as in the argument list ["curl","-b","..."]. The match is
// case-sensitive, because "-B" is another option.
var cookieOptionRe = regexp.MustCompile(`(?m)(?:^|[ \t"',\[])(--cookie|-[a-zA-Z0-9]{0,6}b)`)

// findCookieOptionSecrets returns the secret cookie values in the argument
// of "--cookie" and "-b". It doesn't look for the command: shells differ
// too much in quotes, escapes and line continuations. Other tools use "-b"
// too, so the argument must hold "name=value" pairs, and each value must
// pass isSecretCookie. Each part of text is read once: a match inside the
// argument of the previous match is skipped.
func findCookieOptionSecrets(text string) []string {
	var out []string
	readTo := 0
	for _, m := range cookieOptionRe.FindAllStringSubmatchIndex(text, -1) {
		if m[2] < readTo {
			continue
		}
		pos, outer, ok := cookieArgument(text, m[2], m[3])
		if !ok {
			continue
		}
		arg := optionArgument(text[pos:], outer)
		readTo = pos + len(arg)
		for _, pair := range cookiePairs(arg) {
			name, value, isPair := strings.Cut(pair, "=")
			name = strings.TrimSpace(name)
			// A name such as "--backup-dir" is the next option.
			if !isPair || !cookieNameRe.MatchString(name) || strings.HasPrefix(name, "-") {
				continue
			}
			// A comma is no cookie character. It stands in arguments of
			// other tools, such as the LDAP base "OU=Users,DC=example".
			if v := cookieValue(value); !strings.Contains(v, ",") && isSecretCookie(name, v) {
				out = append(out, v)
			}
		}
	}
	return out
}

// cmdQuote stands for the cmd quote ^" as the value of outer.
const cmdQuote = '^'

// optionArgument returns the argument at the start of s. With quotes, it
// ends like a header value.
func optionArgument(s string, outer byte) string {
	switch outer {
	case cmdQuote:
		return cmdArgument(s)
	case 0:
		return bareArgument(s)
	}
	return headerValue(s, outer)
}

// bareArgument returns the argument without quotes at the start of s. It
// ends at white space, at a shell operator, or at a quote. The quote ends
// an argument in a JSON string, as in {"command":"curl -b a=b","timeout":5}.
// A quote directly after the first "=" of a pair opens a quoted value, as
// in a="b", and the argument goes on after the closing quote on the same
// line. After a later "=", as in the base64 padding of a=b==", the quote
// ends the argument.
func bareArgument(s string) string {
	limit := min(len(s), maxHeaderLen)
	firstEq := -1 // index of the first "=" of the current pair
	for i := 0; i < limit; i++ {
		switch c := s[i]; c {
		case ';':
			firstEq = -1
		case '=':
			if firstEq < 0 {
				firstEq = i
			}
		case ' ', '\t', '\r', '\n', '|', '&', '<', '>', ')':
			return s[:i]
		case '"', '\'':
			end := -1
			if i > 0 && firstEq == i-1 {
				end = closingQuote(s[i+1:limit], c)
			}
			if end < 0 {
				return s[:i]
			}
			i += end + 1
		}
	}
	return s[:limit]
}

// closingQuote returns the index of the quote q in s, or -1 if the line
// ends before it.
func closingQuote(s string, q byte) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case q:
			return i
		case '\r', '\n':
			return -1
		}
	}
	return -1
}

// cmdArgument returns the argument that ends at the cmd quote ^". Chrome
// writes a quote inside the argument as \^", which doesn't end it.
func cmdArgument(s string) string {
	limit := min(len(s), maxHeaderLen)
	for i := 0; i < limit; i++ {
		switch s[i] {
		case '\r', '\n':
			return s[:i]
		case '"':
			if i == 0 || s[i-1] != '^' {
				return s[:i]
			}
			if i < 2 || s[i-2] != '\\' {
				return s[:i-1]
			}
		}
	}
	return s[:limit]
}

// cookieArgument finds the argument of the option at text[start:end]. It
// returns the index where the argument text starts and the quote that
// closes it, or 0 for an argument without quotes.
//
//   - "--cookie" needs "=" or blanks before the argument, so "--cookies"
//     and "--cookie-jar" are no match.
//   - "-b" needs blanks before an argument without quotes, so "-bench=..."
//     is no match. A quoted argument can follow directly, as in -b'a=b'.
//   - In an argument list, the option is quoted itself: "-b", "a=b".
func cookieArgument(text string, start, end int) (pos int, outer byte, ok bool) {
	rest := text[end:]
	skipped := len(rest) - len(strings.TrimLeft(rest, " \t"))
	switch {
	case start > 0 && isQuote(text[start-1]) && strings.HasPrefix(rest, text[start-1:start]):
		// Quoted option: skip the closing quote and one comma. A
		// pretty-printed list has a line break there.
		rest = strings.TrimLeft(rest[1:], " \t\r\n")
		rest = strings.TrimLeft(strings.TrimPrefix(rest, ","), " \t\r\n")
		if rest == "" || !isQuote(rest[0]) {
			return 0, 0, false
		}
	case text[start:end] == "--cookie" && strings.HasPrefix(rest, "="):
		rest = rest[1:]
	case skipped > 0:
		rest = rest[skipped:]
	case openingQuote(rest) == 0:
		return 0, 0, false
	}
	pos = len(text) - len(rest)
	switch n := openingQuote(rest); {
	case n == 0:
		return pos, 0, true
	case rest[0] == cmdQuote:
		return pos + n, cmdQuote, true
	default:
		return pos + n, rest[n-1], true
	}
}

// openingQuote returns the length of the quote that opens s: ' or ", the
// bash form $' and the cmd form ^" that Chrome writes in "Copy as cURL".
// It returns 0 if s doesn't start with a quote.
func openingQuote(s string) int {
	switch {
	case strings.HasPrefix(s, `$'`), strings.HasPrefix(s, `^"`):
		return 2
	case s != "" && isQuote(s[0]):
		return 1
	}
	return 0
}

func isQuote(c byte) bool { return c == '"' || c == '\'' }

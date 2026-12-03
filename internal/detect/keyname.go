package detect

import (
	"regexp"
	"strings"
	"unicode"
)

// KeyNameRuleID is the rule ID of the key-name rule.
const KeyNameRuleID = "nonaa-keyname"

// Assignment is one "name = value" pair found in text.
type Assignment struct {
	Name  string
	Value string
}

// testOutputRe matches the start of a "go test -v" status line up to the
// test name. PASS there is a result, not a password.
var testOutputRe = regexp.MustCompile(`^[ \t]*--- (?:PASS|FAIL|SKIP):[ \t]+$`)

// assignRe finds the name and operator of an assignment in these forms:
// KEY=value, export KEY=value, key: value, "key": "value", key="value",
// key := value, key => value. FindAssignments reads the value.
var assignRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.-])(?:export[ \t]+)?["']?([A-Za-z_][A-Za-z0-9_.-]{0,80})["']?[ \t]*(?::=|=>|=|:)[ \t]*`)

// secretTokens mark a name as secret when one of its tokens equals them.
// KEY is handled separately in isSecretKeyName, because "key" is so common
// in code (map keys, cache keys).
// PWD is handled separately in pwdTokenRe, because it is also the shell's
// working directory.
var secretTokens = set("SECRET", "SECRETS", "PASSWORD", "PASSWORDS", "PASSWD", "PASS",
	"APIKEY", "TOKEN", "TOKENS", "JWT", "PRIVATE", "COOKIE", "TOTP", "SALT", "RECOVERY",
	"CREDENTIAL", "CREDENTIALS", "AUTH", "VAPID", "SEED", "SIGNING", "PASSPHRASE", "HMAC")

// secretWords mark a name as secret when a token contains them, for names
// written without separators such as "dbpassword".
var secretWords = []string{"PASSWORD", "PASSWD", "SECRET", "TOKEN", "APIKEY", "CREDENTIAL", "PRIVATEKEY", "PASSPHRASE"}

// pwdTokenRe marks a token as secret when it ends in PWD, optionally with
// digits: PWD, NETPWD, PWD2. A suffix is safer than "contains" for such a
// short word, so PWDHASH stays unmasked.
var pwdTokenRe = regexp.MustCompile(`PWD[0-9]*$`)

// nonSecretPWDTokens end in PWD but hold no secret: the shell's OLDPWD is
// the previous directory.
var nonSecretPWDTokens = set("OLDPWD")

// pathValueRe matches a value that starts like a file system path: /x, ~/x,
// ./x, ../x, C:\x, C:/x, or \\server\share.
var pathValueRe = regexp.MustCompile(`^(?:~?/|\.\.?[/\\]|[A-Za-z]:[/\\]|\\\\)`)

// nameKind tells why a name marks a secret.
type nameKind int

const (
	notSecretName nameKind = iota
	pwdOnlyName            // secret only because of a PWD token
	secretName
)

// skipLastTokens describe the secret, not hold it: KEY_FILE, TOKEN_URL, ...
var skipLastTokens = set("FILE", "FILES", "PATH", "URL", "URI", "MODE", "DIR", "NAME", "TYPE",
	"ENABLED", "ENABLE", "LENGTH", "LEN", "TTL", "PORT", "HOST", "FORMAT", "ALGORITHM", "ALG",
	"SIZE", "VERSION", "ENV", "VAR", "HEADER", "FIELD", "PARAM", "PREFIX", "POLICY", "REF",
	"HINT", "LABEL", "REGEX", "PATTERN", "COUNT", "RETRIES", "TIMEOUT", "EXPIRY", "EXPIRES",
	"LIFETIME", "USER", "USERNAME", "LOGIN", "EMAIL", "METHOD", "PROVIDER", "SERVER", "DOMAIN",
	"REALM", "ISSUER", "AUDIENCE", "LOCATION", "STORE", "ENDPOINT", "REQUIRED", "RESET",
	"DESCRIPTION", "COMMAND", "CMD", "SCRIPT")

// nonSecretKeyContext are words before a final KEY that mean a lookup key,
// not a secret: CACHE_KEY, mapKey, PUBLIC_KEY.
var nonSecretKeyContext = set("CACHE", "MAP", "SORT", "PRIMARY", "FOREIGN", "PARTITION", "ROW",
	"LOOKUP", "DICT", "OBJECT", "JSON", "CONFIG", "SETTINGS", "ENV", "CONTEXT", "PUBLIC", "UNIQUE",
	"INDEX", "IDEMPOTENCY", "GROUP", "SESSION", "STORAGE", "STATE", "QUERY", "RULE", "NAME")

// dummyValues are words used as examples or settings, not secrets. The
// authentication schemes are here too: in "auth: bearer" the value is a
// setting.
var dummyValues = set("VALUE", "VALUES", "SECRET", "PASSWORD", "PASSWD", "TOKEN", "KEY", "EXAMPLE",
	"BEARER", "BASIC", "NTLM", "NEGOTIATE", "DIGEST",
	"SAMPLE", "DUMMY", "PLACEHOLDER", "REDACTED", "MASKED", "HIDDEN", "EMPTY", "READ", "WRITE",
	"CHANGEME", "TODO", "TBD", "XXX", "YOUR_KEY", "YOUR_TOKEN", "YOUR_PASSWORD", "YOUR_SECRET")

// typeWords are type names, not values: "password: string".
var typeWords = set("STRING", "STR", "INT", "BOOL", "BOOLEAN", "NUMBER", "ANY", "NONE", "NULL",
	"NIL", "UNDEFINED", "TRUE", "FALSE", "OBJECT", "BYTES", "[]BYTE", "*STRING", "OPTIONAL",
	"REQUIRED", "YES", "NO", "ON", "OFF")

// maxValueLen is the longest value that FindAssignments reads. Longer text
// without a blank or a closing quote is code or data, such as minified
// JavaScript. Long secrets such as JWTs and private keys have their own
// gitleaks rules. The limit keeps the cost of each match small.
const maxValueLen = 4096

// isTokenByte reports whether c can be part of an unquoted secret in text
// without blanks, such as a long URL or minified code. Separators such as
// "&", ",", ";" and brackets end the value there.
func isTokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		strings.IndexByte("._~+/=:@!#$%*-", c) >= 0
}

var dottedPathRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)+$`)

// FindAssignments returns all assignments in text, secret or not. The
// matches come in order, so the line start and the next whitespace are
// tracked forward, and the cost stays linear also for text without line
// breaks or spaces.
func FindAssignments(text string) []Assignment {
	var out []Assignment
	lineStart, scanned := 0, 0
	nextSpace, tokenEnd, checkedLine := -1, -1, -1
	for _, m := range assignRe.FindAllStringSubmatchIndex(text, -1) {
		if i := strings.LastIndexByte(text[scanned:m[0]], '\n'); i >= 0 {
			lineStart = scanned + i + 1
		}
		scanned = m[0]
		start := m[1]
		// Only the first match of a line can be the PASS of a go test status
		// line. Checking only there keeps long indented lines linear.
		if lineStart != checkedLine {
			checkedLine = lineStart
			if testOutputRe.MatchString(text[lineStart:start]) {
				continue
			}
		}
		rest := text[start:]
		if rest == "" {
			continue
		}
		if rest[0] != '"' && rest[0] != '\'' {
			// An unquoted value ends at the next whitespace.
			if nextSpace < start {
				nextSpace = len(text)
				if i := strings.IndexAny(rest, " \t\r\n"); i >= 0 {
					nextSpace = start + i
				}
			}
			end := nextSpace
			if end-start > maxValueLen {
				// No blank nearby: the value ends at the first separator.
				// tokenEnd is kept between matches, so each byte is read once.
				if tokenEnd < start {
					tokenEnd = start
					for tokenEnd < nextSpace && isTokenByte(text[tokenEnd]) {
						tokenEnd++
					}
				}
				end = min(tokenEnd, start+maxValueLen)
			}
			if value := trimUnquoted(text[start:end]); value != "" {
				out = append(out, Assignment{Name: text[m[2]:m[3]], Value: value})
			}
			continue
		}
		if value, ok := readValue(rest); ok {
			out = append(out, Assignment{Name: text[m[2]:m[3]], Value: value})
		}
	}
	return append(out, findPSEnvAssignments(text)...)
}

// findKeyNameSecrets returns the values of assignments whose name marks a
// secret and whose value looks like a real value.
func findKeyNameSecrets(text string) []string {
	var out []string
	for _, a := range FindAssignments(text) {
		if IsSecretName(a.Name) && IsSecretValue(a.Value) && !repeatsName(a) && !IsDirectory(a) {
			out = append(out, a.Value)
		}
	}
	return out
}

// IsSecretName reports whether a variable name marks its value as a secret.
func IsSecretName(name string) bool { return classifyName(name) != notSecretName }

// IsDirectory reports whether an assignment such as PWD=/home/u or
// ORIGPWD=C:\work holds a directory, not a password: its name is secret
// only because of PWD, and its value starts like a path. A name such as
// DB_PASSWORD_PWD keeps its value masked also when it looks like a path.
func IsDirectory(a Assignment) bool {
	return classifyName(a.Name) == pwdOnlyName && pathValueRe.MatchString(a.Value)
}

func classifyName(name string) nameKind {
	tokens := nameTokens(name)
	if len(tokens) == 0 || skipLastTokens[tokens[len(tokens)-1]] && len(tokens) > 1 {
		return notSecretName
	}
	if isSecretKeyName(tokens) {
		return secretName
	}
	kind := notSecretName
	for _, t := range tokens {
		if isSecretToken(t) {
			return secretName
		}
		if pwdTokenRe.MatchString(t) && !nonSecretPWDTokens[t] {
			kind = pwdOnlyName
		}
	}
	return kind
}

// isSecretToken reports whether a token other than a PWD token marks a
// secret.
func isSecretToken(t string) bool {
	if secretTokens[t] {
		return true
	}
	for _, w := range secretWords {
		if strings.Contains(t, w) {
			return true
		}
	}
	return false
}

// isSecretKeyName accepts KEY only as the last token, alone or after a word
// that is not a lookup context: key, API_KEY, sshKey, but not CACHE_KEY or
// KEY_ID. A bare "key" often holds a secret in config files (WireGuard,
// Directus); in code, "key: key" is caught by repeatsName.
func isSecretKeyName(tokens []string) bool {
	n := len(tokens)
	if n == 0 || tokens[n-1] != "KEY" {
		return false
	}
	return n == 1 || !nonSecretKeyContext[tokens[n-2]]
}

// nameTokens splits a name on "_", ".", "-" and camelCase, in upper case.
func nameTokens(name string) []string {
	var tokens []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToUpper(string(cur)))
			cur = cur[:0]
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		switch {
		case r == '_' || r == '.' || r == '-':
			flush()
		case unicode.IsUpper(r) && i > 0 && unicode.IsLower(runes[i-1]):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	return tokens
}

// readValue reads the quoted value at the start of s. s must start with a
// quote. It stops at the end of the line and after maxValueLen bytes.
func readValue(s string) (string, bool) {
	q := s[0]
	for i := 1; i < len(s) && i <= maxValueLen+1; i++ {
		switch s[i] {
		case '\\':
			i++
		case '\n':
			return "", false
		case q:
			return s[1:i], true
		}
	}
	return "", false
}

// trimUnquoted removes trailing punctuation from an unquoted value that
// ends at the next whitespace.
func trimUnquoted(s string) string { return strings.TrimRight(s, ",;)}].`'\"") }

// isDummy reports whether v is an example word such as "value" or "password".
func isDummy(v string) bool { return dummyValues[strings.ToUpper(v)] }

// isReference reports whether v is a placeholder or a reference to a value
// kept elsewhere ({{ var }}, ${VAR}, $VAR, ...), not a value itself.
func isReference(v string) bool {
	if len(v) < 3 || strings.HasPrefix(v, "NONAA_") {
		return true
	}
	for _, ref := range []string{"{{", "${", "$(", "%(", "lookup(", "!vault"} {
		if strings.HasPrefix(v, ref) {
			return true
		}
	}
	return envVarRefRe.MatchString(v)
}

// envVarRefRe matches $NAME with an upper-case environment variable name.
// A value such as "$ecretP4ss" is a password, not a reference.
var envVarRefRe = regexp.MustCompile(`^\$[A-Z_][A-Z0-9_]*$`)

// IsSecretValue reports whether a value found by the key-name rule is a
// real value. It filters out references, type
// names, code expressions, YAML block markers and masked dummies.
func IsSecretValue(v string) bool {
	return isValueLike(v) && !dottedPathRe.MatchString(v)
}

// isValueLike reports whether v can be a value: no reference, type name,
// code expression, YAML block marker or masked dummy. Dotted paths are left
// to the caller.
func isValueLike(v string) bool {
	if isReference(v) || strings.HasPrefix(v, "<") || v == "|" || v == ">" || v == "|-" || v == ">-" {
		return false
	}
	if typeWords[strings.ToUpper(v)] || dummyValues[strings.ToUpper(v)] || strings.ContainsAny(v, "([{") {
		return false
	}
	if strings.Trim(v, "*xX.-_ ") == "" || !strings.ContainsFunc(v, isLetterOrDigit) {
		return false
	}
	return true
}

// repeatsName reports whether the value is the name or one of its parts,
// as in the Go code "key: key".
func repeatsName(a Assignment) bool {
	if strings.EqualFold(a.Value, a.Name) {
		return true
	}
	for _, t := range nameTokens(a.Name) {
		if strings.EqualFold(a.Value, t) {
			return true
		}
	}
	return false
}

func isLetterOrDigit(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

func set(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

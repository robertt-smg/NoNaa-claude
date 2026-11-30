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

// assignRe finds the name and operator of an assignment in these forms:
// KEY=value, export KEY=value, key: value, "key": "value", key="value",
// key := value, key => value. The value is read by readValue.
var assignRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.-])(?:export[ \t]+)?["']?([A-Za-z_][A-Za-z0-9_.-]{0,80})["']?[ \t]*(?::=|=>|=|:)[ \t]*`)

// secretTokens mark a name as secret when one of its tokens equals them.
// KEY is handled separately in isSecretKeyName, because "key" is so common
// in code (map keys, cache keys).
var secretTokens = set("SECRET", "SECRETS", "PASSWORD", "PASSWORDS", "PASSWD", "PASS", "PWD",
	"APIKEY", "TOKEN", "TOKENS", "JWT", "PRIVATE", "COOKIE", "TOTP", "SALT", "RECOVERY",
	"CREDENTIAL", "CREDENTIALS", "AUTH", "VAPID", "SEED", "SIGNING", "PASSPHRASE", "HMAC")

// secretWords mark a name as secret when a token contains them, for names
// written without separators such as "dbpassword".
var secretWords = []string{"PASSWORD", "PASSWD", "SECRET", "TOKEN", "APIKEY", "CREDENTIAL", "PRIVATEKEY", "PASSPHRASE"}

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

// dummyValues are words used as examples or settings, not secrets.
var dummyValues = set("VALUE", "VALUES", "SECRET", "PASSWORD", "PASSWD", "TOKEN", "KEY", "EXAMPLE",
	"SAMPLE", "DUMMY", "PLACEHOLDER", "REDACTED", "MASKED", "HIDDEN", "EMPTY", "READ", "WRITE",
	"CHANGEME", "TODO", "TBD", "XXX", "YOUR_KEY", "YOUR_TOKEN", "YOUR_PASSWORD", "YOUR_SECRET")

// typeWords are type names, not values: "password: string".
var typeWords = set("STRING", "STR", "INT", "BOOL", "BOOLEAN", "NUMBER", "ANY", "NONE", "NULL",
	"NIL", "UNDEFINED", "TRUE", "FALSE", "OBJECT", "BYTES", "[]BYTE", "*STRING", "OPTIONAL",
	"REQUIRED", "YES", "NO", "ON", "OFF")

var dottedPathRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)+$`)

// FindAssignments returns all assignments in text, secret or not.
func FindAssignments(text string) []Assignment {
	var out []Assignment
	for _, m := range assignRe.FindAllStringSubmatchIndex(text, -1) {
		name := text[m[2]:m[3]]
		if value, ok := readValue(text[m[1]:]); ok {
			out = append(out, Assignment{Name: name, Value: value})
		}
	}
	return out
}

// findKeyNameSecrets returns the values of assignments whose name marks a
// secret and whose value looks like a real value.
func findKeyNameSecrets(text string) []string {
	var out []string
	for _, a := range FindAssignments(text) {
		if IsSecretName(a.Name) && IsSecretValue(a.Value) && !repeatsName(a) {
			out = append(out, a.Value)
		}
	}
	return out
}

// IsSecretName reports whether a variable name marks its value as a secret.
func IsSecretName(name string) bool {
	tokens := nameTokens(name)
	if len(tokens) == 0 || skipLastTokens[tokens[len(tokens)-1]] && len(tokens) > 1 {
		return false
	}
	if isSecretKeyName(tokens) {
		return true
	}
	for _, t := range tokens {
		if secretTokens[t] {
			return true
		}
		for _, w := range secretWords {
			if strings.Contains(t, w) {
				return true
			}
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

// readValue reads a quoted or unquoted value at the start of s.
func readValue(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	if q := s[0]; q == '"' || q == '\'' {
		for i := 1; i < len(s); i++ {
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
	end := strings.IndexAny(s, " \t\r\n")
	if end < 0 {
		end = len(s)
	}
	value := strings.TrimRight(s[:end], ",;)}].`'\"")
	return value, value != ""
}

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
	if isReference(v) || strings.HasPrefix(v, "<") || v == "|" || v == ">" || v == "|-" || v == ">-" {
		return false
	}
	if typeWords[strings.ToUpper(v)] || dummyValues[strings.ToUpper(v)] || strings.ContainsAny(v, "([{") || dottedPathRe.MatchString(v) {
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

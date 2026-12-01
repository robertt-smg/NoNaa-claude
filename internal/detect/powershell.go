package detect

import "regexp"

// psEnvRe finds a PowerShell environment variable assignment such as
// $env:DB_PASSWORD = 'value'. assignRe reads "env" as the name there, so this
// is a separate search, and its results are added to those of assignRe.
var psEnvRe = regexp.MustCompile(`(?i)\$env:([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*`)

// psVarRe finds a variable such as $token, ${token} or $env:OTHER. In double
// quotes, PowerShell puts the variable's value there, so the written text is
// not the value. A "$" after a backtick is literal text.
var psVarRe = regexp.MustCompile("(?:^|[^`])\\$(?:\\{|[A-Za-z_])")

// maxPSValue limits how far a quoted value is read, so a long line without
// a closing quote is not read again for each match.
const maxPSValue = 1024

// findPSEnvAssignments returns the $env: assignments in text with a quoted
// value. An unquoted value is a command or a variable in PowerShell, never
// a literal.
func findPSEnvAssignments(text string) []Assignment {
	var out []Assignment
	for _, m := range psEnvRe.FindAllStringSubmatchIndex(text, -1) {
		value, ok := readPSValue(text[m[1]:])
		if !ok || text[m[1]] == '"' && psVarRe.MatchString(value) {
			continue // "$token" or "Bearer $token" is a reference
		}
		out = append(out, Assignment{Name: text[m[2]:m[3]], Value: value})
	}
	return out
}

// readPSValue reads the quoted PowerShell string at the start of s, as it
// is written. In both quote types, two quotes stand for one; in double
// quotes, the backtick escapes the next character too. It stops at the end
// of the line.
func readPSValue(s string) (string, bool) {
	if s == "" || s[0] != '"' && s[0] != '\'' {
		return "", false
	}
	q := s[0]
	for i := 1; i < len(s) && i <= maxPSValue; i++ {
		switch c := s[i]; {
		case c == '\n':
			return "", false
		case q == '"' && c == '`':
			i++
		case c == q && i+1 < len(s) && s[i+1] == q:
			i++
		case c == q:
			return s[1:i], true
		}
	}
	return "", false
}

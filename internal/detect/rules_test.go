package detect

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/regexp"
)

// kv joins a name and a value at run time, so this file holds no text that
// looks like a real assignment of a secret.
func kv(name, op, value string) string { return name + op + value }

func findValues(t *testing.T, text string) []string {
	t.Helper()
	var out []string
	for _, f := range newTestDetector(t).Find(text) {
		out = append(out, f.Value)
	}
	return out
}

// base64JWT returns a base64-encoded JWT. With padded false, its length
// needs no "=" at the end.
func base64JWT(padded bool) string {
	head := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	jwt := head + "." + strings.Repeat("Qx7pZ2", 20) + "." + strings.Repeat("k9Wm", 12)
	for (len(jwt)%3 != 0) == !padded {
		jwt += "x"
	}
	return base64.StdEncoding.EncodeToString([]byte(jwt))
}

func TestBase64JWTIsFoundWhole(t *testing.T) {
	padded, plain := base64JWT(true), base64JWT(false)
	if !strings.HasSuffix(padded, "=") || strings.HasSuffix(plain, "=") {
		t.Fatal("test tokens have the wrong padding")
	}
	wrap := func(token string, width int, eol string) (text string, lines []string) {
		for ; len(token) > width; token = token[width:] {
			lines = append(lines, token[:width])
		}
		lines = append(lines, token)
		return strings.Join(lines, eol), lines
	}
	wrapped76, lines76 := wrap(plain, 76, "\n")
	wrapped64, lines64 := wrap(padded, 64, "\r\n")
	full2, lines2 := wrap(plain[:2*76], 76, "\n")
	for name, c := range map[string]struct {
		text    string
		want    []string
		notWant string
	}{
		"padded":             {"data " + padded + " end", []string{padded}, ""},
		"next line":          {"data " + plain + "\nallow_null: 1", []string{plain}, "allow_null"},
		"next line is false": {"x," + plain + "\nfalse,1", []string{plain}, "false"},
		"next line, CRLF":    {"data " + plain + "\r\nDEBUG_FALSE=1", []string{plain}, "DEBUG_FALSE"},
		"after a name":       {"JWT_B64=" + plain + "\nhello_world", []string{plain}, "hello_world"},
		"wrapped at 76":      {wrapped76 + "\n", lines76, ""},
		"wrapped at 64":      {"-----\r\n" + wrapped64 + "\r\n-----", lines64, ""},
		// A carriage return alone, as in progress output.
		"lone CR": {"data " + plain + "\rprogress_bar 50%", []string{plain}, "progress_bar"},
		// The last line of the token is full, and text follows.
		"full last line, word": {full2 + "\npassword_hash: x", lines2, "password_hash"},
		"full last line, PEM":  {full2 + "\n-----END CERTIFICATE-----", lines2, "-----END"},
	} {
		got := findValues(t, c.text)
		for _, want := range c.want {
			if !slices.Contains(got, want) {
				t.Errorf("%s: part of %d characters not found; value lengths: %v", name, len(want), lengths(got))
			}
		}
		for _, v := range got {
			if c.notWant != "" && strings.Contains(v, c.notWant) || strings.ContainsAny(v, "\r\n") {
				t.Errorf("%s: a value takes text from the next line", name)
			}
			// The mask replaces values as substrings of the text.
			if !strings.Contains(c.text, v) {
				t.Errorf("%s: a value of %d characters is not in the text", name, len(v))
			}
		}
	}
}

func lengths(values []string) []int {
	out := make([]int, len(values))
	for i, v := range values {
		out[i] = len(v)
	}
	return out
}

func TestMatchLines(t *testing.T) {
	full, tail := strings.Repeat("a", 76), "bB1"+strings.Repeat("b", 17)
	for name, c := range map[string]struct {
		match string
		want  []string
	}{
		"one line":                 {full + "x", []string{full + "x"}},
		"wrapped":                  {full + "\n" + full + "\n" + tail, []string{full, full, tail}},
		"wrapped, \rLF":            {full + "\r\n" + tail, []string{full, tail}},
		"wrapped, padded":          {full + "\nbbbb==", []string{full, "bbbb=="}},
		"text after the last line": {full + "\n" + tail + "\nnext", []string{full, tail}},
		"longer next line":         {full + "\n" + full + "x1B", []string{full}},
		"no wrap width":            {tail + "\nnext", []string{tail}},
		"word after a full line":   {full + "\npassword_hash", []string{full}},
		"upper case after a full":  {full + "\n-----END", []string{full}},
		"empty line":               {full + "\n\n" + tail, []string{full}},
		"second short line":        {full + "\n" + tail + "\n" + tail, []string{full, tail}},
		"mixed case word":          {full + "\nContent-Type", []string{full}},
		"lower case and digits":    {full + "\nsha256sum", []string{full}},
		"lone \r":                  {full + "x" + "\r" + tail, []string{full + "x"}},
		"\r, \r, LF":               {full + "\r\r\n" + tail, []string{full}},
	} {
		if got := matchLines(c.match); !slices.Equal(got, c.want) {
			t.Errorf("%s: line lengths %v, want %v", name, lengths(got), lengths(c.want))
		}
	}
}

// matchLines fits the regex of jwt-base64. A new rule with named groups
// needs a look at how its match becomes the secret.
func TestWholeMatchRules(t *testing.T) {
	newTestDetector(t)
	if len(wholeMatchRules) != 1 || !wholeMatchRules["jwt-base64"] {
		t.Errorf("rules with named groups and no secret group: %v, want only jwt-base64", wholeMatchRules)
	}
}

func TestAllowCommentDoesNotTurnRulesOff(t *testing.T) {
	pat := "ghp_" + fakeHex64[:36]
	if got := findValues(t, "x "+pat+" # gitleaks:allow"); !slices.Contains(got, pat) {
		t.Errorf("token on a line with an allow comment not found; value lengths: %v", lengths(got))
	}
}

func TestLineAllowlistStillApplies(t *testing.T) {
	value := fakeHex64[:18]
	imported := "import { token, " + value + " } from 'cfg'"
	if got := findValues(t, imported); slices.Contains(got, value) {
		t.Errorf("import line: %q found, but the line allowlist must allow it", value)
	}
	assigned := kv("api_token", " = ", `"`+value+`"`)
	if got := findValues(t, assigned); !slices.Contains(got, value) {
		t.Errorf("assignment not found: lengths %v", lengths(got))
	}
}

func TestSplitAllowlists(t *testing.T) {
	newTestDetector(t)
	for id, rule := range glConfig.Rules {
		for _, a := range rule.Allowlists {
			if a.MatchCondition == config.AllowlistMatchAnd && len(a.Paths) > 0 {
				t.Errorf("rule %s keeps an allowlist that needs a path", id)
			}
			if canSplit(a) {
				t.Errorf("rule %s keeps an allowlist that can be split", id)
			}
		}
	}

	re := func(s string) *regexp.Regexp { return regexp.MustCompile(s) }
	for name, c := range map[string]struct {
		a    config.Allowlist
		want bool
	}{
		"two plain regexes":      {config.Allowlist{Regexes: []*regexp.Regexp{re(`abc`), re(`def`)}}, true},
		"flag in the last regex": {config.Allowlist{Regexes: []*regexp.Regexp{re(`abc`), re(`(?i)def`)}}, true},
		"flag in a group":        {config.Allowlist{Regexes: []*regexp.Regexp{re(`(?i:abc)`), re(`def`)}}, true},
		// Joined as (?:(?i)abc|def), the flag also applies to def.
		"bare flag before the last": {config.Allowlist{Regexes: []*regexp.Regexp{re(`(?i)abc`), re(`def`)}}, false},
		"one regex":                 {config.Allowlist{Regexes: []*regexp.Regexp{re(`abc`)}}, false},
		"with a path":               {config.Allowlist{Regexes: []*regexp.Regexp{re(`abc`), re(`def`)}, Paths: []*regexp.Regexp{re(`x`)}}, false},
		"AND condition":             {config.Allowlist{MatchCondition: config.AllowlistMatchAnd, Regexes: []*regexp.Regexp{re(`abc`), re(`def`)}}, false},
	} {
		if got := canSplit(&c.a); got != c.want {
			t.Errorf("%s: canSplit = %v, want %v", name, got, c.want)
		}
	}
}

func TestLongValues(t *testing.T) {
	values := func(text string) []string {
		var out []string
		for _, a := range FindAssignments(text) {
			out = append(out, a.Value)
		}
		return out
	}
	longest := strings.Repeat("a1", maxValueLen/2)
	if got := values(kv("pw", "=", `"`+longest+`"`)); !slices.Contains(got, longest) {
		t.Errorf("quoted value of %d characters not read", len(longest))
	}
	if got := values(kv("pw", "=", `"`+longest+`x"`)); len(got) != 0 {
		t.Errorf("quoted value of %d characters read: lengths %v", len(longest)+1, lengths(got))
	}

	// In text without blanks, a value ends at the first separator.
	filler := strings.Repeat("&page=1", 2*maxValueLen/7)
	url := "https://x.example/?a=1" + kv("&token", "=", fakeRand) + filler
	if got := findKeyNameSecrets(url); !slices.Equal(got, []string{fakeRand}) {
		t.Errorf("long URL: lengths %v, want only the value of %d characters", lengths(got), len(fakeRand))
	}
	// Without a separator, the value is cut at maxValueLen.
	run := kv("pw", "=", strings.Repeat("a1", maxValueLen))
	if got := values(run); len(got) != 1 || len(got[0]) != maxValueLen {
		t.Errorf("long run: lengths %v, want [%d]", lengths(got), maxValueLen)
	}
	// With a blank nearby, the value runs to the blank, as before.
	near := kv("pw", "=", fakeRand+"&x=1") + " end"
	if got := values(near); !slices.Contains(got, fakeRand+"&x=1") {
		t.Errorf("value before a blank: %q", got)
	}
}

// TestFindCostOnLongLines guards the cost of Find on text that made it
// quadratic: code without blanks and many findings on one line. Before the
// fixes, these inputs took from 5 seconds to minutes. The limit is wide
// for slow CI machines.
func TestFindCostOnLongLines(t *testing.T) {
	const size = 256 << 10
	distinct := func() string {
		var b strings.Builder
		for i := 0; b.Len() < size; i++ {
			b.WriteString(kv("TOKEN", "=", fmt.Sprintf("'%x' ", sha256.Sum256([]byte(fmt.Sprint(i))))))
		}
		return b.String()
	}
	repeat := func(unit string) string { return strings.Repeat(unit, size/len(unit)) }
	d := newTestDetector(t)
	for name, text := range map[string]string{
		"minified JS":         repeat("function(e){return{" + kv("token", ":", "e.a") + "}},"),
		"minified JS headers": repeat("a.headers={" + kv("authorization", ":", "t") + "," + kv("token", ":", "r") + "};"),
		"JS in long lines":    repeat(strings.Repeat("{"+kv("token", ":", "e.a9")+"},", 250) + "\n"),
		"long values":         repeat(strings.Repeat(kv("token", ":", "e_a9")+",", 300) + "\n"),
		"token bytes only":    repeat(kv("token", "=", "a9") + "="),
		"values, no blanks":   repeat(kv("token", ":", "e_a9") + ","),
		"distinct secrets":    distinct()[:size/2],
		"escaped line breaks": repeat(kv(`\ntoken`, ":", fakeRand)),
	} {
		start := time.Now()
		d.Find(text)
		if took := time.Since(start); took > 15*time.Second {
			t.Errorf("%s: Find took %s for %d KB", name, took.Round(time.Millisecond), len(text)>>10)
		} else {
			t.Logf("%s: %s", name, took.Round(time.Millisecond))
		}
	}
}

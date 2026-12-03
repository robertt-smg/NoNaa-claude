// Package detect finds secret values in text. It combines the gitleaks
// default rules, the NoNaa rules in nonaa.toml and the key-name rule.
package detect

import (
	"container/list"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/rs/zerolog"
	"github.com/spf13/viper"
	"github.com/zricethezav/gitleaks/v8/config"
	gldetect "github.com/zricethezav/gitleaks/v8/detect"
	"github.com/zricethezav/gitleaks/v8/logging"
	"github.com/zricethezav/gitleaks/v8/regexp"
)

//go:embed nonaa.toml
var nonaaRules string

// Finding is one secret value and the rule that found it.
type Finding struct {
	RuleID string
	Value  string
}

// Detector finds secrets. It is safe for concurrent use.
type Detector struct {
	mu    sync.Mutex
	gl    *gldetect.Detector
	state atomic.Pointer[detectorState]
}

// detectorState holds the user lists and the findings cache for them. A new
// list gives a new state with an empty cache, so a Find that started with
// the old lists can't store its result in the new cache.
type detectorState struct {
	cache *lruCache
	mask  []string        // user words, always masked
	never map[string]bool // values that are never masked
	// neverCompact holds the never entries without blanks and "-", for
	// card numbers and IBANs, which can be written in several ways.
	neverCompact map[string]bool
}

// UserWordRuleID is the rule ID of the user's own words.
const UserWordRuleID = "nonaa-user-word"

// SetLists sets the user's words to mask and values never to mask, and
// clears the findings cache. It is safe while Find runs.
func (d *Detector) SetLists(mask, never []string) {
	st := &detectorState{cache: newLRU(8192), mask: append([]string(nil), mask...),
		never: map[string]bool{}, neverCompact: map[string]bool{}}
	for _, v := range never {
		st.never[v] = true
		st.neverCompact[compactNumber(v)] = true
	}
	d.state.Store(st)
}

var (
	configOnce sync.Once
	configErr  error
	glConfig   config.Config
	// wholeMatchRules: see findWholeMatchRules.
	wholeMatchRules map[string]bool
)

// New returns a Detector with the gitleaks default rules plus the NoNaa rules.
func New() (*Detector, error) {
	configOnce.Do(loadConfig)
	if configErr != nil {
		return nil, configErr
	}
	gl := gldetect.NewDetector(glConfig)
	gl.MaxDecodeDepth = 0
	// A "gitleaks:allow" comment on a line must not turn the rules off.
	gl.IgnoreGitleaksAllow = true
	d := &Detector{gl: gl}
	d.SetLists(nil, nil)
	return d, nil
}

// loadConfig builds the gitleaks config once. gitleaks extends the default
// config through the global viper instance and a global depth counter, so
// it must not run twice.
func loadConfig() {
	// gitleaks logs found secrets at debug level. NoNaa must never log them.
	logging.Logger = zerolog.Nop()

	viper.SetConfigType("toml")
	if err := viper.ReadConfig(strings.NewReader(nonaaRules)); err != nil {
		configErr = fmt.Errorf("detect: read nonaa.toml: %w", err)
		return
	}
	var vc config.ViperConfig
	if err := viper.Unmarshal(&vc); err != nil {
		configErr = fmt.Errorf("detect: parse nonaa.toml: %w", err)
		return
	}
	glConfig, configErr = vc.Translate()
	if configErr != nil {
		configErr = fmt.Errorf("detect: build rules: %w", configErr)
		return
	}
	wholeMatchRules = findWholeMatchRules(glConfig)
	configErr = splitAllowlists(&glConfig)
}

// findWholeMatchRules notes the rules whose regex has named groups and no
// secret group. For them, gitleaks takes the first group that is not empty
// as the secret. For jwt-base64 that is a 10-character marker inside the
// token, so Find takes the secret from the whole match instead.
func findWholeMatchRules(cfg config.Config) map[string]bool {
	out := map[string]bool{}
	for id, rule := range cfg.Rules {
		if rule.Regex != nil && rule.SecretGroup == 0 && hasNamedGroup(rule.Regex) {
			out[id] = true
		}
	}
	return out
}

// escapedJWTRuleID is the NoNaa rule for a base64 JWT after an escaped line
// break in a JSON string. Its secret can hold escaped line breaks.
const escapedJWTRuleID = "nonaa-jwt-base64-escaped"

// wrapWidths are the line lengths of wrapped base64: PEM and MIME.
var wrapWidths = map[int]bool{64: true, 76: true}

// Other wrap widths are accepted in this range.
const minWrapWidth, maxWrapWidth = 40, 120

// tokenStart is the base64 form of "eyJ", the start of each JWT part.
const tokenStart = "ZXlK"

// lineBreakRe matches one line break. A carriage return alone counts too,
// as in progress output.
var lineBreakRe = regexp.MustCompile(`\r\n|\r|\n`)

// escapedBreakRe matches a line break that is escaped one or more times, as
// in a JSON string inside a JSON string.
var escapedBreakRe = regexp.MustCompile(`(?:\\+[rn])+`)

// minPartLen is the minimum length of a token part between escaped line
// breaks that becomes a value of its own.
const minPartLen = 20

// matchLines returns the secret parts of a match that can span lines, one
// part for each line, plus the parts of a line with escaped line breaks.
// The regex of jwt-base64 also takes text from the next
// lines, and that text is part of the token only if the token is wrapped.
// Each part is a substring of match.
func matchLines(match string) []string {
	lines := lineBreakRe.Split(match, -1)
	var out []string
	for len(lines) > 0 {
		n := tokenLineCount(lines)
		for _, line := range lines[:n] {
			out = append(out, line)
			out = append(out, escapedParts(line)...)
		}
		// A later line that starts like a token is a second token, as in
		// a list with one token on each line.
		lines = lines[n:]
		for len(lines) > 0 && !(strings.HasPrefix(lines[0], tokenStart) && len(lines[0]) >= minWrapWidth) {
			lines = lines[1:]
		}
	}
	return out
}

// escapedParts returns the parts of line between escaped line breaks that
// have an upper-case letter, a lower-case letter and a digit. A name such
// as DATABASE_URL= after the break is no part. The line itself stays a value and masks the token at
// this place. The parts mask the token where it stands without the escapes.
func escapedParts(line string) []string {
	if !strings.Contains(line, `\`) {
		return nil
	}
	var out []string
	for _, part := range escapedBreakRe.Split(line, -1) {
		if part != line && len(part) >= minPartLen && hasUpperAndLower(part) && strings.ContainsAny(part, "0123456789") {
			out = append(out, part)
		}
	}
	return out
}

// tokenLineCount returns how many of lines belong to the token that starts
// in lines[0]. The first line always counts. A next line counts only while
// the lines before it have the wrap width, and it looks like base64: a
// word such as "password_hash" or a line of "-" after a full line is
// ordinary text.
func tokenLineCount(lines []string) int {
	width := wrapWidth(lines)
	if width == 0 {
		return 1
	}
	n := 1
	for ; n < len(lines); n++ {
		if n > 1 && len(lines[n-1]) != width {
			break
		}
		if line := lines[n]; len(line) == width && !hasUpperAndLower(line) || len(line) != width && !isBase64Tail(line, width) {
			break
		}
	}
	return n
}

// wrapWidth returns the line length of the wrapped token in lines, or 0 if
// the token isn't wrapped. A first line of 64 or 76 characters gives the
// width. Otherwise the second line gives it, if a third line follows: the
// first line can be shorter, as after "KEY=".
func wrapWidth(lines []string) int {
	first := len(lines[0])
	if wrapWidths[first] {
		return first
	}
	if len(lines) < 3 {
		return 0
	}
	if w := len(lines[1]); w >= minWrapWidth && w <= maxWrapWidth && first <= w {
		return w
	}
	return 0
}

// isBase64Tail reports whether line can be the short last line of wrapped
// base64: it ends with padding, or it has an upper-case letter, a
// lower-case letter and a digit. A tail without them stays unmasked, which
// shows only a few characters of the signature.
func isBase64Tail(line string, width int) bool {
	if len(line) > width {
		return false
	}
	if strings.HasSuffix(line, "=") {
		return true
	}
	return hasUpperAndLower(line) && strings.ContainsAny(line, "0123456789")
}

// hasUpperAndLower reports whether line has an upper-case and a lower-case
// letter. A full line of base64 has both; a line of "-" or of hex has not.
func hasUpperAndLower(line string) bool {
	return strings.ContainsAny(line, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") &&
		strings.ContainsAny(line, "abcdefghijklmnopqrstuvwxyz")
}

func hasNamedGroup(re *regexp.Regexp) bool {
	for _, name := range re.SubexpNames() {
		if name != "" {
			return true
		}
	}
	return false
}

// bareFlagRe matches an inline flag without a group of its own, such as
// "(?i)". The match is by text, so an escaped "\(?i\)" counts too; that
// only keeps an allowlist unsplit.
var bareFlagRe = regexp.MustCompile(`\(\?[a-zA-Z-]+\)`)

// canSplit reports whether the regexes of an allowlist give the same result
// alone as joined. gitleaks joins them as (?:a|b), and a bare inline flag
// in a also applies to b.
func canSplit(a *config.Allowlist) bool {
	if a.MatchCondition != config.AllowlistMatchOr || len(a.Regexes) < 2 || len(a.Paths) > 0 || len(a.Commits) > 0 {
		return false
	}
	for _, re := range a.Regexes[:len(a.Regexes)-1] {
		if bareFlagRe.MatchString(re.String()) {
			return false
		}
	}
	return true
}

// splitAllowlists makes the rule allowlists cheap on long lines. gitleaks
// checks a "line" allowlist once for each finding, against the whole line,
// and joins its regexes into one pattern. On a long line with many findings,
// such as minified JSON, this cost grows with the square of the line length.
//
//   - An allowlist with the AND condition and a path or a commit can never
//     apply, because NoNaa scans text without a path or a commit. It is
//     removed.
//   - An allowlist with the OR condition and more than one regex becomes one
//     allowlist for each regex, if canSplit allows it. The result is the
//     same, and Go can then skip to the literal start of each regex, such
//     as "import".
func splitAllowlists(cfg *config.Config) error {
	for id, rule := range cfg.Rules {
		var out []*config.Allowlist
		for _, a := range rule.Allowlists {
			switch {
			case a.MatchCondition == config.AllowlistMatchAnd && (len(a.Paths) > 0 || len(a.Commits) > 0):
				continue
			case canSplit(a):
				for i, re := range a.Regexes {
					part := &config.Allowlist{
						Description: a.Description,
						RegexTarget: a.RegexTarget,
						Regexes:     []*regexp.Regexp{re},
					}
					if i == 0 {
						// The stop words check the secret, not the line.
						part.StopWords = a.StopWords
					}
					if err := part.Validate(); err != nil {
						return fmt.Errorf("detect: split allowlist of %s: %w", id, err)
					}
					out = append(out, part)
				}
			default:
				out = append(out, a)
			}
		}
		rule.Allowlists = out
		cfg.Rules[id] = rule
	}
	return nil
}

// Find returns the distinct secret values in text. Results are cached by a
// hash of the text, because each request repeats the whole conversation.
func (d *Detector) Find(text string) []Finding {
	if len(text) < 3 {
		return nil
	}
	st := d.state.Load()
	key := sha256.Sum256([]byte(text))
	if f, ok := st.cache.get(key); ok {
		return f
	}

	seen := map[string]bool{}
	var findings []Finding
	keep := func(rule, value string) {
		if seen[value] || st.never[value] ||
			(rule == CreditCardRuleID || rule == IBANRuleID) && st.neverCompact[compactNumber(value)] {
			return
		}
		seen[value] = true
		findings = append(findings, Finding{RuleID: rule, Value: value})
	}
	add := func(rule, value string) {
		if !isReference(value) && !isDummy(value) && strings.TrimSpace(value) != "" {
			keep(rule, value)
		}
	}

	d.mu.Lock()
	glFindings := d.gl.DetectString(text)
	d.mu.Unlock()
	for _, f := range glFindings {
		switch {
		case wholeMatchRules[f.RuleID]:
			for _, line := range matchLines(f.Match) {
				add(f.RuleID, line)
			}
		case f.RuleID == escapedJWTRuleID:
			for _, line := range matchLines(f.Secret) {
				add(f.RuleID, line)
			}
		default:
			add(f.RuleID, f.Secret)
		}
	}
	for _, v := range findKeyNameSecrets(text) { // already filtered
		add(KeyNameRuleID, v)
	}
	for _, v := range findCookieSecrets(text) {
		add(CookieRuleID, v)
	}
	for _, v := range findCreditCards(text) {
		add(CreditCardRuleID, v)
	}
	for _, v := range findIBANs(text) {
		add(IBANRuleID, v)
	}
	// The user's own words skip the filters for examples and references:
	// the user listed them on purpose.
	for _, w := range st.mask {
		if containsWord(text, w) {
			keep(UserWordRuleID, w)
		}
	}

	st.cache.put(key, findings)
	return findings
}

// lruCache is a small fixed-size LRU cache of findings.
type lruCache struct {
	mu    sync.Mutex
	max   int
	order *list.List
	items map[[32]byte]*list.Element
}

type lruEntry struct {
	key      [32]byte
	findings []Finding
}

func newLRU(max int) *lruCache {
	return &lruCache{max: max, order: list.New(), items: map[[32]byte]*list.Element{}}
}

func (c *lruCache) get(key [32]byte) ([]Finding, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[key]; ok {
		c.order.MoveToFront(e)
		return e.Value.(*lruEntry).findings, true
	}
	return nil, false
}

func (c *lruCache) put(key [32]byte, findings []Finding) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[key]; ok {
		e.Value.(*lruEntry).findings = findings
		c.order.MoveToFront(e)
		return
	}
	c.items[key] = c.order.PushFront(&lruEntry{key: key, findings: findings})
	if c.order.Len() > c.max {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(*lruEntry).key)
	}
}

// containsWord reports whether w occurs in text. A word shorter than
// vault.MinGlobalLen (8) must stand as a whole word, so "dev" is not found
// in "devDependencies"; a longer word is found anywhere, as each value of
// that length is masked anywhere.
func containsWord(text, w string) bool {
	if len(w) >= 8 {
		return strings.Contains(text, w)
	}
	for i := 0; ; {
		j := strings.Index(text[i:], w)
		if j < 0 {
			return false
		}
		start := i + j
		end := start + len(w)
		before, _ := utf8.DecodeLastRuneInString(text[:start])
		after, _ := utf8.DecodeRuneInString(text[end:])
		if (start == 0 || !isWordChar(before)) && (end == len(text) || !isWordChar(after)) {
			return true
		}
		i = start + 1
	}
}

func isWordChar(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

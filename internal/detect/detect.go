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
	cache *lruCache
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
	return &Detector{gl: gl, cache: newLRU(8192)}, nil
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

// wrapWidths are the line lengths of wrapped base64: PEM and MIME.
var wrapWidths = map[int]bool{64: true, 76: true}

// matchLines returns the secret parts of a match that can span lines, one
// part for each line. The first line is always a part. The regex of
// jwt-base64 also takes text from the next lines, and that text is part of
// the token only if the token is wrapped. So a next line counts only while
// all lines before it have the same wrap width. A shorter last line must
// also look like base64, because a word such as "password_hash" on the line
// after a full line is ordinary text. Each part is a substring of match.
func matchLines(match string) []string {
	lines := lineBreakRe.Split(match, -1)
	width := len(lines[0])
	out := []string{lines[0]}
	for i := 1; i < len(lines) && wrapWidths[width] && len(lines[i-1]) == width; i++ {
		if len(lines[i]) != width && !isBase64Tail(lines[i], width) {
			break
		}
		out = append(out, lines[i])
	}
	return out
}

// lineBreakRe matches one line break. A carriage return alone counts too,
// as in progress output.
var lineBreakRe = regexp.MustCompile(`\r\n|\r|\n`)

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
	return strings.ContainsAny(line, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") &&
		strings.ContainsAny(line, "abcdefghijklmnopqrstuvwxyz") &&
		strings.ContainsAny(line, "0123456789")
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
	key := sha256.Sum256([]byte(text))
	if f, ok := d.cache.get(key); ok {
		return f
	}

	seen := map[string]bool{}
	var findings []Finding
	add := func(rule, value string) {
		if seen[value] || isReference(value) || isDummy(value) || strings.TrimSpace(value) == "" {
			return
		}
		seen[value] = true
		findings = append(findings, Finding{RuleID: rule, Value: value})
	}

	d.mu.Lock()
	glFindings := d.gl.DetectString(text)
	d.mu.Unlock()
	for _, f := range glFindings {
		if !wholeMatchRules[f.RuleID] {
			add(f.RuleID, f.Secret)
			continue
		}
		for _, line := range matchLines(f.Match) {
			add(f.RuleID, line)
		}
	}
	for _, v := range findKeyNameSecrets(text) { // already filtered
		add(KeyNameRuleID, v)
	}
	for _, v := range findCookieSecrets(text) {
		add(CookieRuleID, v)
	}

	d.cache.put(key, findings)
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

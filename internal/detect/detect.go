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
)

// New returns a Detector with the gitleaks default rules plus the NoNaa rules.
func New() (*Detector, error) {
	configOnce.Do(loadConfig)
	if configErr != nil {
		return nil, configErr
	}
	gl := gldetect.NewDetector(glConfig)
	gl.MaxDecodeDepth = 0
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
	}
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
		add(f.RuleID, f.Secret)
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

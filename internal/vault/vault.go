// Package vault maps secret values to stable placeholders and back.
//
// A placeholder is "NONAA_" plus 10 base32 characters of an HMAC-SHA256 of
// the value. The HMAC key is random per PC, so the same value always gives the
// same placeholder on this PC (prompt caching keeps working), but the
// placeholder reveals nothing about the value.
//
// The map lives in memory only. Each request carries the full conversation
// with the real values, so the map refills itself after a restart.
package vault

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	// Prefix starts every placeholder.
	Prefix = "NONAA_"
	// PlaceholderLen is the length of a placeholder.
	PlaceholderLen = len(Prefix) + 10
	// MinGlobalLen is the minimum value length for replacement everywhere,
	// also inside other words.
	MinGlobalLen = 8
	// MinWordLen is the minimum length of a short value that is replaced in
	// every string, but only as a whole word (see MaskWords) and only if it
	// looks random (see Spreadable). Other short values are replaced only in
	// the string where a rule found them.
	MinWordLen = 4
	keyLen     = 32
)

// Pattern matches a placeholder.
var Pattern = regexp.MustCompile(`NONAA_[A-Z2-7]{10}`)

// Vault holds the placeholder map. It is safe for concurrent use.
type Vault struct {
	key []byte

	mu       sync.RWMutex
	byPH     map[string]string // placeholder -> value
	byValue  map[string]string // value -> placeholder
	restored map[string]bool   // values that Unmask put back into responses
	global   *strings.Replacer // values >= MinGlobalLen; nil if stale
	// never holds values that the user listed in never-mask.txt. They are
	// not masked any more, but their placeholders stay known, so placeholders
	// already in the conversation still turn back into the value.
	never map[string]bool
	// neverNumbers holds the never entries that can be a card number or an
	// IBAN, without blanks and "-" (see numberKey).
	neverNumbers map[string]bool
}

// New returns an empty vault that uses key for the HMAC.
func New(key []byte) *Vault {
	return &Vault{key: key, byPH: map[string]string{}, byValue: map[string]string{}, restored: map[string]bool{},
		never: map[string]bool{}}
}

// Key returns the HMAC key. The proxy uses it to prove its identity.
func (v *Vault) Key() []byte { return v.key }

// LoadOrCreateKey reads the HMAC key from path, or creates a new random key
// there with owner-only permissions.
func LoadOrCreateKey(path string) ([]byte, error) {
	if key, err := os.ReadFile(path); err == nil {
		if len(key) != keyLen {
			return nil, errors.New("vault: key file has the wrong length: " + path)
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, keyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Write a temp file, then hard-link it into place. Link fails if another
	// process created the key first; then that key wins and is read back.
	tmp, err := os.CreateTemp(filepath.Dir(path), "key-*.tmp")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(key); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return LoadOrCreateKey(path)
		}
		return nil, err
	}
	return key, nil
}

// Add registers value and returns its placeholder.
func (v *Vault) Add(value string) string {
	v.mu.RLock()
	ph, ok := v.byValue[value]
	v.mu.RUnlock()
	if ok {
		return ph
	}
	ph = v.placeholder(value)
	v.mu.Lock()
	v.byValue[value] = ph
	v.byPH[ph] = value
	if len(value) >= MinGlobalLen {
		v.global = nil
	}
	v.mu.Unlock()
	return ph
}

// SetNever sets the values that are never masked, as listed by the user.
// It replaces the earlier set.
func (v *Vault) SetNever(values []string) {
	never := make(map[string]bool, len(values))
	numbers := map[string]bool{}
	for _, value := range values {
		never[value] = true
		if key, ok := numberKey(value); ok {
			numbers[key] = true
		}
	}
	v.mu.Lock()
	v.never = never
	v.neverNumbers = numbers
	v.global = nil
	v.mu.Unlock()
}

func (v *Vault) isNever(value string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.isNeverLocked(value)
}

// isNeverLocked reports whether value is never masked; v.mu must be held.
func (v *Vault) isNeverLocked(value string) bool {
	if v.never[value] {
		return true
	}
	key, ok := numberKey(value)
	return ok && v.neverNumbers[key]
}

// numberKey returns value without blanks and "-" if it can be a card number
// or an IBAN: 14 to 34 digits and upper-case letters. So one never entry
// covers every way of writing the number.
func numberKey(value string) (string, bool) {
	key := strings.NewReplacer(" ", "", "-", "").Replace(value)
	if len(key) < 14 || len(key) > 34 {
		return "", false
	}
	for i := 0; i < len(key); i++ {
		if c := key[i]; (c < '0' || c > '9') && (c < 'A' || c > 'Z') {
			return "", false
		}
	}
	return key, true
}

// MaskGlobal replaces every known value of MinGlobalLen or more characters
// in s with its placeholder. Longer values win over values they contain.
func (v *Vault) MaskGlobal(s string) string {
	v.mu.RLock()
	r := v.global
	v.mu.RUnlock()
	if r == nil {
		r = v.buildGlobal()
	}
	return r.Replace(s)
}

// MaskRestored masks the short values that Unmask has put back into answers
// and that look random (see Spreadable), as whole words. They come back in
// assistant text, tool input, compaction summaries and subagent results.
// Longer values are covered by MaskGlobal.
func (v *Vault) MaskRestored(s string) string {
	v.mu.RLock()
	var values []string
	for value := range v.restored {
		if len(value) < MinGlobalLen && Spreadable(value) {
			values = append(values, value)
		}
	}
	v.mu.RUnlock()
	return v.MaskWords(s, values)
}

// Spreadable reports whether a short value may be masked outside the string
// where a rule found it. It must have MinWordLen characters or more and mix
// at least two of letters, digits and symbols, like "s3cr3t" or "Pa$$".
// Ordinary words such as "test", "github" or "bearer" are masked only where
// a rule finds them; masking them everywhere would damage the conversation.
func Spreadable(value string) bool {
	if len(value) >= MinGlobalLen {
		return true
	}
	if utf8.RuneCountInString(value) < MinWordLen {
		return false
	}
	var letters, digits, symbols bool
	for _, r := range value {
		switch {
		case unicode.IsLetter(r):
			letters = true
		case unicode.IsDigit(r):
			digits = true
		case r == '-' || r == '_' || r == '.' || unicode.IsSpace(r):
			// Separators in names like "my_app" or "v1.2", not symbols.
		default:
			symbols = true
		}
	}
	classes := 0
	for _, has := range []bool{letters, digits, symbols} {
		if has {
			classes++
		}
	}
	return classes >= 2
}

// MaskWords replaces each value where it stands as a whole word: the
// characters next to it are not letters, digits or "_". So "dev" is masked
// in "password is dev" but not in "devDependencies". Placeholders consist of
// word characters, so a value never matches inside one.
func (v *Vault) MaskWords(s string, values []string) string {
	if len(values) == 0 {
		return s
	}
	values = append([]string(nil), values...)
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	for _, value := range values {
		if value != "" && strings.Contains(s, value) && !v.isNever(value) {
			s = replaceWord(s, value, v.Add(value))
		}
	}
	return s
}

func replaceWord(s, value, ph string) string {
	var b strings.Builder
	i := 0
	for {
		j := strings.Index(s[i:], value)
		if j < 0 {
			break
		}
		j += i
		end := j + len(value)
		if isWordBoundary(s, j, end) {
			b.WriteString(s[i:j])
			b.WriteString(ph)
			i = end
			continue
		}
		b.WriteString(s[i : j+1])
		i = j + 1
	}
	b.WriteString(s[i:])
	return b.String()
}

func isWordBoundary(s string, start, end int) bool {
	if start > 0 {
		if r, _ := utf8.DecodeLastRuneInString(s[:start]); isWordRune(r) {
			return false
		}
	}
	if end < len(s) {
		if r, _ := utf8.DecodeRuneInString(s[end:]); isWordRune(r) {
			return false
		}
	}
	return true
}

func isWordRune(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// Unmask replaces every known placeholder in s with its value. Unknown
// placeholders stay as they are. It remembers the values it put back.
func (v *Vault) Unmask(s string) string {
	if !strings.Contains(s, Prefix) {
		return s
	}
	var newlyRestored []string
	v.mu.RLock()
	out := Pattern.ReplaceAllStringFunc(s, func(ph string) string {
		value, ok := v.byPH[ph]
		if !ok {
			return ph
		}
		if !v.restored[value] {
			newlyRestored = append(newlyRestored, value)
		}
		return value
	})
	v.mu.RUnlock()
	if len(newlyRestored) > 0 {
		v.mu.Lock()
		for _, value := range newlyRestored {
			v.restored[value] = true
		}
		v.mu.Unlock()
	}
	return out
}

// Len returns the number of known values.
func (v *Vault) Len() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.byValue)
}

// replacerLocked builds a replacer for known values; v.mu must be held.
// Longer values come first, because strings.Replacer tries pairs in order.
func (v *Vault) replacerLocked(values []string) *strings.Replacer {
	values = append([]string(nil), values...)
	sort.Slice(values, func(i, j int) bool {
		if len(values[i]) != len(values[j]) {
			return len(values[i]) > len(values[j])
		}
		return values[i] < values[j]
	})
	pairs := make([]string, 0, 2*len(values))
	for _, value := range values {
		pairs = append(pairs, value, v.byValue[value])
	}
	return strings.NewReplacer(pairs...)
}

func (v *Vault) placeholder(value string) string {
	mac := hmac.New(sha256.New, v.key)
	mac.Write([]byte(value))
	return Prefix + base32.StdEncoding.EncodeToString(mac.Sum(nil))[:10]
}

func (v *Vault) buildGlobal() *strings.Replacer {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.global == nil {
		var values []string
		for value := range v.byValue {
			if len(value) >= MinGlobalLen && !v.isNeverLocked(value) {
				values = append(values, value)
			}
		}
		v.global = v.replacerLocked(values)
	}
	return v.global
}

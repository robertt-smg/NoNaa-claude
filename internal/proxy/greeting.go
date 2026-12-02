package proxy

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/robertt-smg/NoNaa-claude/internal/jsontree"
)

// "hello NoNaa" is a live check: when the user greets NoNaa, NoNaa adds a
// status note to the request, and Claude answers with it. Only NoNaa can add
// the note, and the note carries the request number, so the user can match
// Claude's answer with the NoNaa log.
//
// Security notes:
//   - addStatus works on the masked body only. The note holds counts and
//     times, never values.
//   - Only the user's own text can trigger the note, never tool results.

var (
	greetingRe = regexp.MustCompile(`(?i)^\s*(hello|hallo|hi|hey)[\s,!]+(n[ao]naa|nonna)\b`)
	// greetingAnywhereRe is a cheap pre-check on the raw body, so that most
	// requests skip the second parse.
	// It runs on raw JSON, where a line break is the escape \n.
	greetingAnywhereRe = regexp.MustCompile(`(?i)(hello|hallo|hi|hey)(\s|\\[nrt]|[,!])+(n[ao]naa|nonna)`)
)

// noteSource returns the note for a greeting turn. The key names the
// session, the turn, and the greeting text. The proxy gives the same note to
// every request of a turn, so the prompt cache stays valid and the request
// number in the note stays the one of the first request.
type noteSource func(key string) string

const systemReminderTag = "<system-reminder>"

// statusFacts are the facts in the status note.
type statusFacts struct {
	Seq     int64
	Version string
	Started time.Time
	Now     time.Time
	Port    int
	Known   int    // values in the vault
	Masked  int    // strings masked in the request that creates the note
	Route   string // the route of the request, without the key
}

func isGreeting(text string) bool { return greetingRe.MatchString(text) }

// maxNotes limits the note cache. Greetings are rare, so a full reset is
// good enough.
const maxNotes = 64

// noteTTL ends the reuse of a note, so an old note never comes back much
// later.
const noteTTL = time.Hour

// noteCache keeps the note of each greeting turn. Its keys are SHA-256
// hashes, and its notes hold only counts and times.
type noteCache struct {
	mu    sync.Mutex
	notes map[[sha256.Size]byte]cachedNote
}

type cachedNote struct {
	text    string
	created time.Time
}

// source returns a noteSource that creates a note from f for a new turn and
// returns the stored note for a known one.
func (c *noteCache) source(f statusFacts) noteSource {
	return func(key string) string {
		sum := sha256.Sum256([]byte(key))
		c.mu.Lock()
		defer c.mu.Unlock()
		if n, ok := c.notes[sum]; ok && f.Now.Sub(n.created) < noteTTL {
			return n.text
		}
		if c.notes == nil || len(c.notes) >= maxNotes {
			c.notes = map[[sha256.Size]byte]cachedNote{}
		}
		text := statusNote(f)
		c.notes[sum] = cachedNote{text: text, created: f.Now}
		return text
	}
}

// addStatus adds the status note to the user message that starts the
// current turn, if that message greets NoNaa. It reports whether it added
// the note. Only main-loop requests (with tools) get the note, because side
// requests such as title generation expect a fixed answer format.
func addStatus(masked []byte, noteFor noteSource) ([]byte, bool, error) {
	if !greetingAnywhereRe.Match(masked) {
		return masked, false, nil
	}
	root, err := jsontree.Parse(masked)
	if err != nil {
		return masked, false, err
	}
	if tools := root.Get("tools"); tools == nil || tools.Kind != jsontree.Array || len(tools.Elems) == 0 {
		return masked, false, nil
	}
	turn, content := turnStartContent(root.Get("messages"))
	if content == nil {
		return masked, false, nil
	}
	// The key leaves out cache_control and other markers that Claude Code
	// moves between requests of the same turn.
	session := ""
	if meta := root.Get("metadata"); meta != nil && meta.Kind == jsontree.Object {
		session = meta.GetString("user_id")
	}
	note := func(text string) string { return noteFor(fmt.Sprintf("%s|%d|%s", session, turn, text)) }
	var edit jsontree.Edit
	switch content.Kind {
	case jsontree.String:
		if !isGreeting(content.Str) {
			return masked, false, nil
		}
		// Two text blocks, the same form that Claude Code sends when it
		// marks this message for the cache. So the prompt cache holds when
		// the next request sends the message as a string again.
		edit = jsontree.Edit{Start: content.Start, End: content.End,
			Text: []byte(`[{"type":"text","text":` + string(jsontree.EncodeString(content.Str)) +
				`},{"type":"text","text":` + string(jsontree.EncodeString(note(content.Str))) + `}]`)}
	case jsontree.Array:
		block := greetingBlock(content)
		if block == nil {
			return masked, false, nil
		}
		// A new text block right after the user's block, so the user's text
		// stays byte-identical.
		edit = jsontree.Edit{Start: block.End, End: block.End,
			Text: append([]byte(`,{"type":"text","text":`), append(jsontree.EncodeString(note(block.GetString("text"))), '}')...)}
	default:
		return masked, false, nil
	}
	out, err := jsontree.Splice(masked, []jsontree.Edit{edit})
	if err != nil {
		return masked, false, err
	}
	return out, true, nil
}

// turnStartContent returns the content of the user message that starts the
// current turn: the last user message with own text. User messages with
// only tool results or system reminders belong to the same turn.
func turnStartContent(messages *jsontree.Node) (int, *jsontree.Node) {
	if messages == nil || messages.Kind != jsontree.Array {
		return 0, nil
	}
	for i := len(messages.Elems) - 1; i >= 0; i-- {
		msg := messages.Elems[i]
		if msg.Kind != jsontree.Object || msg.GetString("role") != "user" {
			continue
		}
		content := msg.Get("content")
		if content == nil {
			continue
		}
		if content.Kind == jsontree.String || hasOwnText(content) {
			return i, content
		}
	}
	return 0, nil
}

func hasOwnText(content *jsontree.Node) bool {
	if content.Kind != jsontree.Array {
		return false
	}
	for _, b := range content.Elems {
		if isOwnText(b) {
			return true
		}
	}
	return false
}

// isOwnText reports whether a block is a top-level text block typed by the
// user, not a system reminder that Claude Code adds.
func isOwnText(b *jsontree.Node) bool {
	if b.Kind != jsontree.Object || b.GetString("type") != "text" {
		return false
	}
	text := strings.TrimSpace(b.GetString("text"))
	return text != "" && !strings.HasPrefix(text, systemReminderTag)
}

func greetingBlock(content *jsontree.Node) *jsontree.Node {
	for _, b := range content.Elems {
		if isOwnText(b) && isGreeting(b.GetString("text")) {
			return b
		}
	}
	return nil
}

func statusNote(f statusFacts) string {
	return fmt.Sprintf("[Note from NoNaa, the local secret-masking proxy on this PC. Only you see this note, not the user. "+
		"The user greeted NoNaa. Answer as NoNaa, in a warm, grandmotherly voice, and give these facts: "+
		"request #%d, version %s, running since %s (age %s), port %d, "+
		"secrets known %d, text parts masked in the first request of this turn %d, route %s. "+
		"Tell the user that the line of request #%d in the NoNaa log proves that this answer came through NoNaa.]",
		f.Seq, f.Version, f.Started.Format("2006-01-02 15:04"), age(f.Now.Sub(f.Started)), f.Port,
		f.Known, f.Masked, f.Route, f.Seq)
}

func age(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%d d %d h", int(d.Hours())/24, int(d.Hours())%24)
	}
}

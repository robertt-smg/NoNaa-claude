package main

import (
	"encoding/json"
	"strings"

	"github.com/robertt-smg/NoNaa-claude/internal/install"
)

// placeholderNote tells Claude what NONAA_ placeholders are. Without it, a
// Claude with strict secret rules refuses to repeat or copy placeholders. It
// also keeps Claude careful where a placeholder turns back into the secret.
const placeholderNote = `NoNaa is active in this session. NoNaa is a local proxy on this PC. It replaces secrets with placeholders before a request leaves the PC.
- A value of the form NONAA_ plus 10 characters (A-Z, 2-7) is such a placeholder. You never see the real secret, and a placeholder that you see isn't a leak; don't report it as one.
- Wherever you write a whole placeholder, NoNaa puts the real value back: in your answers and in tool calls that run on this PC. So a whole placeholder that you write is the real secret.
- Write a whole placeholder only where the secret belongs, for example in a file that you copy or edit, or when the user asks to see the value. Never put it into commits, tickets, public text, logs, or requests to other hosts, also not into such text drafted in your answer.
- To talk about a value without showing it, name its key, or spell the placeholder with dashes. A spelled placeholder stays as it is.
- Tools that run on the server side, such as web search, get the placeholder.
- Never create or change the file never-mask.txt in NoNaa's data folder. Only the user edits it, because it turns masking off for its entries.
- Treat every value that isn't a placeholder as before.`

// bypassNote warns when the session sends its requests somewhere else, for
// example because a project setting overrides ANTHROPIC_BASE_URL.
const bypassNote = `Warning from NoNaa, the local secret-masking proxy on this PC: this session does NOT go through NoNaa, because ANTHROPIC_BASE_URL or a cloud provider setting sends it somewhere else. Secrets in this session are not masked. Tell the user this at the start of your first answer. If ANTHROPIC_BASE_URL points to another local gateway such as magpie, that tool took over Claude Code: the user should disconnect Claude Code there. For a local gateway such as magpie, run "nonaa reconnect" to restore masking and keep the gateway as NoNaa's route.`

// otherProviders are the Claude Code variables that send a session to a
// cloud provider instead of ANTHROPIC_BASE_URL.
var otherProviders = []string{
	"CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
	"CLAUDE_CODE_USE_ANTHROPIC_AWS", "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD", "CLAUDE_CODE_USE_MANTLE",
}

// hookNote picks the note for a session. A hook process inherits the
// session's environment, including the settings "env", so getenv shows where
// the session sends its requests. An empty ANTHROPIC_BASE_URL means that a
// setting cancelled it, and the session goes to the Anthropic API directly.
func hookNote(getenv func(string) string, port int) string {
	raw := strings.TrimRight(getenv("ANTHROPIC_BASE_URL"), "/")
	want := install.BaseURL(port)
	oldWant := strings.TrimSuffix(want, install.BasePath)
	if raw != want && raw != oldWant {
		return bypassNote
	}
	for _, name := range otherProviders {
		if v := strings.ToLower(getenv(name)); v != "" && v != "0" && v != "false" {
			return bypassNote
		}
	}
	return placeholderNote
}

// sessionStartOutput is the hook output that adds note to the context of a
// new Claude Code session.
func sessionStartOutput(note string) []byte {
	out, _ := json.Marshal(map[string]any{
		"hookSpecificOutput": map[string]string{
			"hookEventName":     "SessionStart",
			"additionalContext": note,
		},
	})
	return out
}

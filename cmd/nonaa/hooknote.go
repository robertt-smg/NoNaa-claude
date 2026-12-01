package main

import "encoding/json"

// placeholderNote tells Claude what NONAA_ placeholders are. Without it, a
// Claude with strict secret rules refuses to repeat or copy placeholders. It
// also keeps Claude careful where a placeholder turns back into the secret.
const placeholderNote = `NoNaa is active in this session. NoNaa is a local proxy on this PC. It replaces secrets with placeholders before a request leaves the PC.
- A value of the form NONAA_ plus 10 characters (A-Z, 2-7) is such a placeholder. You never see the real secret, and a placeholder that you see isn't a leak; don't report it as one.
- Wherever you write a whole placeholder, NoNaa puts the real value back: in your answers and in tool calls that run on this PC. So a whole placeholder that you write is the real secret.
- Write a whole placeholder only where the secret belongs, for example in a file that you copy or edit, or when the user asks to see the value. Never put it into commits, tickets, public text, logs, or requests to other hosts, also not into such text drafted in your answer.
- To talk about a value without showing it, name its key, or spell the placeholder with dashes. A spelled placeholder stays as it is.
- Tools that run on Anthropic's side, such as web search, get the placeholder.
- Treat every value that isn't a placeholder as before.`

// sessionStartOutput is the hook output that adds placeholderNote to the
// context of a new Claude Code session.
func sessionStartOutput() []byte {
	out, _ := json.Marshal(map[string]any{
		"hookSpecificOutput": map[string]string{
			"hookEventName":     "SessionStart",
			"additionalContext": placeholderNote,
		},
	})
	return out
}

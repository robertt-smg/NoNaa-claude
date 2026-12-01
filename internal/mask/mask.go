// Package mask applies NoNaa to Anthropic Messages API bodies.
//
// Requests are masked in two phases. Phase 1 runs the detector over every
// maskable string and adds the found values to the vault. Phase 2 replaces
// known values in every maskable string, also where no rule would find them
// (assistant text, Edit input, pasted text, compaction summaries):
//   - values of vault.MinGlobalLen or more characters everywhere;
//   - shorter values that look random (vault.Spreadable) as whole words, when
//     a rule found them in this request or NoNaa put them back into an answer;
//   - other short values, such as ordinary words, only in the string where a
//     rule found them.
//
// Only an explicit list of fields is changed. Thinking blocks, signatures,
// media and encrypted content stay byte-identical: the API rejects changed
// thinking blocks.
package mask

import (
	"strings"

	"github.com/robertt-smg/NoNaa-claude/internal/detect"
	"github.com/robertt-smg/NoNaa-claude/internal/jsontree"
	"github.com/robertt-smg/NoNaa-claude/internal/vault"
)

// Finder finds secret values in text.
type Finder interface {
	Find(text string) []detect.Finding
}

// Masker masks requests and unmasks responses.
type Masker struct {
	finder Finder
	vault  *vault.Vault
}

// Stats describes what MaskRequest changed. It never holds values.
type Stats struct {
	Strings       int            // maskable strings inspected
	Changed       int            // strings that were changed
	Rules         map[string]int // findings per rule ID
	UnknownBlocks []string       // content block types that were not inspected
}

// New returns a Masker.
func New(f Finder, v *vault.Vault) *Masker {
	return &Masker{finder: f, vault: v}
}

// KnownSecrets returns the number of values that NoNaa masks.
func (m *Masker) KnownSecrets() int { return m.vault.Len() }

// skippedBlocks are content block types that never hold maskable text, or
// whose content must stay unchanged.
var skippedBlocks = map[string]bool{
	"image": true, "thinking": true, "redacted_thinking": true,
	"server_tool_use": true, "web_search_tool_result": true, "web_fetch_tool_result": true,
	"code_execution_tool_result": true, "bash_code_execution_tool_result": true,
	"text_editor_code_execution_tool_result": true, "tool_search_tool_result": true,
	"mcp_tool_use": true, "mcp_tool_result": true, "container_upload": true,
	"search_result": true, "tool_addition": true, "tool_reference": true,
}

// MaskRequest masks the body of POST /v1/messages or /v1/messages/count_tokens.
// It returns an error if the body is not valid JSON: the caller must then not
// send the request.
func (m *Masker) MaskRequest(body []byte) ([]byte, Stats, error) {
	stats := Stats{Rules: map[string]int{}}
	root, err := jsontree.Parse(body)
	if err != nil {
		return nil, stats, err
	}
	targets := requestTargets(root, &stats)
	stats.Strings = len(targets)

	// Phase 1: detect and register. Long values are masked everywhere by
	// MaskGlobal. Short values that look random (vault.Spreadable) are masked
	// as whole words in the whole request; other short values only in the
	// string where a rule found them.
	var short []string
	tiny := make([][]string, len(targets))
	for i, n := range targets {
		for _, f := range m.finder.Find(n.Str) {
			m.vault.Add(f.Value)
			stats.Rules[f.RuleID]++
			switch {
			case len(f.Value) >= vault.MinGlobalLen:
			case vault.Spreadable(f.Value):
				short = append(short, f.Value)
			default:
				tiny[i] = append(tiny[i], f.Value)
			}
		}
	}

	// Phase 2: replace. MaskRestored also covers short values that NoNaa
	// put back into earlier answers: they come back in assistant text, tool
	// input, compaction summaries (user text) and subagent results.
	var edits []jsontree.Edit
	for i, n := range targets {
		masked := m.vault.MaskRestored(m.vault.MaskGlobal(n.Str))
		masked = m.vault.MaskWords(masked, append(tiny[i], short...))
		if masked != n.Str {
			stats.Changed++
			edits = append(edits, jsontree.Edit{Start: n.Start, End: n.End, Text: jsontree.EncodeString(masked)})
		}
	}
	out, err := jsontree.Splice(body, edits)
	return out, stats, err
}

// MaskText masks one plain text with both phases and returns the masked
// text and the findings per rule. "nonaa check" uses it.
func (m *Masker) MaskText(s string) (string, map[string]int) {
	rules := map[string]int{}
	var local []string
	for _, f := range m.finder.Find(s) {
		m.vault.Add(f.Value)
		rules[f.RuleID]++
		if len(f.Value) < vault.MinGlobalLen {
			local = append(local, f.Value)
		}
	}
	return m.vault.MaskWords(m.vault.MaskGlobal(s), local), rules
}

// UnmaskResponse puts the real values back into a non-streaming Messages API
// response. Invalid JSON is returned unchanged.
func (m *Masker) UnmaskResponse(body []byte) []byte {
	root, err := jsontree.Parse(body)
	if err != nil {
		return body
	}
	var targets []*jsontree.Node
	if content := root.Get("content"); content != nil && content.Kind == jsontree.Array {
		for _, block := range content.Elems {
			switch block.GetString("type") {
			case "text":
				if text := block.Get("text"); text != nil && text.Kind == jsontree.String {
					targets = append(targets, text)
				}
			case "tool_use":
				if input := block.Get("input"); input != nil {
					input.StringLeaves(func(n *jsontree.Node) { targets = append(targets, n) })
				}
			}
		}
	}
	return m.unmaskNodes(body, targets)
}

// UnmaskToolInput puts the real values back into the complete JSON input of
// a tool_use block. Invalid or empty JSON is returned unchanged.
func (m *Masker) UnmaskToolInput(input string) string {
	if !strings.Contains(input, vault.Prefix) {
		return input
	}
	root, err := jsontree.Parse([]byte(input))
	if err != nil {
		return input
	}
	var targets []*jsontree.Node
	root.StringLeaves(func(n *jsontree.Node) { targets = append(targets, n) })
	return string(m.unmaskNodes([]byte(input), targets))
}

// UnmaskText puts the real values back into plain text.
func (m *Masker) UnmaskText(s string) string { return m.vault.Unmask(s) }

func (m *Masker) unmaskNodes(src []byte, targets []*jsontree.Node) []byte {
	var edits []jsontree.Edit
	for _, n := range targets {
		if real := m.vault.Unmask(n.Str); real != n.Str {
			edits = append(edits, jsontree.Edit{Start: n.Start, End: n.End, Text: jsontree.EncodeString(real)})
		}
	}
	out, err := jsontree.Splice(src, edits)
	if err != nil {
		return src
	}
	return out
}

// requestTargets returns the string nodes that may be masked.
func requestTargets(root *jsontree.Node, stats *Stats) []*jsontree.Node {
	var targets []*jsontree.Node
	if system := root.Get("system"); system != nil {
		targets = appendTextOrBlocks(targets, system, stats)
	}
	if messages := root.Get("messages"); messages != nil && messages.Kind == jsontree.Array {
		for _, msg := range messages.Elems {
			if content := msg.Get("content"); content != nil {
				targets = appendTextOrBlocks(targets, content, stats)
			}
		}
	}
	return targets
}

// appendTextOrBlocks handles a field that is either a string or an array of
// content blocks.
func appendTextOrBlocks(targets []*jsontree.Node, n *jsontree.Node, stats *Stats) []*jsontree.Node {
	switch n.Kind {
	case jsontree.String:
		return append(targets, n)
	case jsontree.Array:
		for _, block := range n.Elems {
			targets = appendBlock(targets, block, stats)
		}
	}
	return targets
}

func appendBlock(targets []*jsontree.Node, block *jsontree.Node, stats *Stats) []*jsontree.Node {
	typ := block.GetString("type")
	switch {
	case typ == "text":
		targets = appendString(targets, block.Get("text"))
		return appendCitations(targets, block)
	case typ == "tool_result":
		if content := block.Get("content"); content != nil {
			return appendTextOrBlocks(targets, content, stats)
		}
	case typ == "tool_use":
		if input := block.Get("input"); input != nil {
			input.StringLeaves(func(n *jsontree.Node) { targets = append(targets, n) })
		}
	case typ == "document":
		targets = appendString(targets, block.Get("title"))
		targets = appendString(targets, block.Get("context"))
		src := block.Get("source")
		switch srcType := src.GetString("type"); srcType {
		case "text":
			return appendString(targets, src.Get("data"))
		case "content":
			if content := src.Get("content"); content != nil {
				return appendTextOrBlocks(targets, content, stats)
			}
		default:
			// PDF, base64, URL or file sources: NoNaa cannot read them.
			if srcType == "" {
				srcType = "no-source"
			}
			stats.UnknownBlocks = append(stats.UnknownBlocks, "document:"+srcType)
		}
	case skippedBlocks[typ]:
	default:
		stats.UnknownBlocks = append(stats.UnknownBlocks, typ)
	}
	return targets
}

// appendCitations adds the cited text of a text block's citations.
func appendCitations(targets []*jsontree.Node, block *jsontree.Node) []*jsontree.Node {
	if cites := block.Get("citations"); cites != nil && cites.Kind == jsontree.Array {
		for _, c := range cites.Elems {
			targets = appendString(targets, c.Get("cited_text"))
		}
	}
	return targets
}

func appendString(targets []*jsontree.Node, n *jsontree.Node) []*jsontree.Node {
	if n != nil && n.Kind == jsontree.String {
		return append(targets, n)
	}
	return targets
}

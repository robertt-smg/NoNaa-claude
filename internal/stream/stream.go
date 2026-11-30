// Package stream puts real values back into a streamed (SSE) Messages API
// response.
//
// Text deltas pass through at once, except a tail that could be the start
// of a placeholder: a placeholder can be split across two deltas. That tail
// waits for the next delta or for content_block_stop.
//
// Tool input (input_json_delta) is held until content_block_stop, then
// unmasked as complete JSON and sent as one delta. This avoids escaping
// errors in partial JSON. Thinking and signature deltas pass unchanged.
package stream

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/robertt-smg/NoNaa-claude/internal/jsontree"
	"github.com/robertt-smg/NoNaa-claude/internal/vault"
)

// Unmasker puts real values back.
type Unmasker interface {
	UnmaskText(s string) string
	UnmaskToolInput(json string) string
}

// Usage holds token counts from message_start.
type Usage struct {
	InputTokens     int64
	CacheReadTokens int64
}

type block struct {
	kind    string
	pending string          // text_delta tail held back
	input   strings.Builder // input_json_delta collected
}

type transformer struct {
	w       io.Writer
	flush   func()
	u       Unmasker
	onUsage func(Usage)
	blocks  map[string]*block // by raw index
}

// Transform copies the SSE stream from src to w and unmasks it. flush is
// called after each event; onUsage, if not nil, gets the message_start usage.
func Transform(w io.Writer, flush func(), src io.Reader, u Unmasker, onUsage func(Usage)) error {
	t := &transformer{w: w, flush: flush, u: u, onUsage: onUsage, blocks: map[string]*block{}}
	r := bufio.NewReaderSize(src, 64*1024)
	var event []string
	for {
		line, err := r.ReadString('\n')
		if line != "" {
			event = append(event, line)
			if strings.TrimRight(line, "\r\n") == "" {
				if werr := t.handle(event); werr != nil {
					return werr
				}
				event = event[:0]
			}
		}
		if errors.Is(err, io.EOF) {
			if len(event) > 0 {
				if werr := t.write(strings.Join(event, "")); werr != nil {
					return werr
				}
			}
			return t.flushOpenBlocks()
		}
		if err != nil {
			return err
		}
	}
}

func (t *transformer) handle(lines []string) error {
	raw := strings.Join(lines, "")
	data := eventData(lines)
	if data == "" {
		return t.write(raw)
	}
	root, err := jsontree.Parse([]byte(data))
	if err != nil {
		return t.write(raw)
	}
	index := ""
	if n := root.Get("index"); n != nil {
		index = string(n.Raw)
	}

	switch root.GetString("type") {
	case "message_start":
		t.reportUsage(root)
	case "content_block_start":
		kind := ""
		if cb := root.Get("content_block"); cb != nil {
			kind = cb.GetString("type")
		}
		t.blocks[index] = &block{kind: kind}
	case "content_block_delta":
		return t.delta(raw, data, root, index)
	case "content_block_stop":
		if err := t.flushBlock(index); err != nil {
			return err
		}
		delete(t.blocks, index)
	}
	return t.write(raw)
}

func (t *transformer) delta(raw, data string, root *jsontree.Node, index string) error {
	b := t.blocks[index]
	delta := root.Get("delta")
	if b == nil || delta == nil {
		return t.write(raw)
	}
	switch delta.GetString("type") {
	case "text_delta":
		textNode := delta.Get("text")
		if textNode == nil || textNode.Kind != jsontree.String {
			return t.write(raw)
		}
		full := t.u.UnmaskText(b.pending + textNode.Str)
		emit, hold := splitSafe(full)
		hadPending := b.pending != ""
		b.pending = hold
		if emit == "" {
			return nil
		}
		if !hadPending && hold == "" && emit == textNode.Str {
			return t.write(raw) // unchanged: keep the original bytes
		}
		newData, err := jsontree.Splice([]byte(data), []jsontree.Edit{{
			Start: textNode.Start, End: textNode.End, Text: jsontree.EncodeString(emit),
		}})
		if err != nil {
			return err
		}
		return t.write("event: content_block_delta\ndata: " + string(newData) + "\n\n")
	case "input_json_delta":
		// Only client tools (tool_use) get real values. Server tools and
		// MCP tools are not masked again in later requests, so their input
		// must keep the placeholders.
		if b.kind != "tool_use" {
			return t.write(raw)
		}
		b.input.WriteString(delta.GetString("partial_json"))
		return nil
	}
	return t.write(raw)
}

// flushBlock sends what a block still holds, before its content_block_stop.
func (t *transformer) flushBlock(index string) error {
	b := t.blocks[index]
	if b == nil {
		return nil
	}
	if b.pending != "" {
		text := t.u.UnmaskText(b.pending)
		b.pending = ""
		if err := t.write(syntheticDelta(index, "text_delta", "text", text)); err != nil {
			return err
		}
	}
	if b.input.Len() > 0 {
		input := t.u.UnmaskToolInput(b.input.String())
		b.input.Reset()
		if err := t.write(syntheticDelta(index, "input_json_delta", "partial_json", input)); err != nil {
			return err
		}
	}
	return nil
}

// flushOpenBlocks sends held data of blocks that never got a stop event.
func (t *transformer) flushOpenBlocks() error {
	indexes := make([]string, 0, len(t.blocks))
	for index := range t.blocks {
		indexes = append(indexes, index)
	}
	sort.Slice(indexes, func(i, j int) bool {
		if len(indexes[i]) != len(indexes[j]) {
			return len(indexes[i]) < len(indexes[j])
		}
		return indexes[i] < indexes[j]
	})
	for _, index := range indexes {
		if err := t.flushBlock(index); err != nil {
			return err
		}
	}
	return nil
}

func (t *transformer) reportUsage(root *jsontree.Node) {
	if t.onUsage == nil {
		return
	}
	msg := root.Get("message")
	if msg == nil || msg.Get("usage") == nil {
		return
	}
	usage := msg.Get("usage")
	var u Usage
	fmt.Sscan(rawOf(usage.Get("input_tokens")), &u.InputTokens)
	fmt.Sscan(rawOf(usage.Get("cache_read_input_tokens")), &u.CacheReadTokens)
	t.onUsage(u)
}

func (t *transformer) write(s string) error {
	if _, err := io.WriteString(t.w, s); err != nil {
		return err
	}
	if t.flush != nil {
		t.flush()
	}
	return nil
}

func syntheticDelta(index, deltaType, field, value string) string {
	var b bytes.Buffer
	b.WriteString(`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":`)
	b.WriteString(index)
	b.WriteString(`,"delta":{"type":"` + deltaType + `","` + field + `":`)
	b.Write(jsontree.EncodeString(value))
	b.WriteString("}}\n\n")
	return b.String()
}

// eventData joins the data lines of an SSE event.
func eventData(lines []string) string {
	var parts []string
	for _, l := range lines {
		l = strings.TrimRight(l, "\r\n")
		if rest, ok := strings.CutPrefix(l, "data:"); ok {
			parts = append(parts, strings.TrimPrefix(rest, " "))
		}
	}
	return strings.Join(parts, "\n")
}

func rawOf(n *jsontree.Node) string {
	if n == nil {
		return ""
	}
	return string(n.Raw)
}

// splitSafe splits s into a part that can be sent now and a tail that could
// be the start of a placeholder.
func splitSafe(s string) (emit, hold string) {
	start := max(len(s)-(vault.PlaceholderLen-1), 0)
	for i := start; i < len(s); i++ {
		if isPlaceholderPrefix(s[i:]) {
			return s[:i], s[i:]
		}
	}
	return s, ""
}

func isPlaceholderPrefix(t string) bool {
	if len(t) == 0 || len(t) >= vault.PlaceholderLen {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if i < len(vault.Prefix) {
			if c != vault.Prefix[i] {
				return false
			}
			continue
		}
		if !(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}

// Package jsontree parses JSON into an ordered tree that remembers the byte
// range of every value. NoNaa uses the ranges to replace single strings in a
// request without re-encoding the rest, and the order to edit settings files
// without shuffling their keys.
package jsontree

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"unicode/utf8"
)

// Kind is the JSON type of a node.
type Kind int

const (
	Null Kind = iota
	Bool
	Number
	String
	Array
	Object
)

// Node is one JSON value.
type Node struct {
	Kind    Kind
	Start   int    // byte offset of the value in the parsed source
	End     int    // byte offset after the value
	Raw     []byte // encoded form of a scalar (source bytes or new encoding)
	Str     string // decoded value of a String node
	Members []Member
	Elems   []*Node
}

// Member is one key/value pair of an object, in source order.
type Member struct {
	Key   string
	Value *Node
}

// Edit replaces the source bytes [Start, End) with Text.
type Edit struct {
	Start, End int
	Text       []byte
}

const maxDepth = 1000

// Parse parses src. The whole input must be one JSON value.
func Parse(src []byte) (*Node, error) {
	p := &parser{src: src}
	p.skipSpace()
	n, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(src) {
		return nil, p.errorf("unexpected data after the JSON value")
	}
	return n, nil
}

// Get returns the value of key in an object, or nil.
func (n *Node) Get(key string) *Node {
	if n == nil || n.Kind != Object {
		return nil
	}
	for _, m := range n.Members {
		if m.Key == key {
			return m.Value
		}
	}
	return nil
}

// GetString returns the decoded string at key, or "" if absent or not a string.
func (n *Node) GetString(key string) string {
	if v := n.Get(key); v != nil && v.Kind == String {
		return v.Str
	}
	return ""
}

// Set replaces the value of key, or appends key at the end of the object.
func (n *Node) Set(key string, v *Node) {
	for i, m := range n.Members {
		if m.Key == key {
			n.Members[i].Value = v
			return
		}
	}
	n.Members = append(n.Members, Member{Key: key, Value: v})
}

// Delete removes key from an object and reports whether it was present.
func (n *Node) Delete(key string) bool {
	for i, m := range n.Members {
		if m.Key == key {
			n.Members = append(n.Members[:i], n.Members[i+1:]...)
			return true
		}
	}
	return false
}

// NewString returns a new String node.
func NewString(s string) *Node {
	return &Node{Kind: String, Str: s, Raw: EncodeString(s)}
}

// NewObject returns a new empty Object node.
func NewObject() *Node { return &Node{Kind: Object} }

// NewArray returns a new Array node with the given elements.
func NewArray(elems ...*Node) *Node { return &Node{Kind: Array, Elems: elems} }

// EncodeString encodes s as a JSON string without HTML escaping, so that
// "<", ">" and "&" stay as they are.
func EncodeString(s string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // encoding a string cannot fail
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// Encode writes the tree with the given indent, keeping member order and the
// raw form of every scalar. An empty indent gives compact output.
func (n *Node) Encode(indent string) []byte {
	var buf bytes.Buffer
	n.encode(&buf, indent, 0)
	return buf.Bytes()
}

func (n *Node) encode(buf *bytes.Buffer, indent string, level int) {
	newline := func(l int) {
		if indent == "" {
			return
		}
		buf.WriteByte('\n')
		for i := 0; i < l; i++ {
			buf.WriteString(indent)
		}
	}
	sep := ":"
	if indent != "" {
		sep = ": "
	}
	switch n.Kind {
	case Object:
		if len(n.Members) == 0 {
			buf.WriteString("{}")
			return
		}
		buf.WriteByte('{')
		for i, m := range n.Members {
			if i > 0 {
				buf.WriteByte(',')
			}
			newline(level + 1)
			buf.Write(EncodeString(m.Key))
			buf.WriteString(sep)
			m.Value.encode(buf, indent, level+1)
		}
		newline(level)
		buf.WriteByte('}')
	case Array:
		if len(n.Elems) == 0 {
			buf.WriteString("[]")
			return
		}
		buf.WriteByte('[')
		for i, e := range n.Elems {
			if i > 0 {
				buf.WriteByte(',')
			}
			newline(level + 1)
			e.encode(buf, indent, level+1)
		}
		newline(level)
		buf.WriteByte(']')
	default:
		buf.Write(n.Raw)
	}
}

// Splice applies non-overlapping edits to src and returns the new bytes.
func Splice(src []byte, edits []Edit) ([]byte, error) {
	if len(edits) == 0 {
		return src, nil
	}
	sorted := append([]Edit(nil), edits...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Start < sorted[j].Start })
	var out bytes.Buffer
	pos := 0
	for _, e := range sorted {
		if e.Start < pos || e.End < e.Start || e.End > len(src) {
			return nil, errors.New("jsontree: overlapping or invalid edit")
		}
		out.Write(src[pos:e.Start])
		out.Write(e.Text)
		pos = e.End
	}
	out.Write(src[pos:])
	return out.Bytes(), nil
}

// StringLeaves calls fn for every String node below n (not object keys).
func (n *Node) StringLeaves(fn func(*Node)) {
	switch n.Kind {
	case String:
		fn(n)
	case Array:
		for _, e := range n.Elems {
			e.StringLeaves(fn)
		}
	case Object:
		for _, m := range n.Members {
			m.Value.StringLeaves(fn)
		}
	}
}

type parser struct {
	src []byte
	pos int
}

func (p *parser) errorf(format string, args ...any) error {
	return fmt.Errorf("jsontree: offset %d: %s", p.pos, fmt.Sprintf(format, args...))
}

func (p *parser) skipSpace() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) value(depth int) (*Node, error) {
	if depth > maxDepth {
		return nil, p.errorf("nesting too deep")
	}
	if p.pos >= len(p.src) {
		return nil, p.errorf("unexpected end of input")
	}
	switch c := p.src[p.pos]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		return p.string()
	case c == 't':
		return p.literal("true", Bool)
	case c == 'f':
		return p.literal("false", Bool)
	case c == 'n':
		return p.literal("null", Null)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		return nil, p.errorf("unexpected character %q", c)
	}
}

func (p *parser) object(depth int) (*Node, error) {
	n := &Node{Kind: Object, Start: p.pos}
	p.pos++ // {
	p.skipSpace()
	if p.peek() == '}' {
		p.pos++
		n.End = p.pos
		return n, nil
	}
	for {
		p.skipSpace()
		if p.peek() != '"' {
			return nil, p.errorf("expected object key")
		}
		key, err := p.string()
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if p.peek() != ':' {
			return nil, p.errorf("expected ':'")
		}
		p.pos++
		p.skipSpace()
		val, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		for _, m := range n.Members {
			if m.Key == key.Str {
				// Parsers disagree on which duplicate wins, so a value could
				// slip past NoNaa. Refuse such input.
				return nil, fmt.Errorf("jsontree: offset %d: duplicate key %q", key.Start, key.Str)
			}
		}
		n.Members = append(n.Members, Member{Key: key.Str, Value: val})
		p.skipSpace()
		switch p.peek() {
		case ',':
			p.pos++
		case '}':
			p.pos++
			n.End = p.pos
			return n, nil
		default:
			return nil, p.errorf("expected ',' or '}'")
		}
	}
}

func (p *parser) array(depth int) (*Node, error) {
	n := &Node{Kind: Array, Start: p.pos}
	p.pos++ // [
	p.skipSpace()
	if p.peek() == ']' {
		p.pos++
		n.End = p.pos
		return n, nil
	}
	for {
		p.skipSpace()
		val, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		n.Elems = append(n.Elems, val)
		p.skipSpace()
		switch p.peek() {
		case ',':
			p.pos++
		case ']':
			p.pos++
			n.End = p.pos
			return n, nil
		default:
			return nil, p.errorf("expected ',' or ']'")
		}
	}
}

func (p *parser) string() (*Node, error) {
	start := p.pos
	p.pos++ // opening quote
	escaped := false
	for p.pos < len(p.src) {
		switch c := p.src[p.pos]; {
		case c == '\\':
			escaped = true
			p.pos += 2
			continue
		case c == '"':
			p.pos++
			raw := p.src[start:p.pos]
			n := &Node{Kind: String, Start: start, End: p.pos, Raw: raw}
			if !escaped && utf8.Valid(raw) {
				n.Str = string(raw[1 : len(raw)-1])
				return n, nil
			}
			if err := json.Unmarshal(raw, &n.Str); err != nil {
				return nil, fmt.Errorf("jsontree: offset %d: %w", start, err)
			}
			return n, nil
		case c < 0x20:
			return nil, p.errorf("control character in string")
		}
		p.pos++
	}
	return nil, p.errorf("unterminated string")
}

func (p *parser) number() (*Node, error) {
	start := p.pos
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if (c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E' {
			p.pos++
			continue
		}
		break
	}
	raw := p.src[start:p.pos]
	if !json.Valid(raw) {
		return nil, fmt.Errorf("jsontree: offset %d: invalid number %q", start, raw)
	}
	return &Node{Kind: Number, Start: start, End: p.pos, Raw: raw}, nil
}

func (p *parser) literal(word string, kind Kind) (*Node, error) {
	start := p.pos
	if !bytes.HasPrefix(p.src[p.pos:], []byte(word)) {
		return nil, p.errorf("invalid literal")
	}
	p.pos += len(word)
	return &Node{Kind: kind, Start: start, End: p.pos, Raw: p.src[start:p.pos]}, nil
}

func (p *parser) peek() byte {
	if p.pos < len(p.src) {
		return p.src[p.pos]
	}
	return 0
}

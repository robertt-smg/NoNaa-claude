package stream

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/robertt-smg/NoNaa-claude/internal/detect"
	"github.com/robertt-smg/NoNaa-claude/internal/jsontree"
	"github.com/robertt-smg/NoNaa-claude/internal/mask"
	"github.com/robertt-smg/NoNaa-claude/internal/vault"
)

type noFinder struct{}

func (noFinder) Find(string) []detect.Finding { return nil }

func setup(value string) (*mask.Masker, string) {
	v := vault.New(bytes.Repeat([]byte{3}, 32))
	ph := v.Add(value)
	return mask.New(noFinder{}, v), ph
}

func sse(events ...string) string {
	var b strings.Builder
	for _, e := range events {
		var probe struct{ Type string }
		root, _ := jsontree.Parse([]byte(e))
		probe.Type = root.GetString("type")
		fmt.Fprintf(&b, "event: %s\ndata: %s\n\n", probe.Type, e)
	}
	return b.String()
}

func textDelta(s string) string {
	return `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":` + string(jsontree.EncodeString(s)) + `}}`
}

// collectText rebuilds the text of block 0 and the tool input of block 1.
func collect(t *testing.T, out string) (text, input string) {
	t.Helper()
	for _, ev := range strings.Split(out, "\n\n") {
		_, data, ok := strings.Cut(ev, "data: ")
		if !ok {
			continue
		}
		root, err := jsontree.Parse([]byte(data))
		if err != nil {
			t.Fatalf("bad event data %q: %v", data, err)
		}
		if d := root.Get("delta"); d != nil {
			text += d.GetString("text")
			input += d.GetString("partial_json")
		}
	}
	return text, input
}

func run(t *testing.T, m *mask.Masker, in string) string {
	t.Helper()
	var out bytes.Buffer
	if err := Transform(&out, nil, strings.NewReader(in), m, nil); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestPlaceholderSplitAtEveryPosition(t *testing.T) {
	value := `real"val\ue`
	m, ph := setup(value)
	full := "The key is " + ph + "!"
	for i := 1; i < len(full); i++ {
		for j := i; j < len(full); j++ {
			parts := []string{full[:i], full[i:j], full[j:]}
			events := []string{`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`}
			for _, p := range parts {
				if p != "" {
					events = append(events, textDelta(p))
				}
			}
			events = append(events, `{"type":"content_block_stop","index":0}`)
			text, _ := collect(t, run(t, m, sse(events...)))
			if want := "The key is " + value + "!"; text != want {
				t.Fatalf("split %d/%d: text = %q, want %q", i, j, text, want)
			}
		}
	}
}

func TestToolInputIsHeldAndUnmasked(t *testing.T) {
	value := "line1\n\"quoted\" \\ back"
	m, ph := setup(value)
	in := sse(
		`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t","name":"Write","input":{}}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"content\": \"K=NON"}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"AA_`+ph[6:]+`\"}"}}`,
		`{"type":"content_block_stop","index":1}`,
	)
	out := run(t, m, in)
	_, input := collect(t, out)
	root, err := jsontree.Parse([]byte(input))
	if err != nil {
		t.Fatalf("tool input is not valid JSON: %q", input)
	}
	if got := root.GetString("content"); got != "K="+value {
		t.Errorf("content = %q", got)
	}
	if strings.Count(out, "input_json_delta") != 1 {
		t.Errorf("tool input not sent as one delta:\n%s", out)
	}
}

func TestOtherEventsPassUnchanged(t *testing.T) {
	m, _ := setup("unused-value")
	in := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5,\"cache_read_input_tokens\":1200}}}\n\n" +
		"event: ping\ndata: {\"type\": \"ping\"}\n\n" +
		sse(`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"NONAA_"}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"abc"}}`,
			`{"type":"content_block_stop","index":0}`) +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	var out bytes.Buffer
	var usage Usage
	if err := Transform(&out, nil, strings.NewReader(in), m, func(u Usage) { usage = u }); err != nil {
		t.Fatal(err)
	}
	if out.String() != in {
		t.Errorf("stream changed:\n%s", out.String())
	}
	if usage.CacheReadTokens != 1200 || usage.InputTokens != 5 {
		t.Errorf("usage = %+v", usage)
	}
}

func TestPlainTextKeepsOriginalBytes(t *testing.T) {
	m, _ := setup("unused-value")
	in := "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"a \\u003c b\"}}\n\n" +
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
	if out := run(t, m, in); out != in {
		t.Errorf("stream changed:\n%s", out)
	}
}

func TestSplitSafe(t *testing.T) {
	for s, want := range map[string][2]string{
		"abc":               {"abc", ""},
		"abc N":             {"abc ", "N"},
		"abc NONAA_AB":      {"abc ", "NONAA_AB"},
		"abc NONAA_AB9":     {"abc NONAA_AB9", ""},
		"NONAA_ABCDEFGHIJ.": {"NONAA_ABCDEFGHIJ.", ""},
	} {
		emit, hold := splitSafe(s)
		if emit != want[0] || hold != want[1] {
			t.Errorf("splitSafe(%q) = %q, %q", s, emit, hold)
		}
	}
}

func TestServerToolInputKeepsPlaceholders(t *testing.T) {
	m, ph := setup("secret-query-value")
	in := sse(
		`{"type":"content_block_start","index":2,"content_block":{"type":"server_tool_use","id":"s","name":"web_search","input":{}}}`,
		`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"query\": \"`+ph+`\"}"}}`,
		`{"type":"content_block_stop","index":2}`,
	)
	if out := run(t, m, in); out != in {
		t.Errorf("server tool input changed:\n%s", out)
	}
}

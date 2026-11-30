package mask

import (
	"bytes"
	"strings"
	"testing"

	"github.com/robertt-smg/NoNaa-claude/internal/detect"
	"github.com/robertt-smg/NoNaa-claude/internal/jsontree"
	"github.com/robertt-smg/NoNaa-claude/internal/vault"
)

// fakeFinder finds fixed values wherever they occur.
type fakeFinder []string

func (f fakeFinder) Find(text string) []detect.Finding {
	var out []detect.Finding
	for _, v := range f {
		if strings.Contains(text, v) {
			out = append(out, detect.Finding{RuleID: "fake", Value: v})
		}
	}
	return out
}

func newMasker(values ...string) (*Masker, *vault.Vault) {
	v := vault.New(bytes.Repeat([]byte{7}, 32))
	return New(fakeFinder(values), v), v
}

const secret = "s3cr3t-Value-42"

func TestMaskRequestMasksListedFieldsOnly(t *testing.T) {
	m, v := newMasker(secret)
	ph := v.Add(secret)
	body := `{"model":"m","max_tokens":1024,"system":[{"type":"text","text":"sys ` + secret + `"}],` +
		`"messages":[` +
		`{"role":"user","content":"plain ` + secret + `"},` +
		`{"role":"assistant","content":[` +
		`{"type":"thinking","thinking":"think ` + secret + `","signature":"sig ` + secret + `"},` +
		`{"type":"text","text":"text ` + secret + `"},` +
		`{"type":"tool_use","id":"t1","name":"Edit","input":{"old":"` + secret + `","n":[1,"` + secret + `"]}}]},` +
		`{"role":"user","content":[` +
		`{"type":"tool_result","tool_use_id":"t1","content":"file ` + secret + `"},` +
		`{"type":"tool_result","tool_use_id":"t2","content":[{"type":"text","text":"blk ` + secret + `"},{"type":"image","source":{"type":"base64","data":"` + secret + `"}}]},` +
		`{"type":"document","source":{"type":"text","media_type":"text/plain","data":"doc ` + secret + `"}}]}],` +
		`"tools":[{"name":"x","description":"` + secret + `"}]}`

	out, stats, err := m.MaskRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, kept := range []string{
		`"thinking":"think ` + secret + `"`, `"signature":"sig ` + secret + `"`,
		`"data":"` + secret + `"`, `"description":"` + secret + `"`,
	} {
		if !strings.Contains(got, kept) {
			t.Errorf("protected field was changed, missing %s", kept)
		}
	}
	if n := strings.Count(got, ph); n != 8 {
		t.Errorf("placeholder count = %d, want 9\n%s", n, got)
	}
	if stats.Changed != 8 || len(stats.UnknownBlocks) != 0 {
		t.Errorf("stats = %+v", stats)
	}
	// Everything outside the changed strings is byte-identical.
	if strings.ReplaceAll(got, ph, secret) != body {
		t.Error("bytes outside the masked strings changed")
	}
}

func TestValueFoundOnceIsMaskedEverywhere(t *testing.T) {
	// The finder sees the value only next to its key name. A later assistant
	// text holds the bare value and must be masked too.
	m, v := newMasker()
	m.finder = keyOnlyFinder{}
	body := `{"messages":[` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"a","content":"API_KEY=` + secret + `"}]},` +
		`{"role":"assistant","content":[{"type":"text","text":"The key is ` + secret + `."}]}]}`
	out, _, err := m.MaskRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), secret) {
		t.Errorf("value leaked: %s", out)
	}
	if !strings.Contains(string(out), "The key is "+v.Add(secret)) {
		t.Errorf("bare value not masked: %s", out)
	}
}

type keyOnlyFinder struct{}

func (keyOnlyFinder) Find(text string) []detect.Finding {
	if i := strings.Index(text, "API_KEY="); i >= 0 {
		return []detect.Finding{{RuleID: "key", Value: text[i+len("API_KEY="):]}}
	}
	return nil
}

func TestShortValuesStayLocalAndDoNotBreakPlaceholders(t *testing.T) {
	m, v := newMasker("NONAA", "pw1") // "NONAA" would hit inside placeholders
	m.finder = fakeFinder{"pw1"}
	long := "long-pw1-secret-value"
	v.Add(long)
	body := `{"messages":[{"role":"user","content":"a pw1 b ` + long + `"},{"role":"user","content":"c pw1"}]}`
	out, _, err := m.MaskRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	root, _ := jsontree.Parse(out)
	first := root.Get("messages").Elems[0].GetString("content")
	if first != "a "+v.Add("pw1")+" b "+v.Add(long) {
		t.Errorf("first = %q", first)
	}
	if second := root.Get("messages").Elems[1].GetString("content"); second != "c "+v.Add("pw1") {
		t.Errorf("second = %q", second)
	}
}

func TestUnknownBlockPassesAndIsReported(t *testing.T) {
	m, _ := newMasker(secret)
	body := `{"messages":[{"role":"user","content":[{"type":"future_block","text":"` + secret + `"}]}]}`
	out, stats, err := m.MaskRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != body || len(stats.UnknownBlocks) != 1 || stats.UnknownBlocks[0] != "future_block" {
		t.Errorf("out=%s stats=%+v", out, stats)
	}
}

func TestInvalidJSONIsAnError(t *testing.T) {
	m, _ := newMasker()
	if _, _, err := m.MaskRequest([]byte(`{"messages":[`)); err == nil {
		t.Error("invalid JSON gave no error")
	}
}

func TestUnmaskResponseAndToolInput(t *testing.T) {
	m, v := newMasker()
	ph := v.Add(`va"l\ue`)
	resp := `{"id":"x","content":[{"type":"text","text":"is ` + ph + `"},{"type":"tool_use","id":"t","name":"Write","input":{"content":"K=` + ph + `"}},{"type":"thinking","thinking":"` + ph + `"}]}`
	got := string(m.UnmaskResponse([]byte(resp)))
	want := `{"id":"x","content":[{"type":"text","text":"is va\"l\\ue"},{"type":"tool_use","id":"t","name":"Write","input":{"content":"K=va\"l\\ue"}},{"type":"thinking","thinking":"` + ph + `"}]}`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got := m.UnmaskToolInput(`{"a":"` + ph + `\n"}`); got != `{"a":"va\"l\\ue\n"}` {
		t.Errorf("tool input = %s", got)
	}
	if got := m.UnmaskToolInput(""); got != "" {
		t.Errorf("empty input changed: %q", got)
	}
}

func TestRealDetectorMasksEnvFile(t *testing.T) {
	d, err := detect.New()
	if err != nil {
		t.Fatal(err)
	}
	v := vault.New(bytes.Repeat([]byte{1}, 32))
	m := New(d, v)
	body := `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"r","content":"     1\tAPI_KEY=CANARY_7f3a9\n     2\tDB_HOST=localhost\n"}]}]}`
	out, _, err := m.MaskRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "CANARY_7f3a9") || !strings.Contains(string(out), "DB_HOST=localhost") {
		t.Errorf("unexpected result: %s", out)
	}
}

func TestShortValuePutBackIsMaskedEverywhere(t *testing.T) {
	m, v := newMasker()
	m.finder = keyOnlyFinder{}
	short := "s3cr3t" // shorter than vault.MinGlobalLen
	ph := v.Add(short)
	// NoNaa put the value back into an answer and an Edit input.
	_ = m.UnmaskText("the password is " + ph)
	body := `{"messages":[` +
		`{"role":"assistant","content":[{"type":"text","text":"the password is ` + short + `"},` +
		`{"type":"tool_use","id":"e","name":"Edit","input":{"new_string":"pw=` + short + `"}}]},` +
		`{"role":"user","content":"a s3cr3t word in user text"}]}`
	out, _, err := m.MaskRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	if !strings.Contains(got, "the password is "+ph) || !strings.Contains(got, "pw="+ph) {
		t.Errorf("model text not masked: %s", got)
	}
	// A compaction summary or subagent prompt comes back as user text.
	if !strings.Contains(got, "a "+ph+" word in user text") {
		t.Errorf("restored value in user text not masked: %s", got)
	}
}

func TestDocumentSourcesAndCitations(t *testing.T) {
	m, v := newMasker(secret)
	ph := v.Add(secret)
	body := `{"messages":[{"role":"user","content":[` +
		`{"type":"document","title":"t ` + secret + `","source":{"type":"content","content":[{"type":"text","text":"c ` + secret + `"}]}},` +
		`{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"AAAA"}},` +
		`{"type":"text","text":"x","citations":[{"type":"char_location","cited_text":"q ` + secret + `"}]}]}]}`
	out, stats, err := m.MaskRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), secret) || strings.Count(string(out), ph) != 3 {
		t.Errorf("not all masked: %s", out)
	}
	if len(stats.UnknownBlocks) != 1 || stats.UnknownBlocks[0] != "document:base64" {
		t.Errorf("unknown = %v", stats.UnknownBlocks)
	}
}

func TestOrdinaryShortValueStaysLocal(t *testing.T) {
	m, v := newMasker()
	m.finder = keyOnlyFinder{}
	body := `{"messages":[` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"a","content":"API_KEY=test"}]},` +
		`{"role":"user","content":"run go test ./..."}]}`
	out, _, err := m.MaskRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	if !strings.Contains(got, "API_KEY="+v.Add("test")) || !strings.Contains(got, "run go test ./...") {
		t.Errorf("got %s", got)
	}
}

func TestRandomShortValueSpreadsWithinRequest(t *testing.T) {
	m, v := newMasker()
	m.finder = keyOnlyFinder{}
	body := `{"messages":[` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"a","content":"API_KEY=s3cr3t"}]},` +
		`{"role":"user","content":"is s3cr3t right?"}]}`
	out, _, err := m.MaskRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "s3cr3t") || !strings.Contains(string(out), "is "+v.Add("s3cr3t")+" right?") {
		t.Errorf("got %s", out)
	}
}

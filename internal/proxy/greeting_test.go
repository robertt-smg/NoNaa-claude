package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/robertt-smg/NoNaa-claude/internal/jsontree"
)

var testFacts = statusFacts{Seq: 57, Version: "v9", Started: time.Date(2026, 12, 1, 11, 23, 0, 0, time.UTC),
	Now: time.Date(2026, 12, 1, 12, 31, 0, 0, time.UTC), Port: 28787, Known: 3, Masked: 2}

const tools = `"tools":[{"name":"Read"}]`

func TestIsGreeting(t *testing.T) {
	for text, want := range map[string]bool{
		"hello NoNaa, how old are you?": true, "Hallo nanaa!": true, "hi, nonaa": true,
		"  hey Nonna": true, "HELLO NONAA": true,
		"hello world": false, "say hello nonaa": false, "hello NONAA_ABCDEFGHIJ": false, "hello nonaap": false,
	} {
		if got := isGreeting(text); got != want {
			t.Errorf("isGreeting(%q) = %v, want %v", text, got, want)
		}
	}
}

func TestAddStatusStringContent(t *testing.T) {
	body := `{` + tools + `,"messages":[{"role":"user","content":"hello NoNaa, how old are you?"}]}`
	out, added, err := addStatus([]byte(body), fixedNote)
	if err != nil || !added {
		t.Fatalf("added=%v err=%v", added, err)
	}
	root, err := jsontree.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	blocks := root.Get("messages").Elems[0].Get("content")
	if blocks.Kind != jsontree.Array || len(blocks.Elems) != 2 ||
		blocks.Elems[0].GetString("text") != "hello NoNaa, how old are you?" {
		t.Fatalf("content = %s", out)
	}
	got := blocks.Elems[1].GetString("text")
	if !strings.HasPrefix(got, "[Note from NoNaa") ||
		!strings.Contains(got, "request #57, version v9") || !strings.Contains(got, "age 1 h 8 min") {
		t.Errorf("note = %q", got)
	}
}

// messageText joins the text of message i, for string and block content.
func messageText(out []byte, i int) string {
	root, err := jsontree.Parse(out)
	if err != nil {
		return "invalid JSON: " + err.Error()
	}
	content := root.Get("messages").Elems[i].Get("content")
	if content.Kind == jsontree.String {
		return content.Str
	}
	var parts []string
	for _, b := range content.Elems {
		parts = append(parts, b.GetString("text"))
	}
	return strings.Join(parts, "\n")
}

func TestAddStatusBlockContentKeepsUserBlock(t *testing.T) {
	user := `{"type":"text","text":"Hello nonaa!","cache_control":{"type":"ephemeral"}}`
	body := `{` + tools + `,"messages":[{"role":"user","content":[` + user + `]}]}`
	out, added, err := addStatus([]byte(body), fixedNote)
	if err != nil || !added {
		t.Fatalf("added=%v err=%v", added, err)
	}
	if !strings.Contains(string(out), user+`,{"type":"text","text":"[Note from NoNaa`) {
		t.Errorf("out = %s", out)
	}
	if _, err := jsontree.Parse(out); err != nil {
		t.Errorf("invalid JSON: %v", err)
	}
}

func TestAddStatusFindsTurnStartAfterToolCalls(t *testing.T) {
	body := `{` + tools + `,"messages":[` +
		`{"role":"user","content":[{"type":"text","text":"hello nonaa"},{"type":"text","text":"<system-reminder>x</system-reminder>"}]},` +
		`{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"Read","input":{}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":"hello nonaa from a file"},` +
		`{"type":"text","text":"<system-reminder>y</system-reminder>"}]}]}`
	out, added, err := addStatus([]byte(body), fixedNote)
	if err != nil || !added {
		t.Fatalf("added=%v err=%v", added, err)
	}
	root, _ := jsontree.Parse(out)
	first := root.Get("messages").Elems[0].Get("content")
	if len(first.Elems) != 3 || !strings.HasPrefix(first.Elems[1].GetString("text"), "[Note from NoNaa") {
		t.Errorf("note not after the greeting: %s", out)
	}
}

func TestAddStatusSkips(t *testing.T) {
	for name, body := range map[string]string{
		"no tools (side request)": `{"messages":[{"role":"user","content":"hello nonaa"}]}`,
		"older turn": `{` + tools + `,"messages":[{"role":"user","content":"hello nonaa"},` +
			`{"role":"assistant","content":"hi"},{"role":"user","content":"thanks"}]}`,
		"greeting only in a tool result": `{` + tools + `,"messages":[{"role":"user","content":[` +
			`{"type":"tool_result","tool_use_id":"t","content":"hello nonaa"}]}]}`,
		"not at the start": `{` + tools + `,"messages":[{"role":"user","content":"please say hello nonaa"}]}`,
	} {
		out, added, err := addStatus([]byte(body), fixedNote)
		if err != nil || added || string(out) != body {
			t.Errorf("%s: added=%v err=%v out=%s", name, added, err, out)
		}
	}
}

func TestGreetingThroughProxyStaysMasked(t *testing.T) {
	front, seen, logBuf, ph := newTestProxy(t, func(w http.ResponseWriter, ph string) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"content":[{"type":"text","text":"hi"}]}`)
	})
	body := `{` + tools + `,"messages":[{"role":"user","content":[{"type":"text","text":"hello NoNaa, my key is API_KEY=` + canary + `"}]}]}`
	resp := post(t, front.URL+"/v1/messages", body)
	io.ReadAll(resp.Body)
	resp.Body.Close()
	front.Close() // waits for the handler, which logs after the response
	if strings.Contains(seen.body, canary) || !strings.Contains(seen.body, ph) {
		t.Errorf("secret not masked upstream: %s", seen.body)
	}
	if !strings.Contains(seen.body, "[Note from NoNaa") || !strings.Contains(seen.body, "secrets known 1") {
		t.Errorf("note missing upstream: %s", seen.body)
	}
	if !strings.Contains(logBuf.String(), "status note added") {
		t.Errorf("log = %q", logBuf.String())
	}
}

func TestCountTokensGetsNoNote(t *testing.T) {
	front, seen, _, _ := newTestProxy(t, func(w http.ResponseWriter, ph string) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"input_tokens":1}`)
	})
	body := `{` + tools + `,"messages":[{"role":"user","content":"hello nonaa"}]}`
	resp := post(t, front.URL+"/v1/messages/count_tokens", body)
	resp.Body.Close()
	if seen.body != body {
		t.Errorf("count_tokens body changed: %s", seen.body)
	}
}

var fixedNote noteSource = func(string) string { return statusNote(testFacts) }

func TestNoteStaysTheSameWithinATurn(t *testing.T) {
	var cache noteCache
	first := `{` + tools + `,"messages":[{"role":"user","content":"hello nonaa"}]}`
	later := `{` + tools + `,"messages":[{"role":"user","content":"hello nonaa"},` +
		`{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"Read","input":{}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":"x"}]}]}`
	f1, f2 := testFacts, testFacts
	f2.Seq = 58
	out1, _, _ := addStatus([]byte(first), cache.source(f1))
	out2, _, _ := addStatus([]byte(later), cache.source(f2))
	if messageText(out1, 0) != messageText(out2, 0) || !strings.Contains(messageText(out2, 0), "request #57") {
		t.Errorf("note changed within the turn:\n%s\n%s", out1, out2)
	}
	// The same greeting as a new turn gets a new note.
	next := `{` + tools + `,"messages":[{"role":"user","content":"hello nonaa"},{"role":"assistant","content":"hi"},` +
		`{"role":"user","content":"hello nonaa"}]}`
	out3, _, _ := addStatus([]byte(next), cache.source(f2))
	if !strings.Contains(messageText(out3, 2), "request #58") {
		t.Errorf("new turn reused the old note: %s", out3)
	}
}

func TestGreetingAcrossALineBreak(t *testing.T) {
	body := `{` + tools + `,"messages":[{"role":"user","content":"hello\nNoNaa"}]}`
	if _, added, err := addStatus([]byte(body), fixedNote); err != nil || !added {
		t.Errorf("added=%v err=%v", added, err)
	}
}

func TestNoteIgnoresMovingCacheControlAndSeparatesSessions(t *testing.T) {
	var cache noteCache
	meta := func(session string) string { return `"metadata":{"user_id":"` + session + `"},` }
	first := `{` + meta("s1") + tools + `,"messages":[{"role":"user","content":[` +
		`{"type":"text","text":"hello nonaa","cache_control":{"type":"ephemeral"}}]}]}`
	later := `{` + meta("s1") + tools + `,"messages":[{"role":"user","content":[{"type":"text","text":"hello nonaa"}]},` +
		`{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"Read","input":{}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":"x","cache_control":{"type":"ephemeral"}}]}]}`
	other := strings.Replace(first, `"s1"`, `"s2"`, 1)
	f1, f2, f3 := testFacts, testFacts, testFacts
	f2.Seq, f3.Seq = 58, 59
	out1, _, _ := addStatus([]byte(first), cache.source(f1))
	out2, _, _ := addStatus([]byte(later), cache.source(f2))
	out3, _, _ := addStatus([]byte(other), cache.source(f3))
	if !strings.Contains(string(out1), "request #57") || !strings.Contains(string(out2), "request #57") {
		t.Errorf("note changed within the turn: %s | %s", out1, out2)
	}
	if !strings.Contains(string(out3), "request #59") {
		t.Errorf("another session reused the note: %s", out3)
	}
	f4 := testFacts
	f4.Seq, f4.Now = 60, testFacts.Now.Add(2*noteTTL)
	if out4, _, _ := addStatus([]byte(first), cache.source(f4)); !strings.Contains(string(out4), "request #60") {
		t.Errorf("an expired note came back: %s", out4)
	}
}

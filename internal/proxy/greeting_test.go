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
	out, added, err := addStatus([]byte(body), testFacts)
	if err != nil || !added {
		t.Fatalf("added=%v err=%v", added, err)
	}
	root, err := jsontree.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	got := root.Get("messages").Elems[0].GetString("content")
	if !strings.HasPrefix(got, "hello NoNaa, how old are you?\n\n[Note from NoNaa") ||
		!strings.Contains(got, "request #57, version v9") || !strings.Contains(got, "age 1 h 8 min") {
		t.Errorf("content = %q", got)
	}
}

func TestAddStatusBlockContentKeepsUserBlock(t *testing.T) {
	user := `{"type":"text","text":"Hello nonaa!","cache_control":{"type":"ephemeral"}}`
	body := `{` + tools + `,"messages":[{"role":"user","content":[` + user + `]}]}`
	out, added, err := addStatus([]byte(body), testFacts)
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
	out, added, err := addStatus([]byte(body), testFacts)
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
		out, added, err := addStatus([]byte(body), testFacts)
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

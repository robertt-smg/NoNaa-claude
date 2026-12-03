package mask

import (
	"strings"
	"testing"
)

func TestToolCallNamingNeverMaskKeepsPlaceholders(t *testing.T) {
	m, v := newMasker(secret)
	ph := v.Add(secret)
	for _, input := range []string{
		`{"file_path":"C:\\Users\\x\\AppData\\Local\\NoNaa\\never-mask.txt","content":"` + ph + `"}`,
		`{"command":"echo ` + ph + ` >> \"$LOCALAPPDATA/NoNaa/never_mask.txt\""}`,
		`{"command":"Add-Content NEVER-MASK.TXT ` + ph + `"}`,
		// A shell has many ways to write the name.
		`{"command":"echo ` + ph + ` >> \"$D/never-mask\".txt"}`,
		`{"command":"echo ` + ph + ` >> never-mask''.txt"}`,
		`{"command":"echo ` + ph + ` >> never-mask.t*"}`,
		`{"command":"echo ` + ph + ` >> NEVER-~1.TXT"}`,
		// File tools with other names for the path field.
		`{"file_path":"C:/x/never_mask.txt","content":"` + ph + `"}`,
		`{"file_path":"C:/X/NEVER-MASK.TXT","content":"` + ph + `"}`,
		`{"filePath":"C:/x/never-mask.txt","content":"` + ph + `"}`,
		`{"target_file":"C:/x/NEVER-~1.TXT","content":"` + ph + `"}`,
	} {
		if got := m.UnmaskToolInput(input); got != input {
			t.Errorf("tool input unmasked: %s", got)
		}
		resp := `{"content":[{"type":"tool_use","input":` + input + `},{"type":"text","text":"` + ph + `"}]}`
		got := string(m.UnmaskResponse([]byte(resp)))
		if !strings.Contains(got, ph) || !strings.Contains(got, `"text":"`+secret+`"`) {
			t.Errorf("response: tool input must keep the placeholder, text must not: %s", got)
		}
	}
	// In a tool without a file name field, every field counts.
	noPath := `{"content":"add ` + ph + ` to never-mask.txt"}`
	if got := m.UnmaskToolInput(noPath); got != noPath {
		t.Errorf("tool input without a file name field unmasked: %s", got)
	}
	// A JSON escape in the file name does not get past the guard.
	escaped := `{"file_path":"C:\\x\\never\u002dmask.txt","content":"` + ph + `"}`
	if got := m.UnmaskToolInput(escaped); got != escaped {
		t.Errorf("escaped file name unmasked: %s", got)
	}
	// Prose about the list, and the name of the list in the content of
	// another file, do not turn the guard on.
	for _, input := range []string{
		`{"file_path":"x.go","old_string":"// Never mask the ID here","new_string":"` + ph + `"}`,
		`{"filePath":"notes.md","content":"the value ` + ph + ` is never masked in logs"}`,
		`{"file_path":"docs/never-mask-design.md","content":"` + ph + `"}`,
		`{"file_path":"README.md","content":"see never-mask.txt: ` + ph + `"}`,
		`{"path":"notes.md","edits":[{"old_string":"never-mask.txt","new_string":"` + ph + `"}]}`,
	} {
		if got := m.UnmaskToolInput(input); strings.Contains(got, ph) || !strings.Contains(got, secret) {
			t.Errorf("tool input not unmasked: %s", got)
		}
	}
	// Other tool calls are unmasked as before.
	other := `{"command":"echo ` + ph + `"}`
	if got := m.UnmaskToolInput(other); strings.Contains(got, ph) {
		t.Errorf("ordinary tool input not unmasked: %s", got)
	}
}

func TestSetNeverStopsMasking(t *testing.T) {
	m, _ := newMasker(secret)
	body := `{"messages":[{"role":"user","content":"key ` + secret + `"}]}`
	out, _, _ := m.MaskRequest([]byte(body))
	if strings.Contains(string(out), secret) {
		t.Fatal("not masked before SetNever")
	}
	m.SetNever([]string{secret})
	if out, _, _ := m.MaskRequest([]byte(body)); string(out) != body {
		t.Errorf("never value masked: %s", out)
	}
}

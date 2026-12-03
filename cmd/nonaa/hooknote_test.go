package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/robertt-smg/NoNaa-claude/internal/vault"
)

func TestSessionStartOutputCarriesPlaceholderNote(t *testing.T) {
	var got struct {
		HookSpecificOutput struct {
			HookEventName     string `json:"hookEventName"`
			AdditionalContext string `json:"additionalContext"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(sessionStartOutput(hookNote(env(map[string]string{"ANTHROPIC_BASE_URL": "http://127.0.0.1:20001/claude-code"}), 20001)), &got); err != nil {
		t.Fatal(err)
	}
	if got.HookSpecificOutput.HookEventName != "SessionStart" {
		t.Errorf("hookEventName = %q", got.HookSpecificOutput.HookEventName)
	}
	note := got.HookSpecificOutput.AdditionalContext
	if !strings.Contains(note, vault.Prefix+" plus 10 characters") || !strings.Contains(note, "Never put it into commits") {
		t.Errorf("note misses the placeholder form or the tool-call warning:\n%s", note)
	}
}

func env(vars map[string]string) func(string) string {
	return func(name string) string { return vars[name] }
}

func TestHookNoteWarnsOnBypass(t *testing.T) {
	const oursOld = "http://127.0.0.1:20001"
	const oursNew = "http://127.0.0.1:20001/claude-code"
	for name, c := range map[string]struct {
		vars map[string]string
		want string
	}{
		"new format":        {map[string]string{"ANTHROPIC_BASE_URL": oursNew}, placeholderNote},
		"new with slash":    {map[string]string{"ANTHROPIC_BASE_URL": oursNew + "/"}, placeholderNote},
		"old format":        {map[string]string{"ANTHROPIC_BASE_URL": oursOld}, placeholderNote},
		"old with slash":    {map[string]string{"ANTHROPIC_BASE_URL": oursOld + "/"}, placeholderNote},
		"bedrock off":       {map[string]string{"ANTHROPIC_BASE_URL": oursNew, "CLAUDE_CODE_USE_BEDROCK": "0"}, placeholderNote},
		"empty (cancelled)": {map[string]string{}, bypassNote},
		"other gateway":     {map[string]string{"ANTHROPIC_BASE_URL": "https://gateway.example"}, bypassNote},
		"other port":        {map[string]string{"ANTHROPIC_BASE_URL": "http://127.0.0.1:20002"}, bypassNote},
		"vertex":            {map[string]string{"ANTHROPIC_BASE_URL": oursNew, "CLAUDE_CODE_USE_VERTEX": "1"}, bypassNote},
	} {
		if got := hookNote(env(c.vars), 20001); got != c.want {
			t.Errorf("%s: got %.50q, want %.50q", name, got, c.want)
		}
	}
}

func TestHookNoteKnowsAllProviders(t *testing.T) {
	for _, name := range otherProviders {
		vars := map[string]string{"ANTHROPIC_BASE_URL": "http://127.0.0.1:20001/claude-code", name: "1"}
		if hookNote(env(vars), 20001) != bypassNote {
			t.Errorf("%s=1 gave no warning", name)
		}
	}
	if len(otherProviders) != 6 {
		t.Errorf("providers = %v", otherProviders)
	}
}

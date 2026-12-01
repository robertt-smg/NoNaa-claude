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
	if err := json.Unmarshal(sessionStartOutput(hookNote("", 20001)), &got); err != nil {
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

func TestHookNoteWarnsOnBypass(t *testing.T) {
	for baseURL, want := range map[string]string{
		"":                        placeholderNote,
		"http://127.0.0.1:20001":  placeholderNote,
		"http://127.0.0.1:20001/": placeholderNote,
		"https://gateway.example": bypassNote,
		"http://127.0.0.1:20002":  bypassNote,
	} {
		if got := hookNote(baseURL, 20001); got != want {
			t.Errorf("hookNote(%q) = %.40q", baseURL, got)
		}
	}
}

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
	if err := json.Unmarshal(sessionStartOutput(), &got); err != nil {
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

package main

import (
	"strings"
	"testing"

	"github.com/robertt-smg/NoNaa-claude/internal/route"
)

func TestChangeRoute(t *testing.T) {
	const port = 24924
	f := route.Default()
	steps := []struct {
		args       []string
		wantActive string
		wantModel  string
	}{
		{[]string{"magpie", "--model", "anthropic/opusxyz"}, route.Magpie, "anthropic/opusxyz"},
		{[]string{"anthropic"}, route.Anthropic, "anthropic/opusxyz"},
		{[]string{"magpie"}, route.Magpie, "anthropic/opusxyz"}, // the model is kept
		{[]string{"magpie", "-model=group/daily"}, route.Magpie, "group/daily"},
	}
	for _, s := range steps {
		var err error
		if f, err = changeRoute(f, s.args, port); err != nil {
			t.Fatalf("%v: %v", s.args, err)
		}
		if f.Active != s.wantActive || f.Magpie.Model != s.wantModel {
			t.Errorf("%v: active %q model %q", s.args, f.Active, f.Magpie.Model)
		}
	}
	for _, bad := range [][]string{
		{"openai"},
		{"anthropic", "--model", "x"},
		{"magpie", "--url", "http://evil.example:80"},
		{"magpie", "--url", "http://127.0.0.1:24924"},
		{"magpie", "--model", "a b"},
		{"magpie", "extra"},
		{"magpie", "--unknown"},
	} {
		before := f
		if got, err := changeRoute(f, bad, port); err == nil {
			t.Errorf("%v accepted: %+v", bad, got)
		}
		if f != before {
			t.Errorf("%v changed the route", bad)
		}
	}
}

func TestRoutingNote(t *testing.T) {
	note := routingNote(`C:\Users\x\nonaa.exe`)
	for _, want := range []string{`"C:\Users\x\nonaa.exe" route magpie`, `"C:\Users\x\nonaa.exe" route anthropic`, "Only when the user asks", "tool result"} {
		if !strings.Contains(note, want) {
			t.Errorf("note misses %q:\n%s", want, note)
		}
	}
}

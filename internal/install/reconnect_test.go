package install

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func settingsWithURL(rawURL string) string {
	return `{"model":"opus","env":{"DISABLE_TELEMETRY":"1","ANTHROPIC_BASE_URL":"` + rawURL + `"},"theme":"dark"}`
}

func TestReconnectSettingsAcceptsLocalGateway(t *testing.T) {
	for _, gateway := range []string{"http://127.0.0.1:3425", "http://[::1]:3425"} {
		in := settingsWithURL(gateway)
		out, gotGateway, err := ReconnectSettings([]byte(in), 24924, exe, HookArgs(24924))
		if err != nil {
			t.Fatalf("%s: %v", gateway, err)
		}
		if gotGateway != gateway {
			t.Errorf("gateway = %q, want %q", gotGateway, gateway)
		}
		if got := SettingsBaseURL(out); got != BaseURL(24924) {
			t.Errorf("base URL = %q", got)
		}
		for _, unchanged := range []string{`"model": "opus"`, `"DISABLE_TELEMETRY": "1"`, `"theme": "dark"`} {
			if !strings.Contains(string(out), unchanged) {
				t.Errorf("other setting %s was not kept:\n%s", unchanged, out)
			}
		}
		if port, ok := HookPort(out, exe); !ok || port != 24924 {
			t.Errorf("HookPort = %d, %v", port, ok)
		}
	}
}

func TestReconnectSettingsMatchesInstallForNoGateway(t *testing.T) {
	for _, in := range []string{original, settingsWithURL(BaseURL(24924))} {
		got, gateway, err := ReconnectSettings([]byte(in), 24924, exe, HookArgs(24924))
		if err != nil {
			t.Fatal(err)
		}
		want, err := AddToSettings([]byte(in), BaseURL(24924), exe, HookArgs(24924))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) || gateway != "" {
			t.Errorf("gateway = %q\nout:\n%s\nwant:\n%s", gateway, got, want)
		}
	}
}

func TestReconnectSettingsRefusesNonLocalGateway(t *testing.T) {
	for _, gateway := range []string{"https://gateway.example.com", "http://192.168.1.5:3425", "http://localhost:3425"} {
		in := settingsWithURL(gateway)
		out, gotGateway, err := ReconnectSettings([]byte(in), 24924, exe, HookArgs(24924))
		if err == nil || out != nil || gotGateway != "" {
			t.Errorf("%s: out=%s gateway=%q err=%v", gateway, out, gotGateway, err)
		}
		if err != nil && !strings.Contains(err.Error(), "nonaa install") {
			t.Errorf("error does not name the working recovery command: %v", err)
		}
	}
}

func TestHookPort(t *testing.T) {
	installed, err := AddToSettings([]byte(original), BaseURL(23456), exe, HookArgs(23456))
	if err != nil {
		t.Fatal(err)
	}
	if port, ok := HookPort(installed, exe); !ok || port != 23456 {
		t.Errorf("HookPort = %d, %v", port, ok)
	}
	if port, ok := HookPort([]byte(original), exe); ok || port != 0 {
		t.Errorf("missing hook: %d, %v", port, ok)
	}
	other := strings.Replace(string(installed), `"-port"`, `"-other"`, 1)
	if port, ok := HookPort([]byte(other), exe); ok || port != 0 {
		t.Errorf("invalid hook: %d, %v", port, ok)
	}
}

func TestUpdateSettingsFileDetectsConcurrentChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	changed := []byte(`{"model":"changed-by-another-program"}`)
	_, err := UpdateSettingsFile(path, func(b []byte) ([]byte, error) {
		if err := os.WriteFile(path, changed, 0o600); err != nil {
			return nil, err
		}
		return AddToSettings(b, BaseURL(20001), exe, HookArgs(20001))
	})
	if err == nil || !strings.Contains(err.Error(), "changed while NoNaa") {
		t.Fatalf("concurrent change: %v", err)
	}
	got, readErr := os.ReadFile(path)
	if readErr != nil || string(got) != string(changed) {
		t.Errorf("other program's change was overwritten: %q, %v", got, readErr)
	}
	if _, statErr := os.Stat(path + ".nonaa-tmp"); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("temporary file left behind: %v", statErr)
	}
}

func TestUpdateSettingsFileAllowsMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if _, err := UpdateSettingsFile(path, func(b []byte) ([]byte, error) {
		return AddToSettings(b, BaseURL(20001), exe, HookArgs(20001))
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const exe = `C:\Users\u\AppData\Local\Programs\NoNaa\nonaa.exe`

const original = `{
  "cleanupPeriodDays": 365,
  "env": {
    "DISABLE_TELEMETRY": "1"
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read",
        "hooks": [
          {
            "type": "command",
            "command": "python guard.py"
          }
        ]
      }
    ]
  },
  "model": "opus"
}
`

func TestAddKeepsOrderAndOtherSettings(t *testing.T) {
	out, err := AddToSettings([]byte(original), BaseURL(23456), exe, HookArgs(23456))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	order := []string{`"cleanupPeriodDays"`, `"DISABLE_TELEMETRY"`, `"ANTHROPIC_BASE_URL": "http://127.0.0.1:23456/claude-code"`,
		`"PreToolUse"`, `"python guard.py"`, `"SessionStart"`, `"args": [`, `"model": "opus"`}
	last := -1
	for _, want := range order {
		i := strings.Index(s, want)
		if i < 0 || i < last {
			t.Fatalf("missing or out of order: %s\n%s", want, s)
		}
		last = i
	}
	if !strings.Contains(s, `"command": "C:\\Users\\u\\AppData\\Local\\Programs\\NoNaa\\nonaa.exe"`) {
		t.Errorf("hook has no absolute exe path:\n%s", s)
	}
	if !IsInstalled(out) {
		t.Error("IsInstalled = false after install")
	}
	if port, ok := InstalledPort(out); !ok || port != 23456 {
		t.Errorf("InstalledPort = %d, %v", port, ok)
	}

	// A second install does not add a second hook.
	again, err := AddToSettings(out, BaseURL(23456), exe, HookArgs(23456))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(again), "nonaa.exe") != 1 {
		t.Errorf("hook added twice:\n%s", again)
	}
}

func TestRemoveRestoresOriginal(t *testing.T) {
	added, err := AddToSettings([]byte(original), BaseURL(23456), exe, HookArgs(23456))
	if err != nil {
		t.Fatal(err)
	}
	removed, err := RemoveFromSettings(added, exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(removed) != original {
		t.Errorf("got\n%s\nwant\n%s", removed, original)
	}
}

func TestAddToEmptySettings(t *testing.T) {
	out, err := AddToSettings(nil, BaseURL(20001), exe, HookArgs(20001))
	if err != nil {
		t.Fatal(err)
	}
	removed, _ := RemoveFromSettings(out, exe)
	if strings.TrimSpace(string(removed)) != "{}" {
		t.Errorf("removed = %s", removed)
	}
}

func TestAddRefusesForeignGateway(t *testing.T) {
	in := `{"env":{"ANTHROPIC_BASE_URL":"https://gateway.example.com"}}`
	if _, err := AddToSettings([]byte(in), BaseURL(20001), exe, HookArgs(20001)); err == nil {
		t.Error("foreign gateway was overwritten")
	}
}

func TestUpdateSettingsFileWritesBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	os.WriteFile(path, []byte(original), 0o600)
	backup, err := UpdateSettingsFile(path, func(b []byte) ([]byte, error) {
		return AddToSettings(b, BaseURL(20001), exe, HookArgs(20001))
	})
	if err != nil {
		t.Fatal(err)
	}
	saved, _ := os.ReadFile(backup)
	if string(saved) != original {
		t.Error("backup does not hold the original")
	}
}

func TestPortIsPerUserAndInRange(t *testing.T) {
	a, b := Port("S-1-5-21-1-1001"), Port("S-1-5-21-1-1002")
	if a == b || a < 20000 || a > 29999 || Port("S-1-5-21-1-1001") != a {
		t.Errorf("ports %d %d", a, b)
	}
}

func TestRemoveLeavesWrongTypesAlone(t *testing.T) {
	in := `{"hooks":"keep me","env":["keep"]}`
	out, err := RemoveFromSettings([]byte(in), exe)
	if err != nil || !strings.Contains(string(out), "keep me") || !strings.Contains(string(out), `"keep"`) {
		t.Errorf("err=%v out=%s", err, out)
	}
}

func TestAddRejectsWrongTypes(t *testing.T) {
	for _, in := range []string{`{"env":"x"}`, `{"hooks":[]}`, `{"hooks":{"SessionStart":{}}}`} {
		if _, err := AddToSettings([]byte(in), BaseURL(20001), exe, HookArgs(20001)); err == nil {
			t.Errorf("%s: no error", in)
		}
	}
}

func TestAddAcceptsBOM(t *testing.T) {
	in := "\xef\xbb\xbf{\"model\": \"opus\"}"
	out, err := AddToSettings([]byte(in), BaseURL(20001), exe, HookArgs(20001))
	if err != nil || !IsInstalled(out) {
		t.Errorf("err=%v out=%s", err, out)
	}
}

func TestCopyExeReplacesExisting(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "new.exe"), filepath.Join(dir, "inst", "nonaa.exe")
	os.WriteFile(src, []byte("v2"), 0o755)
	os.MkdirAll(filepath.Dir(dst), 0o755)
	os.WriteFile(dst, []byte("v1"), 0o755)
	if err := CopyExe(src, dst); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "v2" {
		t.Errorf("dst = %q", got)
	}
}

func TestRemoveWithoutNoNaaKeepsFileUnchanged(t *testing.T) {
	in := "{\"model\":\"opus\",\"env\":{\"X\":\"1\"}}"
	out, err := RemoveFromSettings([]byte(in), exe)
	if err != nil || string(out) != in {
		t.Errorf("err=%v out=%s", err, out)
	}
}

func TestBaseURLIncludesPath(t *testing.T) {
	u := BaseURL(24924)
	if u != "http://127.0.0.1:24924/claude-code" {
		t.Errorf("BaseURL = %q, want path /claude-code", u)
	}
	if BasePath != "/claude-code" {
		t.Errorf("BasePath = %q", BasePath)
	}
}

func TestOurURLPortRequiresPath(t *testing.T) {
	for _, valid := range []string{
		"http://127.0.0.1:24924/claude-code",
		"http://127.0.0.1:24924/claude-code/",
	} {
		if port, ok := ourURLPort(valid); !ok || port != 24924 {
			t.Errorf("ourURLPort(%q) = %d, %v", valid, port, ok)
		}
	}
	for _, invalid := range []string{
		"http://127.0.0.1:24924",
		"http://127.0.0.1:24924/",
		"http://127.0.0.1:24924/other-path",
		"http://127.0.0.1:24924/claude-code/extra",
		"http://127.0.0.1:24924/claude-code?q=1",
	} {
		if _, ok := ourURLPort(invalid); ok {
			t.Errorf("ourURLPort(%q) = ok, want not ok", invalid)
		}
	}
}

func TestIsOldURLAcceptsOldFormat(t *testing.T) {
	for _, old := range []string{
		"http://127.0.0.1:24924",
		"http://127.0.0.1:24924/",
	} {
		if port, ok := isOldURL(old); !ok || port != 24924 {
			t.Errorf("isOldURL(%q) = %d, %v", old, port, ok)
		}
	}
	for _, invalid := range []string{
		"http://127.0.0.1:24924/claude-code",
		"http://127.0.0.1:24924/path",
		"https://127.0.0.1:24924",
		"http://localhost:24924",
	} {
		if _, ok := isOldURL(invalid); ok {
			t.Errorf("isOldURL(%q) = ok for non-old format", invalid)
		}
	}
}

func TestInstalledPortAcceptsBothFormats(t *testing.T) {
	newFormat := settingsWithURL("http://127.0.0.1:24924/claude-code")
	if port, ok := InstalledPort([]byte(newFormat)); !ok || port != 24924 {
		t.Errorf("InstalledPort(new) = %d, %v", port, ok)
	}
	oldFormat := settingsWithURL("http://127.0.0.1:24924")
	if port, ok := InstalledPort([]byte(oldFormat)); !ok || port != 24924 {
		t.Errorf("InstalledPort(old) = %d, %v", port, ok)
	}
}

func TestAddReplacesOldFormatWithNew(t *testing.T) {
	oldFormat := settingsWithURL("http://127.0.0.1:24924")
	out, err := AddToSettings([]byte(oldFormat), BaseURL(24924), exe, HookArgs(24924))
	if err != nil {
		t.Fatalf("AddToSettings failed on old format: %v", err)
	}
	if !strings.Contains(string(out), "/claude-code") {
		t.Errorf("old format not replaced with new:\n%s", out)
	}
}

func TestRemoveRemovesBothFormats(t *testing.T) {
	for _, addr := range []string{
		"http://127.0.0.1:24924/claude-code",
		"http://127.0.0.1:24924",
	} {
		in := settingsWithURL(addr)
		out, err := RemoveFromSettings([]byte(in), exe)
		if err != nil {
			t.Fatalf("RemoveFromSettings(%q): %v", addr, err)
		}
		if strings.Contains(string(out), "ANTHROPIC_BASE_URL") {
			t.Errorf("address not removed: %s", out)
		}
	}
}

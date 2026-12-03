package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsOurURLStrict(t *testing.T) {
	for _, valid := range []string{"http://127.0.0.1:24924/claude-code", "http://127.0.0.1:24924/claude-code/"} {
		if !isOurURL(valid) {
			t.Errorf("%q was not recognized", valid)
		}
	}
	for _, invalid := range []string{
		"http://127.0.0.1:24924",
		"http://127.0.0.1:24924/",
		"http://127.0.0.1:24924@evil.example",
		"http://127.0.0.1:24924.evil.example",
		"http://127.0.0.1:24924/other-path",
		"http://127.0.0.1:24924/claude-code?x=1",
		"https://127.0.0.1:24924/claude-code",
		"http://127.0.0.1:80/claude-code",
	} {
		if isOurURL(invalid) {
			t.Errorf("%q was accepted as NoNaa", invalid)
		}
	}
}

func TestIsOurAddressAcceptsOldAndNewFormat(t *testing.T) {
	for _, ours := range []string{"http://127.0.0.1:20001/claude-code", "http://127.0.0.1:20001", "http://127.0.0.1:20001/"} {
		if !IsOurAddress(ours) {
			t.Errorf("%q was not recognized", ours)
		}
	}
	for _, foreign := range []string{"", "http://127.0.0.1:20001/other", "https://127.0.0.1:20001", "http://127.0.0.2:20001"} {
		if IsOurAddress(foreign) {
			t.Errorf("%q was accepted as NoNaa", foreign)
		}
	}
}

func TestReconnectSettingsRedactsRejectedURL(t *testing.T) {
	credential := strings.Repeat("p", 12)
	query := strings.Repeat("q", 12)
	gateway := "https://user:" + credential + "@gateway.example.com/path?token=" + query
	_, _, err := ReconnectSettings([]byte(settingsWithURL(gateway)), 24924, exe, HookArgs(24924))
	if err == nil {
		t.Fatal("remote gateway was accepted")
	}
	if strings.Contains(err.Error(), credential) || strings.Contains(err.Error(), query) {
		t.Errorf("error contains URL credentials: %v", err)
	}
	if !strings.Contains(err.Error(), "https://gateway.example.com") {
		t.Errorf("error does not contain the safe origin: %v", err)
	}
}

func TestReconnectSettingsRefusesLocalURLCredentials(t *testing.T) {
	credential := strings.Repeat("p", 12)
	gateway := "http://user:" + credential + "@127.0.0.1:3425/path"
	_, _, err := ReconnectSettings([]byte(settingsWithURL(gateway)), 24924, exe, HookArgs(24924))
	if err == nil {
		t.Fatal("a local URL with user information was accepted")
	}
	if strings.Contains(err.Error(), credential) {
		t.Errorf("error contains URL credentials: %v", err)
	}
	if !strings.Contains(err.Error(), "http://127.0.0.1:3425") {
		t.Errorf("error does not contain the safe origin: %v", err)
	}
}

func TestWriteSettingsTempUsesUniqueFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	first, err := writeSettingsTemp(path, []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(first)
	second, err := writeSettingsTemp(path, []byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(second)
	if first == second {
		t.Fatalf("both writes used %q", first)
	}
	for path, want := range map[string]string{first: "first", second: "second"} {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != want {
			t.Errorf("%s: %q, %v", path, data, err)
		}
	}
}

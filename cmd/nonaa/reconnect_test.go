package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/robertt-smg/NoNaa-claude/internal/install"
	"github.com/robertt-smg/NoNaa-claude/internal/route"
)

const reconnectTestPort = 24924

func reconnectTestPaths(t *testing.T) install.Paths {
	t.Helper()
	dir := t.TempDir()
	return install.Paths{
		DataDir:  filepath.Join(dir, "data"),
		Exe:      filepath.Join(dir, "programs", "nonaa.exe"),
		Settings: filepath.Join(dir, "config", "settings.json"),
	}
}

func writeReconnectSettings(t *testing.T, paths install.Paths, rawURL, marker string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(paths.Settings), 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte(`{"model":"opus","env":{"ANTHROPIC_BASE_URL":"` + rawURL + `","MARKER":"` + marker + `"}}`)
	if err := os.WriteFile(paths.Settings, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestParseReconnectOptions(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		port    int
		auto    bool
		autoSet bool
	}{
		{nil, 0, false, false},
		{[]string{"-auto"}, 0, true, true},
		{[]string{"-auto=false"}, 0, false, true},
		{[]string{"-port", "23456"}, 23456, false, false},
		{[]string{"-port=23456", "-auto"}, 23456, true, true},
	} {
		got, err := parseReconnectOptions(tc.args)
		if err != nil {
			t.Errorf("%v: %v", tc.args, err)
			continue
		}
		if got.port != tc.port || got.auto != tc.auto || got.autoSet != tc.autoSet {
			t.Errorf("%v: %+v", tc.args, got)
		}
	}
	for _, args := range [][]string{{"-port", "80"}, {"-port", "x"}, {"extra"}, {"-unknown"}} {
		if _, err := parseReconnectOptions(args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestReconnectPortPriority(t *testing.T) {
	const exe = `C:\test\nonaa.exe`
	withHook, err := install.AddToSettings([]byte(`{"env":{}}`), install.BaseURL(23456), exe, install.HookArgs(24567))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reconnectPort(withHook, exe, 25678); err != nil || got != 25678 {
		t.Errorf("flag: %d, %v", got, err)
	}
	if got, err := reconnectPort(withHook, exe, 0); err != nil || got != 24567 {
		t.Errorf("hook: %d, %v", got, err)
	}
	withoutHook := []byte(`{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:23456"}}`)
	if got, err := reconnectPort(withoutHook, exe, 0); err != nil || got != 23456 {
		t.Errorf("installed URL: %d, %v", got, err)
	}
	foreign := []byte(`{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:3425"}}`)
	if got, err := reconnectPort(foreign, exe, 0); err != nil || got != install.Port(owner()) {
		t.Errorf("default: %d, %v", got, err)
	}
}

func TestRepairConnection(t *testing.T) {
	paths := reconnectTestPaths(t)
	gateway := "http://127.0.0.1:3425"
	writeReconnectSettings(t, paths, gateway, "keep")
	f := route.Default()
	f.Magpie.Model = "group/keep"
	f.AutoReconnect = true
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := route.Save(routeFile(paths), f, reconnectTestPort); err != nil {
		t.Fatal(err)
	}

	result, err := repairConnection(paths, reconnectTestPort)
	if err != nil {
		t.Fatal(err)
	}
	if result.Previous != gateway || result.Gateway != gateway || !result.SettingsReady {
		t.Errorf("result = %+v", result)
	}
	data, err := os.ReadFile(paths.Settings)
	if err != nil {
		t.Fatal(err)
	}
	if got := install.SettingsBaseURL(data); got != install.BaseURL(reconnectTestPort) {
		t.Errorf("base URL = %q", got)
	}
	if port, ok := install.HookPort(data, paths.Exe); !ok || port != reconnectTestPort {
		t.Errorf("hook port = %d, %v", port, ok)
	}
	gotRoute, err := route.Load(routeFile(paths))
	if err != nil {
		t.Fatal(err)
	}
	if gotRoute.Active != route.Magpie || gotRoute.Magpie.URL != gateway ||
		gotRoute.Magpie.Model != "group/keep" || !gotRoute.AutoReconnect {
		t.Errorf("route = %+v", gotRoute)
	}

	// A second repair changes neither file.
	beforeSettings, _ := os.ReadFile(paths.Settings)
	beforeRoute, _ := os.ReadFile(routeFile(paths))
	result, err = repairConnection(paths, reconnectTestPort)
	if err != nil || result.Gateway != "" {
		t.Fatalf("second repair: %+v, %v", result, err)
	}
	afterSettings, _ := os.ReadFile(paths.Settings)
	afterRoute, _ := os.ReadFile(routeFile(paths))
	if string(afterSettings) != string(beforeSettings) || string(afterRoute) != string(beforeRoute) {
		t.Error("second repair rewrote a file")
	}
}

func TestRepairConnectionRefusesRemoteGateway(t *testing.T) {
	paths := reconnectTestPaths(t)
	writeReconnectSettings(t, paths, "https://gateway.example.com", "keep")
	before, _ := os.ReadFile(paths.Settings)
	result, err := repairConnection(paths, reconnectTestPort)
	if err == nil || result.SettingsReady {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	after, _ := os.ReadFile(paths.Settings)
	if string(after) != string(before) {
		t.Error("remote gateway was overwritten")
	}
	if _, err := os.Stat(routeFile(paths)); !os.IsNotExist(err) {
		t.Errorf("route file was created: %v", err)
	}
}

func TestSetAutoReconnect(t *testing.T) {
	paths := reconnectTestPaths(t)
	if err := setAutoReconnect(paths, reconnectTestPort, true); err != nil {
		t.Fatal(err)
	}
	f, err := route.Load(routeFile(paths))
	if err != nil || !f.AutoReconnect || f.Active != route.Anthropic {
		t.Fatalf("enabled: %+v, %v", f, err)
	}
	f.Active = route.Magpie
	f.Magpie.Model = "group/keep"
	if err := route.Save(routeFile(paths), f, reconnectTestPort); err != nil {
		t.Fatal(err)
	}
	if err := setAutoReconnect(paths, reconnectTestPort, false); err != nil {
		t.Fatal(err)
	}
	f, err = route.Load(routeFile(paths))
	if err != nil || f.AutoReconnect || f.Active != route.Magpie || f.Magpie.Model != "group/keep" {
		t.Errorf("disabled: %+v, %v", f, err)
	}
}

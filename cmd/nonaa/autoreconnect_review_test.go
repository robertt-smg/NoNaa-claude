package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/robertt-smg/NoNaa-claude/internal/install"
	"github.com/robertt-smg/NoNaa-claude/internal/route"
)

func TestAutoReconnectRestoresMissingHook(t *testing.T) {
	paths := reconnectTestPaths(t)
	writeReconnectSettings(t, paths, install.BaseURL(reconnectTestPort), "keep")
	var logs []string
	r := testReconnector(paths, true, &logs)
	r.check()
	data, err := os.ReadFile(paths.Settings)
	if err != nil {
		t.Fatal(err)
	}
	if port, ok := install.HookPort(data, paths.Exe); !ok || port != reconnectTestPort {
		t.Errorf("missing hook was not restored: port=%d ok=%v", port, ok)
	}
}

func TestAutoReconnectRepairsStaleHook(t *testing.T) {
	paths := reconnectTestPaths(t)
	data, err := install.AddToSettings(nil, install.BaseURL(reconnectTestPort), paths.Exe, install.HookArgs(24567))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(paths.Settings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Settings, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var logs []string
	r := testReconnector(paths, true, &logs)
	r.check()
	after, _ := os.ReadFile(paths.Settings)
	if port, ok := install.HookPort(after, paths.Exe); !ok || port != reconnectTestPort {
		t.Errorf("stale hook was not repaired: port=%d ok=%v", port, ok)
	}
}

func TestAutoReconnectDetectsSameSizeSameTimeChange(t *testing.T) {
	paths := reconnectTestPaths(t)
	data, err := install.AddToSettings(nil, install.BaseURL(reconnectTestPort), paths.Exe, install.HookArgs(reconnectTestPort))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(paths.Settings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Settings, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var logs []string
	r := testReconnector(paths, true, &logs)
	r.check()
	info, err := os.Stat(paths.Settings)
	if err != nil {
		t.Fatal(err)
	}
	foreign := bytes.Replace(data, []byte(install.BaseURL(reconnectTestPort)), []byte("http://127.0.0.1:28765"+install.BasePath), 1)
	if len(foreign) != len(data) {
		t.Fatal("test URLs have different lengths")
	}
	if err := os.WriteFile(paths.Settings, foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(paths.Settings, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	r.check()
	after, _ := os.ReadFile(paths.Settings)
	if got := install.SettingsBaseURL(after); got != install.BaseURL(reconnectTestPort) {
		t.Errorf("same-size, same-time change was not repaired: %q", got)
	}
}

func TestAutoReconnectPendingRouteDoesNotHideNewBypass(t *testing.T) {
	paths := reconnectTestPaths(t)
	writeReconnectSettings(t, paths, "http://127.0.0.1:3425", "first")
	var logs []string
	r := testReconnector(paths, true, &logs)
	calls := 0
	r.repair = func() (reconnectResult, error) {
		calls++
		if calls == 1 {
			data, err := install.AddToSettings(nil, install.BaseURL(reconnectTestPort), paths.Exe, install.HookArgs(reconnectTestPort))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(paths.Settings, data, 0o600); err != nil {
				t.Fatal(err)
			}
			return reconnectResult{Gateway: "http://127.0.0.1:3425", SettingsReady: true}, errors.New("test route failure")
		}
		return repairConnection(paths, reconnectTestPort)
	}
	r.check()
	writeReconnectSettings(t, paths, "http://127.0.0.1:3425", "second")
	r.check()
	data, _ := os.ReadFile(paths.Settings)
	if got := install.SettingsBaseURL(data); got != install.BaseURL(reconnectTestPort) {
		t.Errorf("pending route retry hid a new bypass: %q", got)
	}
}

func TestAutoReconnectReportsOffWhenDisabledAfterPause(t *testing.T) {
	paths := reconnectTestPaths(t)
	enabled := true
	var logs []string
	r := testReconnector(paths, enabled, &logs)
	r.enabled = func() bool { return enabled }
	r.pause()
	enabled = false
	if got := r.state(); got != "off" {
		t.Errorf("state after disabling a paused reconnect = %q", got)
	}
}

func TestAutoReconnectPausesAfterFailedRouteRetries(t *testing.T) {
	paths := reconnectTestPaths(t)
	writeReconnectSettings(t, paths, "http://127.0.0.1:3425", "keep")
	var logs []string
	r := testReconnector(paths, true, &logs)
	calls := 0
	r.repair = func() (reconnectResult, error) {
		calls++
		return reconnectResult{Gateway: "http://127.0.0.1:3425", SettingsReady: true}, errors.New("test route failure")
	}
	for i := 0; i < 3; i++ {
		r.check()
	}
	if calls != 3 || r.state() != "paused" {
		t.Errorf("calls=%d state=%q", calls, r.state())
	}
}

func TestAutoReconnectRepairsIdenticalBypassAgain(t *testing.T) {
	paths := reconnectTestPaths(t)
	var logs []string
	r := testReconnector(paths, true, &logs)
	writeReconnectSettings(t, paths, "http://127.0.0.1:3425", "same")
	r.check()
	writeReconnectSettings(t, paths, "http://127.0.0.1:3425", "same")
	r.check()
	if r.total != 2 {
		t.Errorf("identical repeated bypass was repaired %d times, want 2", r.total)
	}
	data, _ := os.ReadFile(paths.Settings)
	if got := install.SettingsBaseURL(data); got != install.BaseURL(reconnectTestPort) {
		t.Errorf("identical repeated bypass remains: %q", got)
	}
}

func TestAutoReconnectFinishesPendingRouteWithoutSettingsChange(t *testing.T) {
	paths := reconnectTestPaths(t)
	data, err := install.AddToSettings(nil, install.BaseURL(reconnectTestPort), paths.Exe, install.HookArgs(reconnectTestPort))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(paths.Settings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Settings, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var logs []string
	r := testReconnector(paths, true, &logs)
	r.check()
	f := route.Default()
	f.ReconnectPending = true
	f.ReconnectGateway = "http://127.0.0.1:3426"
	if err := route.Save(routeFile(paths), f, reconnectTestPort); err != nil {
		t.Fatal(err)
	}
	r.check()
	got, err := route.Load(routeFile(paths))
	if err != nil {
		t.Fatal(err)
	}
	if got.Active != route.Magpie || got.ReconnectPending {
		t.Errorf("pending route was not finished: %+v", got)
	}
	after, _ := os.ReadFile(paths.Settings)
	if !bytes.Equal(after, data) {
		t.Error("pending route completion changed the settings")
	}
}

func TestAutoReconnectLoopGuardLatchesAtWindowLimit(t *testing.T) {
	paths := reconnectTestPaths(t)
	var logs []string
	r := testReconnector(paths, true, &logs)
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		writeReconnectSettings(t, paths, "http://127.0.0.1:3425", string(rune('a'+i)))
		r.check()
	}
	if r.state() != "paused" {
		t.Errorf("state after the third repair = %q", r.state())
	}
	now = now.Add(11 * time.Minute)
	writeReconnectSettings(t, paths, "http://127.0.0.1:3425", "after-pause")
	r.check()
	data, _ := os.ReadFile(paths.Settings)
	if got := install.SettingsBaseURL(data); got != "http://127.0.0.1:3425" {
		t.Errorf("paused reconnect repaired again: %q", got)
	}
}

package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/robertt-smg/NoNaa-claude/internal/install"
	"github.com/robertt-smg/NoNaa-claude/internal/route"
)

func testReconnector(paths install.Paths, enabled bool, logs *[]string) *reconnector {
	routes := route.NewWatcher(routeFile(paths), reconnectTestPort, func(string, ...any) {})
	r := newReconnector(paths, reconnectTestPort, routes, func(format string, args ...any) {
		*logs = append(*logs, fmt.Sprintf(format, args...))
	})
	r.enabled = func() bool { return enabled }
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	return r
}

func mustReadSettings(t *testing.T, paths install.Paths) []byte {
	t.Helper()
	data, err := os.ReadFile(paths.Settings)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestAutoReconnectRepairsSettingsAndRoute(t *testing.T) {
	paths := reconnectTestPaths(t)
	writeReconnectSettings(t, paths, "http://127.0.0.1:3425", "keep")
	if err := setAutoReconnect(paths, reconnectTestPort, true); err != nil {
		t.Fatal(err)
	}
	var logs []string
	routes := route.NewWatcher(routeFile(paths), reconnectTestPort, func(string, ...any) {})
	r := newReconnector(paths, reconnectTestPort, routes, func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	})
	r.now = func() time.Time { return time.Unix(1000, 0) }
	r.check()

	data, _ := os.ReadFile(paths.Settings)
	if got := install.SettingsBaseURL(data); got != install.BaseURL(reconnectTestPort) {
		t.Errorf("base URL = %q", got)
	}
	f, err := route.Load(routeFile(paths))
	if err != nil || f.Active != route.Magpie || f.Magpie.URL != "http://127.0.0.1:3425" {
		t.Errorf("route = %+v, %v", f, err)
	}
	if r.state() != "on" || len(logs) != 1 || !strings.Contains(logs[0], "127.0.0.1:3425") {
		t.Errorf("state=%q logs=%q", r.state(), logs)
	}
}

func TestAutoReconnectLeavesNoNaaSettingsUnchanged(t *testing.T) {
	paths := reconnectTestPaths(t)
	writeReconnectSettings(t, paths, install.BaseURL(reconnectTestPort), "keep")
	data, err := install.AddToSettings(mustReadSettings(t, paths), install.BaseURL(reconnectTestPort), paths.Exe, install.HookArgs(reconnectTestPort))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Settings, data, 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(paths.Settings)
	var logs []string
	r := testReconnector(paths, true, &logs)
	r.check()
	after, _ := os.ReadFile(paths.Settings)
	if string(after) != string(before) || len(logs) != 0 {
		t.Errorf("file or logs changed: %q", logs)
	}
}

func TestAutoReconnectRefusesRemoteAndLogsOnce(t *testing.T) {
	paths := reconnectTestPaths(t)
	writeReconnectSettings(t, paths, "https://gateway.example.com", "keep")
	before, _ := os.ReadFile(paths.Settings)
	var logs []string
	r := testReconnector(paths, true, &logs)
	r.check()
	r.check()
	after, _ := os.ReadFile(paths.Settings)
	if string(after) != string(before) || len(logs) != 1 {
		t.Errorf("file changed or error logged %d times: %q", len(logs), logs)
	}
	if strings.Contains(strings.Join(logs, ""), `"model"`) {
		t.Errorf("log contains settings content: %q", logs)
	}
}

func TestAutoReconnectRetriesFailedRepair(t *testing.T) {
	paths := reconnectTestPaths(t)
	writeReconnectSettings(t, paths, "http://127.0.0.1:3425", "keep")
	var logs []string
	r := testReconnector(paths, true, &logs)
	realRepair := r.repair
	calls := 0
	r.repair = func() (reconnectResult, error) {
		calls++
		if calls == 1 {
			return reconnectResult{}, errors.New("test write failure")
		}
		return realRepair()
	}
	r.check()
	r.check()
	if calls != 2 {
		t.Fatalf("repair calls = %d", calls)
	}
	data, _ := os.ReadFile(paths.Settings)
	if got := install.SettingsBaseURL(data); got != install.BaseURL(reconnectTestPort) {
		t.Errorf("retry did not repair: %q", got)
	}
}

func TestAutoReconnectLoopGuardWindow(t *testing.T) {
	paths := reconnectTestPaths(t)
	var logs []string
	r := testReconnector(paths, true, &logs)
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	for i := 0; i < 4; i++ {
		writeReconnectSettings(t, paths, "http://127.0.0.1:3425", fmt.Sprintf("change-%02d", i))
		r.check()
	}
	data, _ := os.ReadFile(paths.Settings)
	if got := install.SettingsBaseURL(data); got != "http://127.0.0.1:3425" {
		t.Errorf("fourth change was repaired: %q", got)
	}
	if r.state() != "paused" {
		t.Errorf("state = %q", r.state())
	}
	now = now.Add(11 * time.Minute)
	writeReconnectSettings(t, paths, "http://127.0.0.1:3425", "after-pause")
	r.check()
	data, _ = os.ReadFile(paths.Settings)
	if got := install.SettingsBaseURL(data); got != "http://127.0.0.1:3425" {
		t.Errorf("paused reconnect repaired again: %q", got)
	}
}

func TestAutoReconnectLoopGuardTotal(t *testing.T) {
	paths := reconnectTestPaths(t)
	var logs []string
	r := testReconnector(paths, true, &logs)
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	for i := 0; i < 21; i++ {
		writeReconnectSettings(t, paths, "http://127.0.0.1:3425", fmt.Sprintf("change-%02d", i))
		r.check()
		now = now.Add(11 * time.Minute)
	}
	data, _ := os.ReadFile(paths.Settings)
	if got := install.SettingsBaseURL(data); got != "http://127.0.0.1:3425" {
		t.Errorf("change after total limit was repaired: %q", got)
	}
	if r.state() != "paused" {
		t.Errorf("state = %q", r.state())
	}
}

func TestAutoReconnectDisabled(t *testing.T) {
	paths := reconnectTestPaths(t)
	writeReconnectSettings(t, paths, "http://127.0.0.1:3425", "keep")
	before, _ := os.ReadFile(paths.Settings)
	var logs []string
	r := testReconnector(paths, false, &logs)
	r.check()
	after, _ := os.ReadFile(paths.Settings)
	if string(after) != string(before) || r.state() != "off" {
		t.Errorf("disabled reconnect changed the file or state = %q", r.state())
	}
}

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/robertt-smg/NoNaa-claude/internal/install"
	"github.com/robertt-smg/NoNaa-claude/internal/proxy"
	"github.com/robertt-smg/NoNaa-claude/internal/route"
)

func reconnectCommandPaths(t *testing.T) install.Paths {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("LOCALAPPDATA", dir)
	t.Setenv("CLAUDE_CONFIG_DIR", dir)
	paths, err := install.DefaultPaths()
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	oldStdout := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	defer func() { os.Stdout = oldStdout }()
	fnErr := fn()
	writer.Close()
	os.Stdout = oldStdout
	output, readErr := io.ReadAll(reader)
	reader.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	return string(output), fnErr
}

func TestReconnectCommandRefusesForeignPortBeforeWrites(t *testing.T) {
	paths := reconnectCommandPaths(t)
	writeReconnectSettings(t, paths, "http://127.0.0.1:3425", "keep")
	before, _ := os.ReadFile(paths.Settings)
	started := false
	err := runReconnectWith([]string{"-port", fmt.Sprint(reconnectTestPort), "-auto"},
		func(int) (proxy.Health, probeResult) { return proxy.Health{}, foreign },
		func(int) error { started = true; return nil })
	if err == nil {
		t.Fatal("a foreign process on the port was accepted")
	}
	after, _ := os.ReadFile(paths.Settings)
	if string(after) != string(before) {
		t.Error("settings changed before the foreign-port refusal")
	}
	if _, err := os.Stat(routeFile(paths)); !os.IsNotExist(err) {
		t.Errorf("route file changed before the foreign-port refusal: %v", err)
	}
	if started {
		t.Error("start was attempted for a foreign process")
	}
}

func TestReconnectCommandAutoRefusalChangesNoFiles(t *testing.T) {
	paths := reconnectCommandPaths(t)
	writeReconnectSettings(t, paths, "https://gateway.example.com", "keep")
	before, _ := os.ReadFile(paths.Settings)
	err := runReconnectWith([]string{"-port", fmt.Sprint(reconnectTestPort), "-auto"},
		func(int) (proxy.Health, probeResult) { return proxy.Health{}, notRunning },
		func(int) error { return nil })
	if err == nil {
		t.Fatal("a non-local gateway was accepted")
	}
	after, _ := os.ReadFile(paths.Settings)
	if string(after) != string(before) {
		t.Error("settings changed before the non-local refusal")
	}
	if _, err := os.Stat(routeFile(paths)); !os.IsNotExist(err) {
		t.Errorf("-auto changed the route file before refusal: %v", err)
	}
}

func TestReconnectCommandSuccess(t *testing.T) {
	paths := reconnectCommandPaths(t)
	writeReconnectSettings(t, paths, "http://127.0.0.1:3425", "keep")
	started := false
	probes := 0
	err := runReconnectWith([]string{"-port", fmt.Sprint(reconnectTestPort), "-auto"},
		func(int) (proxy.Health, probeResult) {
			probes++
			if probes == 1 {
				return proxy.Health{}, notRunning
			}
			return proxy.Health{Version: version}, ours
		},
		func(int) error { started = true; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if !started || probes != 2 {
		t.Errorf("started=%v probes=%d", started, probes)
	}
	data, _ := os.ReadFile(paths.Settings)
	if got := install.SettingsBaseURL(data); got != install.BaseURL(reconnectTestPort) {
		t.Errorf("base URL = %q", got)
	}
	if port, ok := install.HookPort(data, paths.Exe); !ok || port != reconnectTestPort {
		t.Errorf("hook port = %d, %v", port, ok)
	}
	f, routeErr := route.Load(routeFile(paths))
	if routeErr != nil || f.Active != route.Magpie || !f.AutoReconnect ||
		f.ReconnectPending || f.ReconnectGateway != "" {
		t.Errorf("route = %+v, %v", f, routeErr)
	}
}

func TestReconnectCommandReportsPausedProcess(t *testing.T) {
	paths := reconnectCommandPaths(t)
	writeReconnectSettings(t, paths, install.BaseURL(reconnectTestPort), "keep")
	probes := 0
	output, err := captureStdout(t, func() error {
		return runReconnectWith([]string{"-port", fmt.Sprint(reconnectTestPort), "-auto"},
			func(int) (proxy.Health, probeResult) {
				probes++
				if probes == 1 {
					return proxy.Health{}, notRunning
				}
				return proxy.Health{Version: version, AutoReconnect: "paused"}, ours
			},
			func(int) error { return nil })
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "Automatic reconnect is on.") || !strings.Contains(output, "paused until NoNaa restarts") {
		t.Errorf("misleading automatic reconnect output: %q", output)
	}
}

func TestReconnectCommandDoesNotClaimOffProcessIsOn(t *testing.T) {
	paths := reconnectCommandPaths(t)
	writeReconnectSettings(t, paths, install.BaseURL(reconnectTestPort), "keep")
	probes := 0
	output, err := captureStdout(t, func() error {
		return runReconnectWith([]string{"-port", fmt.Sprint(reconnectTestPort), "-auto"},
			func(int) (proxy.Health, probeResult) {
				probes++
				if probes == 1 {
					return proxy.Health{}, notRunning
				}
				return proxy.Health{Version: version, AutoReconnect: "off"}, ours
			},
			func(int) error { return nil })
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "Automatic reconnect is on.") || !strings.Contains(output, "has not confirmed") {
		t.Errorf("misleading automatic reconnect output: %q", output)
	}
}

func TestReconnectCommandCanDisableAutoDuringRefusal(t *testing.T) {
	paths := reconnectCommandPaths(t)
	writeReconnectSettings(t, paths, "https://gateway.example.com", "keep")
	if err := setAutoReconnect(paths, reconnectTestPort, true); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(paths.Settings)
	err := runReconnectWith([]string{"-port", fmt.Sprint(reconnectTestPort), "-auto=false"},
		func(int) (proxy.Health, probeResult) { return proxy.Health{}, notRunning },
		func(int) error { return nil })
	if err == nil {
		t.Fatal("a non-local gateway was accepted")
	}
	after, _ := os.ReadFile(paths.Settings)
	if string(after) != string(before) {
		t.Error("disabling automatic reconnect changed the settings")
	}
	f, routeErr := route.Load(routeFile(paths))
	if routeErr != nil || f.AutoReconnect {
		t.Errorf("automatic reconnect was not disabled: %+v, %v", f, routeErr)
	}
}

func TestReconnectCommandDisablesAutoWithInvalidRouteFile(t *testing.T) {
	for _, invalid := range []string{`{"active":`, `{"active":"broken"}`} {
		t.Run(invalid, func(t *testing.T) {
			paths := reconnectCommandPaths(t)
			writeReconnectSettings(t, paths, install.BaseURL(reconnectTestPort), "keep")
			if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(routeFile(paths), []byte(invalid), 0o600); err != nil {
				t.Fatal(err)
			}
			probes := 0
			_, err := captureStdout(t, func() error {
				return runReconnectWith([]string{"-port", fmt.Sprint(reconnectTestPort), "-auto=false"},
					func(int) (proxy.Health, probeResult) {
						probes++
						if probes == 1 {
							return proxy.Health{}, notRunning
						}
						return proxy.Health{Version: version, AutoReconnect: "off"}, ours
					},
					func(int) error { return nil })
			})
			if err != nil {
				t.Fatal(err)
			}
			f, routeErr := route.Load(routeFile(paths))
			if routeErr != nil || f.AutoReconnect || f.Active != route.Anthropic {
				t.Errorf("route was not reset with reconnect disabled: %+v, %v", f, routeErr)
			}
			backups, globErr := filepath.Glob(routeFile(paths) + ".invalid-*")
			if globErr != nil || len(backups) != 1 {
				t.Errorf("invalid route backups = %v, %v", backups, globErr)
			} else if data, readErr := os.ReadFile(backups[0]); readErr != nil || string(data) != invalid {
				t.Errorf("invalid route file was not preserved: %q, %v", data, readErr)
			}
		})
	}
}

func TestRepairConnectionFinishesPendingRoute(t *testing.T) {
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
	f := route.Default()
	f.Magpie.Model = "group/keep"
	f.ReconnectPending = true
	f.ReconnectGateway = "http://127.0.0.1:3426"
	if err := route.Save(routeFile(paths), f, reconnectTestPort); err != nil {
		t.Fatal(err)
	}
	result, err := repairConnection(paths, reconnectTestPort)
	if err != nil {
		t.Fatal(err)
	}
	if result.Gateway != f.ReconnectGateway {
		t.Errorf("pending gateway was not returned: %+v", result)
	}
	got, err := route.Load(routeFile(paths))
	if err != nil {
		t.Fatal(err)
	}
	if got.Active != route.Magpie || got.ReconnectPending || got.Magpie.Model != "group/keep" {
		t.Errorf("pending route was not completed: %+v", got)
	}
}

func TestPrepareGatewayRouteKeepsActiveRoute(t *testing.T) {
	paths := reconnectTestPaths(t)
	f := route.Default()
	f.Active = route.Magpie
	f.Magpie.URL = "http://127.0.0.1:3425"
	f.Magpie.Model = "group/keep"
	if err := route.Save(routeFile(paths), f, reconnectTestPort); err != nil {
		t.Fatal(err)
	}
	if err := prepareGatewayRoute(paths, "http://127.0.0.1:3426", reconnectTestPort, route.Update); err != nil {
		t.Fatal(err)
	}
	got, err := route.Load(routeFile(paths))
	if err != nil {
		t.Fatal(err)
	}
	if got.Active != route.Magpie || got.Magpie.URL != f.Magpie.URL || got.Magpie.Model != "group/keep" {
		t.Errorf("preparation changed the active route: %+v", got)
	}
	if !got.ReconnectPending || got.ReconnectGateway != "http://127.0.0.1:3426" {
		t.Errorf("pending gateway was not saved separately: %+v", got)
	}
}

func TestRepairConnectionRetriesAfterFinalRouteFailure(t *testing.T) {
	paths := reconnectTestPaths(t)
	gateway := "http://127.0.0.1:3426"
	writeReconnectSettings(t, paths, gateway, "keep")
	calls := 0
	result, err := repairConnectionWithUpdate(paths, reconnectTestPort,
		func(path string, port int, edit func(*route.File) error) error {
			calls++
			if calls == 2 {
				return errors.New("test final route failure")
			}
			return route.Update(path, port, edit)
		})
	if err == nil || !result.SettingsReady {
		t.Fatalf("final route failure: result=%+v err=%v", result, err)
	}
	data, _ := os.ReadFile(paths.Settings)
	if got := install.SettingsBaseURL(data); got != install.BaseURL(reconnectTestPort) {
		t.Errorf("settings were not repaired: %q", got)
	}
	f, routeErr := route.Load(routeFile(paths))
	if routeErr != nil || f.Active != route.Anthropic || !f.ReconnectPending || f.ReconnectGateway != gateway {
		t.Errorf("retry state was not saved: %+v, %v", f, routeErr)
	}
	if f.Magpie.URL != route.DefaultMagpieURL {
		t.Errorf("preparation activated the pending URL: %+v", f)
	}
	result, err = repairConnection(paths, reconnectTestPort)
	if err != nil || result.Gateway != gateway {
		t.Fatalf("retry: result=%+v err=%v", result, err)
	}
	f, routeErr = route.Load(routeFile(paths))
	if routeErr != nil || f.Active != route.Magpie || f.Magpie.URL != gateway ||
		f.ReconnectPending || f.ReconnectGateway != "" {
		t.Errorf("retry did not finish the route: %+v, %v", f, routeErr)
	}
}

func TestRepairConnectionDiscardsPendingWhenGatewayRemoved(t *testing.T) {
	paths := reconnectTestPaths(t)
	gateway := "http://127.0.0.1:3425"
	writeReconnectSettings(t, paths, gateway, "keep")
	f := route.Default()
	f.ReconnectPending = true
	f.ReconnectGateway = gateway
	if err := route.Save(routeFile(paths), f, reconnectTestPort); err != nil {
		t.Fatal(err)
	}
	calls := 0
	_, err := repairConnectionWithUpdate(paths, reconnectTestPort,
		func(path string, port int, edit func(*route.File) error) error {
			calls++
			if calls == 1 {
				if err := os.WriteFile(paths.Settings, []byte(`{"model":"opus"}`), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			return route.Update(path, port, edit)
		})
	if err != nil {
		t.Fatal(err)
	}
	got, routeErr := route.Load(routeFile(paths))
	if routeErr != nil || got.Active != route.Anthropic || got.ReconnectPending || got.ReconnectGateway != "" {
		t.Errorf("removed gateway was activated: %+v, %v", got, routeErr)
	}
}

func TestRepairConnectionRetriesConcurrentRepair(t *testing.T) {
	paths := reconnectTestPaths(t)
	writeReconnectSettings(t, paths, "http://127.0.0.1:3425", "keep")
	calls := 0
	result, err := repairConnectionWithUpdate(paths, reconnectTestPort,
		func(path string, port int, edit func(*route.File) error) error {
			calls++
			if calls == 1 {
				data, err := install.AddToSettings(nil, install.BaseURL(reconnectTestPort), paths.Exe, install.HookArgs(reconnectTestPort))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(paths.Settings, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			return route.Update(path, port, edit)
		})
	if err != nil {
		t.Fatalf("a concurrent completed repair was not accepted: %v", err)
	}
	if calls != 2 || result.Gateway != "http://127.0.0.1:3425" {
		t.Errorf("calls=%d result=%+v", calls, result)
	}
	f, routeErr := route.Load(routeFile(paths))
	if routeErr != nil || f.Active != route.Magpie || f.ReconnectPending {
		t.Errorf("route was not completed: %+v, %v", f, routeErr)
	}
}

func TestExplicitRouteChangeCancelsPendingReconnect(t *testing.T) {
	f := route.Default()
	f.ReconnectPending = true
	f.ReconnectGateway = "http://127.0.0.1:3426"
	got, err := changeRoute(f, []string{route.Anthropic}, reconnectTestPort)
	if err != nil {
		t.Fatal(err)
	}
	if got.ReconnectPending || got.ReconnectGateway != "" {
		t.Error("an explicit route change kept the pending reconnect")
	}
}

func TestStatusRedactsForeignAddress(t *testing.T) {
	paths := reconnectCommandPaths(t)
	credential := strings.Repeat("p", 12)
	query := strings.Repeat("q", 12)
	remote := "https://user:" + credential + "@gateway.example.com/path?token=" + query
	data, err := install.AddToSettings(nil, install.BaseURL(28765), paths.Exe, install.HookArgs(28765))
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.Replace(string(data), install.BaseURL(28765), remote, 1))
	if err := os.WriteFile(paths.Settings, data, 0o600); err != nil {
		t.Fatal(err)
	}
	text, statusErr := captureStdout(t, runStatus)
	if statusErr != nil {
		t.Fatal(statusErr)
	}
	if strings.Contains(text, credential) || strings.Contains(text, query) {
		t.Error("status printed URL credentials")
	}
	if !strings.Contains(text, "https://gateway.example.com") {
		t.Error("status omitted the safe origin")
	}
}

func TestCurrentPortUsesPreservedHook(t *testing.T) {
	paths := reconnectTestPaths(t)
	data, err := install.AddToSettings(nil, install.BaseURL(23456), paths.Exe, install.HookArgs(24567))
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.Replace(string(data), install.BaseURL(23456), "http://127.0.0.1:3425", 1))
	if err := os.MkdirAll(filepath.Dir(paths.Settings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Settings, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := currentPort(paths); got != 24567 {
		t.Errorf("currentPort() = %d, want 24567", got)
	}
}

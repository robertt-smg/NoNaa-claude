package route

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAutoReconnectLoadSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	f := Default()
	f.AutoReconnect = true
	if err := Save(path, f, ownPort); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || !got.AutoReconnect {
		t.Fatalf("AutoReconnect did not survive a round trip: %+v, %v", got, err)
	}
	got.Active = Magpie
	if err := Save(path, got, ownPort); err != nil {
		t.Fatal(err)
	}
	got, err = Load(path)
	if err != nil || !got.AutoReconnect || got.Active != Magpie {
		t.Errorf("route change lost the flag: %+v, %v", got, err)
	}
}

func TestReconnectPendingLoadSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	f := Default()
	f.ReconnectPending = true
	f.ReconnectGateway = "http://127.0.0.1:3425"
	if err := Save(path, f, ownPort); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || !got.ReconnectPending || got.ReconnectGateway != f.ReconnectGateway {
		t.Fatalf("pending reconnect did not survive a round trip: %+v, %v", got, err)
	}
}

func TestWatcherAutoReconnect(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	logf := func(string, ...any) {}
	if err := os.WriteFile(path, []byte(`{"active":"anthropic","autoReconnect":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	w := NewWatcher(path, ownPort, logf)
	if !w.AutoReconnect() {
		t.Fatal("NewWatcher did not load AutoReconnect")
	}
	now := time.Unix(1000, 0)
	w.now = func() time.Time { return now }
	w.checked = now

	// Change only the flag, not the route.
	if err := os.WriteFile(path, []byte(`{"active":"anthropic","autoReconnect":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(checkEvery)
	w.Current()
	if w.AutoReconnect() {
		t.Error("a flag-only change was not loaded")
	}

	// An invalid file keeps the last good value.
	if err := os.WriteFile(path, []byte(`{"active":"magpie","autoReconnect":true,"magpie":{"url":"http://evil.example:80"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(checkEvery)
	w.Current()
	if w.AutoReconnect() {
		t.Error("an invalid file changed AutoReconnect")
	}

	// A change back to true is loaded without another route change.
	if err := os.WriteFile(path, []byte(`{"active":"anthropic","autoReconnect":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(checkEvery)
	w.Current()
	if !w.AutoReconnect() {
		t.Error("AutoReconnect was not enabled again")
	}
}

func TestAutoReconnectDoesNotAffectRouteDescription(t *testing.T) {
	f := Default()
	f.AutoReconnect = true
	rt, err := f.Route(ownPort)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(rt.Describe()); got != Anthropic {
		t.Errorf("Describe = %q", got)
	}
}

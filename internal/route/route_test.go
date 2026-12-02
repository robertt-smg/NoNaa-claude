package route

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const ownPort = 24924

func TestCheckURL(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:3425", "http://127.0.0.1:3425/", "https://127.0.0.1:443", "http://[::1]:3425"} {
		if _, err := CheckURL(ok, ownPort); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"http://localhost:3425", "http://LOCALHOST:3425", "http://evil.example:3425",
		"http://127.0.0.1.evil.example:3425", "http://127.0.0.1@evil.example:3425",
		"http://user:pw@127.0.0.1:3425", "http://127.1:3425", "http://2130706433:3425",
		"http://0.0.0.0:3425", "http://[::ffff:127.0.0.1]:3425", "http://[::ffff:8.8.8.8]:3425",
		"http://127.0.0.2:3425", "http://127.0.0.1", "http://127.0.0.1:0", "http://127.0.0.1:70000",
		"http://127.0.0.1:03425", "http://127.0.0.1:3425/anthropic", "http://127.0.0.1:3425?x=1",
		"http://127.0.0.1:3425?", "http://127.0.0.1:3425#x", "ftp://127.0.0.1:3425", "127.0.0.1:3425",
		fmt.Sprintf("http://127.0.0.1:%d", ownPort), "",
	} {
		if u, err := CheckURL(bad, ownPort); err == nil {
			t.Errorf("%q accepted as %v", bad, u)
		}
	}
}

func TestFileRoute(t *testing.T) {
	f := Default()
	if rt, err := f.Route(ownPort); err != nil || rt.IsMagpie() || rt.Describe() != Anthropic {
		t.Fatalf("default: %v %v", rt, err)
	}
	f.Active = Magpie
	f.Magpie.Model = "anthropic/claude-opus-5-5[1m]"
	rt, err := f.Route(ownPort)
	if err != nil || !rt.IsMagpie() || rt.Upstream.String() != DefaultMagpieURL || rt.Key != DefaultMagpieKey {
		t.Fatalf("magpie: %+v %v", rt, err)
	}
	g := f
	g.Magpie.Key = "k-unique-77"
	rg, _ := g.Route(ownPort)
	if d := rg.Describe(); !strings.Contains(d, "model anthropic/claude-opus-5-5[1m]") || strings.Contains(d, rg.Key) {
		t.Errorf("Describe = %q", d)
	}
	for name, change := range map[string]func(*File){
		"unknown route":  func(f *File) { f.Active = "openai" },
		"model blank":    func(f *File) { f.Magpie.Model = "a b" },
		"model newline":  func(f *File) { f.Magpie.Model = "a\nb" },
		"model too long": func(f *File) { f.Magpie.Model = strings.Repeat("m", 201) },
		"key blank":      func(f *File) { f.Magpie.Key = "a b" },
		"key newline":    func(f *File) { f.Magpie.Key = "a\r\nX-Evil: 1" },
		"key empty":      func(f *File) { f.Magpie.Key = "" },
		"url remote":     func(f *File) { f.Magpie.URL = "https://api.example.com:443" },
	} {
		g := f
		change(&g)
		if _, err := g.Route(ownPort); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "NoNaa", FileName) // the folder doesn't exist yet
	if f, err := Load(path); err != nil || f != Default() {
		t.Fatalf("missing file: %+v %v", f, err)
	}
	f := Default()
	f.Active = Magpie
	f.Magpie.Model = "group/daily"
	if err := Save(path, f, ownPort); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(path); err != nil || got != f {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	bad := f
	bad.Magpie.URL = "http://evil.example:80"
	if err := Save(path, bad, ownPort); err == nil {
		t.Error("Save accepted a remote URL")
	}
	if got, _ := Load(path); got != f {
		t.Error("a failed Save changed the file")
	}
	os.WriteFile(path, []byte(`{"active":" MAGPIE "}`), 0o600)
	if got, err := Load(path); err != nil || got.Active != Magpie || got.Magpie.URL != DefaultMagpieURL || got.Magpie.Key != DefaultMagpieKey {
		t.Errorf("defaults: %+v %v", got, err)
	}
	os.WriteFile(path, []byte(`{"active":"magpie","magpie":{"url":"","key":""}}`), 0o600)
	if got, err := Load(path); err != nil || got.Magpie.URL != DefaultMagpieURL || got.Magpie.Key != DefaultMagpieKey {
		t.Errorf("empty fields: %+v %v", got, err)
	}
	os.WriteFile(path, []byte(`{`), 0o600)
	if _, err := Load(path); err == nil {
		t.Error("broken JSON accepted")
	}
}

func TestWatcher(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	var logs []string
	logf := func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	now := time.Unix(1000, 0)

	// An invalid file at start gives the anthropic route.
	os.WriteFile(path, []byte(`{"active":"magpie","magpie":{"url":"http://evil.example:1"}}`), 0o600)
	w := NewWatcher(path, ownPort, logf)
	w.now = func() time.Time { return now }
	if w.Current().IsMagpie() {
		t.Fatal("invalid file at start gave magpie")
	}

	f := Default()
	f.Active = Magpie
	f.Magpie.Model = "m1"
	if err := Save(path, f, ownPort); err != nil {
		t.Fatal(err)
	}
	// Within a second, the file is not read again.
	w.checked = now
	if w.Current().IsMagpie() {
		t.Error("route changed before the check interval")
	}
	now = now.Add(checkEvery)
	if rt := w.Current(); !rt.IsMagpie() || rt.Model != "m1" {
		t.Errorf("after change: %+v", rt)
	}

	// An invalid file keeps the route that was active before.
	os.WriteFile(path, []byte(`{"active":"magpie","magpie":{"url":"http://localhost:3425","model":"m2"}}`), 0o600)
	now = now.Add(checkEvery)
	if rt := w.Current(); !rt.IsMagpie() || rt.Model != "m1" {
		t.Errorf("invalid file changed the route: %+v", rt)
	}

	// A change of the scheme only is seen too.
	f.Magpie.URL = "https://127.0.0.1:3425"
	if err := Save(path, f, ownPort); err != nil {
		t.Fatal(err)
	}
	now = now.Add(checkEvery)
	if rt := w.Current(); rt.Upstream.Scheme != "https" {
		t.Errorf("scheme change not seen: %v", rt.Upstream)
	}

	// Back to anthropic.
	f.Active = Anthropic
	if err := Save(path, f, ownPort); err != nil {
		t.Fatal(err)
	}
	now = now.Add(checkEvery)
	if w.Current().IsMagpie() {
		t.Error("switch back to anthropic not seen")
	}
	// A clock that goes back still checks.
	f.Active = Magpie
	Save(path, f, ownPort)
	now = now.Add(-time.Hour)
	if !w.Current().IsMagpie() {
		t.Error("clock going back stopped the checks")
	}
	for _, l := range logs {
		if strings.Contains(l, "key") {
			t.Errorf("log names the key: %q", l)
		}
	}
	if len(logs) < 4 {
		t.Errorf("route changes not logged: %q", logs)
	}
}

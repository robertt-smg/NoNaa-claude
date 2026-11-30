package vault

import (
	"path/filepath"
	"strings"
	"testing"
)

func testKey(b byte) []byte {
	key := make([]byte, keyLen)
	for i := range key {
		key[i] = b
	}
	return key
}

func TestPlaceholderIsStableAndKeyDependent(t *testing.T) {
	a, b := New(testKey(1)), New(testKey(1))
	if a.Add("hunter2-secret") != b.Add("hunter2-secret") {
		t.Error("same key and value gave different placeholders")
	}
	if New(testKey(2)).Add("hunter2-secret") == a.Add("hunter2-secret") {
		t.Error("different keys gave the same placeholder")
	}
	ph := a.Add("hunter2-secret")
	if len(ph) != PlaceholderLen || !Pattern.MatchString(ph) {
		t.Errorf("placeholder %q has the wrong form", ph)
	}
}

func TestMaskGlobalAndUnmaskRoundTrip(t *testing.T) {
	v := New(testKey(1))
	long := v.Add("sk-long-secret-value")
	inner := v.Add("long-secret")
	v.Add("short") // below MinGlobalLen: not replaced globally

	text := "a=sk-long-secret-value b=long-secret c=short"
	masked := v.MaskGlobal(text)
	want := "a=" + long + " b=" + inner + " c=short"
	if masked != want {
		t.Errorf("masked = %q, want %q", masked, want)
	}
	if got := v.Unmask(masked); got != text {
		t.Errorf("unmasked = %q, want %q", got, text)
	}
}

func TestUnmaskLeavesUnknownPlaceholders(t *testing.T) {
	v := New(testKey(1))
	s := "see NONAA_AAAAAAAAAA here"
	if v.Unmask(s) != s {
		t.Error("unknown placeholder was changed")
	}
}

func TestMaskGlobalSeesValuesAddedLater(t *testing.T) {
	v := New(testKey(1))
	_ = v.MaskGlobal("warm up the replacer")
	ph := v.Add("added-after-first-use")
	if got := v.MaskGlobal("x added-after-first-use"); got != "x "+ph {
		t.Errorf("got %q", got)
	}
}

func TestLoadOrCreateKeyPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "key")
	k1, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(k1) != string(k2) || len(k1) != keyLen {
		t.Error("key was not persisted")
	}
	if strings.Count(string(k1), "\x00") == keyLen {
		t.Error("key is all zero")
	}
}

func TestMaskRestoredCoversShortValuesPutBack(t *testing.T) {
	v := New(testKey(1))
	ph := v.Add("s3cr3t")
	if got := v.MaskRestored("the password is s3cr3t"); got != "the password is s3cr3t" {
		t.Errorf("value masked before it was restored: %q", got)
	}
	if got := v.Unmask("the password is " + ph); got != "the password is s3cr3t" {
		t.Fatalf("unmask = %q", got)
	}
	if got := v.MaskRestored("the password is s3cr3t, see " + ph); got != "the password is "+ph+", see "+ph {
		t.Errorf("restored value not masked: %q", got)
	}
}

func TestMaskWordsMatchesWholeWordsOnly(t *testing.T) {
	v := New(testKey(1))
	ph := v.Add("devx")
	got := v.MaskWords("pw devx, devxDependencies, /devx/null, go.devx", []string{"devx"})
	want := "pw " + ph + ", devxDependencies, /" + ph + "/null, go." + ph
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestMaskRestoredIgnoresTinyValues(t *testing.T) {
	v := New(testKey(1))
	ph := v.Add("dev")
	v.Unmask(ph)
	if got := v.MaskRestored("password is dev"); got != "password is dev" {
		t.Errorf("tiny restored value masked everywhere: %q", got)
	}
}

func TestLoadOrCreateKeyConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	keys := make(chan string, 8)
	for i := 0; i < 8; i++ {
		go func() {
			k, err := LoadOrCreateKey(path)
			if err != nil {
				t.Error(err)
			}
			keys <- string(k)
		}()
	}
	first := <-keys
	for i := 1; i < 8; i++ {
		if k := <-keys; k != first {
			t.Fatal("concurrent starts produced different keys")
		}
	}
}

func TestSpreadable(t *testing.T) {
	for value, want := range map[string]bool{
		"s3cr3t": true, "Pa$$": true, "x9-y": true, "longword": true,
		"test": false, "github": false, "Bearer": false, "2024": false, "abc": false, "a1b": false,
		"my_app": false, "e-mail": false, "äb1": false, "v1.2": true,
	} {
		if got := Spreadable(value); got != want {
			t.Errorf("Spreadable(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestMaskRestoredKeepsOrdinaryWords(t *testing.T) {
	v := New(testKey(1))
	v.Unmask(v.Add("test") + " " + v.Add("s3cr3t"))
	got := v.MaskRestored("go test ./... with s3cr3t")
	if got != "go test ./... with "+v.Add("s3cr3t") {
		t.Errorf("got %q", got)
	}
}

package userlist

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	if l, err := Load(dir); err != nil || len(l.Mask)+len(l.Never)+len(l.Notes) != 0 {
		t.Fatalf("missing files: %+v %v", l, err)
	}
	write(t, dir, MaskFile, "\xef\xbb\xbf# comment\r\n  acme-intern  \r\n\r\nab\r\nProjektX\r\nProjektX\r\nboth-lists\r\nkey NONAA_"+strings.Repeat("A", 10)+"\r\n")
	write(t, dir, NeverFile, "both-lists\n4111111111111111\n")
	l, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(l.Mask, []string{"acme-intern", "ProjektX"}) {
		t.Errorf("mask = %q", l.Mask)
	}
	if !slices.Equal(l.Never, []string{"both-lists", "4111111111111111"}) {
		t.Errorf("never = %q", l.Never)
	}
	notes := strings.Join(l.Notes, "\n")
	for _, want := range []string{"line 4: shorter", "line 8: holds a NoNaa placeholder", "line 7: also in never-mask.txt"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes miss %q:\n%s", want, notes)
		}
	}
	// Notes name line numbers, never the entries.
	for _, e := range []string{"ab", "both-lists", "NONAA_"} {
		if strings.Contains(notes, " "+e+" ") || strings.Contains(notes, "NONAA_A") {
			t.Errorf("notes name an entry: %s", notes)
		}
	}
}

func TestLoadLimit(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	for i := range MaxEntries + 5 {
		b.WriteString("word" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676)) + "\n")
	}
	write(t, dir, MaskFile, b.String())
	l, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Mask) != MaxEntries || len(l.Notes) != 5 {
		t.Errorf("entries %d, notes %d", len(l.Mask), len(l.Notes))
	}
}

func TestStampChanges(t *testing.T) {
	dir := t.TempDir()
	s0 := StampOf(dir)
	write(t, dir, NeverFile, "abc\n")
	s1 := StampOf(dir)
	if s0 == s1 {
		t.Error("new file not seen")
	}
	write(t, dir, NeverFile, "abcd\n")
	if StampOf(dir) == s1 {
		t.Error("changed size not seen")
	}
}

func TestLoadReadError(t *testing.T) {
	dir := t.TempDir()
	// A folder where the file should be cannot be read.
	if err := os.Mkdir(filepath.Join(dir, MaskFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("read error not reported")
	}
}

func TestLoadEncodings(t *testing.T) {
	utf16le := func(text string) []byte {
		out := []byte{0xff, 0xfe}
		for _, r := range text {
			out = append(out, byte(r), byte(r>>8))
		}
		return out
	}
	utf16be := func(text string) []byte {
		out := []byte{0xfe, 0xff}
		for _, r := range text {
			out = append(out, byte(r>>8), byte(r))
		}
		return out
	}
	for name, data := range map[string][]byte{
		"UTF-16 LE": utf16le("secretword\r\nM\u00fcller GmbH\r\n"),
		"UTF-16 BE": utf16be("secretword\r\nM\u00fcller GmbH\r\n"),
		"UTF-8":     []byte("secretword\nM\u00fcller GmbH\n"),
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, MaskFile), data, 0o600)
		l, err := Load(dir)
		if err != nil || !slices.Equal(l.Mask, []string{"secretword", "M\u00fcller GmbH"}) {
			t.Errorf("%s: %q %v", name, l.Mask, err)
		}
	}
	for name, data := range map[string][]byte{
		"Windows-1252":       []byte("M\xfcller GmbH\n"),
		"UTF-16 without BOM": utf16le("secretword\n")[2:],
		"UTF-16, odd length": append(utf16le("secretword"), 0x41),
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, NeverFile), data, 0o600)
		if l, err := Load(dir); err == nil || !strings.Contains(err.Error(), NeverFile) {
			t.Errorf("%s: no error, entries %q, err %v", name, l.Never, err)
		}
	}
}

func TestLoadSkipsEntriesThatAreNotText(t *testing.T) {
	dir := t.TempDir()
	// A second byte order mark, a broken UTF-16 surrogate, and a NUL unit.
	write(t, dir, MaskFile, "\xef\xbb\xbf\xef\xbb\xbfsecretword\ngoodword\n")
	os.WriteFile(filepath.Join(dir, NeverFile),
		[]byte{0xff, 0xfe, 'a', 0, 0x00, 0xd8, 'b', 0, 'c', 0, '\n', 0, 'x', 0, 0, 0, 'y', 0, 'z', 0, '\n', 0, 'o', 0, 'k', 0, '1', 0, '\n', 0}, 0o600)
	l, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(l.Mask, []string{"goodword"}) || !slices.Equal(l.Never, []string{"ok1"}) {
		t.Errorf("mask %q, never %q", l.Mask, l.Never)
	}
	if len(l.Notes) != 3 {
		t.Errorf("notes: %q", l.Notes)
	}
}

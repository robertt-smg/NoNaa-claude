package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/robertt-smg/NoNaa-claude/internal/detect"
	"github.com/robertt-smg/NoNaa-claude/internal/mask"
	"github.com/robertt-smg/NoNaa-claude/internal/userlist"
	"github.com/robertt-smg/NoNaa-claude/internal/vault"
)

func TestListReloader(t *testing.T) {
	dir := t.TempDir()
	det, err := detect.New()
	if err != nil {
		t.Fatal(err)
	}
	m := mask.New(det, vault.New(bytes.Repeat([]byte{1}, 32)))
	var logs []string
	logf := func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	word := "Projekt" + "Zebra7"
	found := func() bool {
		for _, f := range det.Find("about " + word + " today") {
			if f.Value == word {
				return true
			}
		}
		return false
	}

	r := newListReloader(dir, det, m, logf)
	now := time.Unix(5000, 0)
	r.now = func() time.Time { return now }
	r.checked = now
	if found() {
		t.Fatal("word found without a list")
	}

	path := filepath.Join(dir, userlist.MaskFile)
	os.WriteFile(path, []byte(word+"\nab\n"), 0o600)
	r.check()
	if found() {
		t.Error("list read again before the check interval")
	}
	now = now.Add(listCheckEvery)
	r.check()
	if !found() {
		t.Error("new mask word not used after the check interval")
	}
	text := "about " + word + " today"
	if masked, _ := m.MaskText(text); strings.Contains(masked, word) {
		t.Error("mask word not masked")
	}

	// A read error keeps the old lists.
	os.Remove(path)
	os.Mkdir(path, 0o700)
	now = now.Add(listCheckEvery)
	r.check()
	if !found() {
		t.Error("a read error dropped the old lists")
	}
	// The next check tries again, but it logs the same error only once.
	now = now.Add(listCheckEvery)
	r.check()
	if n := strings.Count(strings.Join(logs, "\n"), "old lists stay"); n != 1 {
		t.Errorf("read error logged %d times, want 1", n)
	}

	// The never list wins.
	os.Remove(path)
	os.WriteFile(filepath.Join(dir, userlist.NeverFile), []byte(word+"\n"), 0o600)
	now = now.Add(listCheckEvery)
	r.check()
	if found() {
		t.Error("never entry still found")
	}
	if masked, _ := m.MaskText(text); masked != text {
		t.Error("never entry still masked from the vault")
	}

	all := strings.Join(logs, "\n")
	if strings.Contains(all, word) || strings.Contains(all, " ab ") {
		t.Errorf("log names an entry:\n%s", all)
	}
	if !slices.ContainsFunc(logs, func(l string) bool { return strings.Contains(l, "line 2: shorter") }) {
		t.Errorf("log misses the note on line 2:\n%s", all)
	}
	if !slices.ContainsFunc(logs, func(l string) bool { return strings.Contains(l, "old lists stay") }) {
		t.Errorf("log misses the read error:\n%s", all)
	}
}

// A file that an editor holds can't be read for a moment. The reloader
// must try again, also if the file doesn't change after that.
func TestListReloaderTriesAgain(t *testing.T) {
	dir := t.TempDir()
	det, err := detect.New()
	if err != nil {
		t.Fatal(err)
	}
	m := mask.New(det, vault.New(bytes.Repeat([]byte{1}, 32)))
	word := "Projekt" + "Lama42"
	path := filepath.Join(dir, userlist.MaskFile)
	os.WriteFile(path, []byte(word+"\n"), 0o600)
	found := func(w string) bool {
		for _, f := range det.Find("about " + w + " today") {
			if f.Value == w {
				return true
			}
		}
		return false
	}
	locked := true
	read := func(d string) (userlist.Lists, error) {
		if locked {
			return userlist.Lists{}, fmt.Errorf("file is in use")
		}
		return userlist.Load(d)
	}
	logs := 0
	r := newListReloaderWith(dir, det, m, func(string, ...any) { logs++ }, read)
	now := time.Unix(9000, 0)
	r.now = func() time.Time { return now }
	r.checked = now
	step := func() {
		now = now.Add(listCheckEvery)
		r.check()
	}

	// The file can't be read at the start, and then it can.
	step()
	if found(word) || logs != 1 {
		t.Fatalf("locked at start: found %v, log lines %d", found(word), logs)
	}
	locked = false
	step()
	if !found(word) {
		t.Error("list not loaded after the file could be read again")
	}

	// The same for a changed file.
	second := "Projekt" + "Okapi77"
	os.WriteFile(path, []byte(word+"\n"+second+"\n"), 0o600)
	locked = true
	step()
	locked = false
	step()
	if !found(second) {
		t.Error("changed list not loaded after the file could be read again")
	}
}

// Package userlist reads the user's own word lists from NoNaa's data folder:
//
//   - mask-words.txt: words that NoNaa always masks;
//   - never-mask.txt: values that NoNaa never masks, also if a rule finds them.
//
// One entry per line. Empty lines and lines that start with "#" are skipped,
// blanks around an entry are trimmed, and CRLF is accepted. The files are
// UTF-8, with or without a BOM, or UTF-16 with a BOM.
//
// Security notes:
//   - Notes about bad lines name the file and the line number, never the
//     entry. The entries are secrets or words the user wants hidden.
//   - An entry that holds a NoNaa placeholder is skipped: Claude can only
//     write a placeholder, never the real value, into these files.
package userlist

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// File names in NoNaa's data folder.
const (
	MaskFile  = "mask-words.txt"
	NeverFile = "never-mask.txt"
)

// Limits of the lists.
const (
	MinLen     = 3
	MaxEntries = 1000
)

// Lists are the entries of both files.
type Lists struct {
	Mask  []string
	Never []string
	Notes []string // bad lines: file and line number only
}

// Stamp identifies the state of both files, to see a change.
type Stamp [2]fileStamp

type fileStamp struct {
	exists bool
	size   int64
	mod    time.Time
}

// StampOf returns the current stamp of the files in dir.
func StampOf(dir string) Stamp {
	var s Stamp
	for i, name := range []string{MaskFile, NeverFile} {
		if fi, err := os.Stat(filepath.Join(dir, name)); err == nil {
			s[i] = fileStamp{true, fi.Size(), fi.ModTime()}
		}
	}
	return s
}

// Load reads both files in dir. A missing file is an empty list. An entry
// in both files is kept in Never only.
func Load(dir string) (Lists, error) {
	var l Lists
	mask, notes, err := readFile(filepath.Join(dir, MaskFile), MaskFile)
	if err != nil {
		return Lists{}, err
	}
	l.Notes = append(l.Notes, notes...)
	never, notes, err := readFile(filepath.Join(dir, NeverFile), NeverFile)
	if err != nil {
		return Lists{}, err
	}
	l.Notes = append(l.Notes, notes...)
	inNever := map[string]bool{}
	for _, e := range never {
		inNever[e.text] = true
		l.Never = append(l.Never, e.text)
	}
	for _, e := range mask {
		if inNever[e.text] {
			l.Notes = append(l.Notes, fmt.Sprintf("%s line %d: also in %s, so it is not masked", MaskFile, e.line, NeverFile))
			continue
		}
		l.Mask = append(l.Mask, e.text)
	}
	return l, nil
}

// badChars can't be part of a word: a byte order mark inside the text, the
// replacement character of a broken encoding, and NUL. An entry with one of
// them would never match.
const badChars = "\ufeff\ufffd\x00"

type entry struct {
	text string
	line int
}

func readFile(path, name string) ([]entry, []string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	text, err := decodeText(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s %w", name, err)
	}
	var out []entry
	var notes []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		text := strings.TrimSpace(sc.Text())
		switch {
		case text == "" || strings.HasPrefix(text, "#"):
		case strings.ContainsAny(text, badChars):
			notes = append(notes, fmt.Sprintf("%s line %d: holds a character that is not text, skipped", name, n))
		case len(text) < MinLen:
			notes = append(notes, fmt.Sprintf("%s line %d: shorter than %d characters, skipped", name, n, MinLen))
		case strings.Contains(text, "NONAA_"):
			notes = append(notes, fmt.Sprintf("%s line %d: holds a NoNaa placeholder, skipped", name, n))
		case len(out) >= MaxEntries:
			notes = append(notes, fmt.Sprintf("%s line %d: more than %d entries, skipped", name, n, MaxEntries))
		case !seen[text]:
			seen[text] = true
			out = append(out, entry{text, n})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, notes, nil
}

// decodeText returns the content of a list file as UTF-8 text. Windows
// PowerShell and Notepad can write UTF-16. A file in another encoding is an
// error: its entries would never match, and NoNaa would not mask them
// without a message.
func decodeText(data []byte) (string, error) {
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		return decodeUTF16(data[2:], binary.LittleEndian)
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		return decodeUTF16(data[2:], binary.BigEndian)
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return "", errors.New("is not UTF-8 or UTF-16 text; save it as UTF-8")
	}
	return string(data), nil
}

func decodeUTF16(data []byte, order binary.ByteOrder) (string, error) {
	if len(data)%2 != 0 {
		return "", errors.New("is not valid UTF-16 text; save it as UTF-8")
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = order.Uint16(data[2*i:])
	}
	return string(utf16.Decode(units)), nil
}

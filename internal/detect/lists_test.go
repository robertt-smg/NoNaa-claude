package detect

import (
	"slices"
	"strings"
	"sync"
	"testing"
)

func valuesOf(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Value)
	}
	return out
}

func TestUserMaskWords(t *testing.T) {
	d := newTestDetector(t)
	d.SetLists([]string{"dev", "ProjektX", "changeme", "Kunde Huber GmbH"}, nil)
	for name, c := range map[string]struct {
		text string
		want []string
		not  []string
	}{
		"short word alone":    {"the password is dev.", []string{"dev"}, nil},
		"short word inside":   {"see devDependencies and _dev_", nil, []string{"dev"}},
		"long word inside":    {"build ProjektXServer now", []string{"ProjektX"}, nil},
		"example word":        {"value: changeme", []string{"changeme"}, nil},
		"phrase with blanks":  {"for Kunde Huber GmbH only", []string{"Kunde Huber GmbH"}, nil},
		"case must match":     {"projektx is lower case", nil, []string{"ProjektX"}},
		"not in text":         {"nothing here", nil, []string{"dev", "ProjektX"}},
		"word at text start":  {"dev is the password", []string{"dev"}, nil},
		"word after umlaut ä": {"ädev", nil, []string{"dev"}},
	} {
		got := valuesOf(d.Find(c.text))
		for _, w := range c.want {
			if !slices.Contains(got, w) {
				t.Errorf("%s: %q not found in %q", name, w, got)
			}
		}
		for _, w := range c.not {
			if slices.Contains(got, w) {
				t.Errorf("%s: %q found", name, w)
			}
		}
	}
}

func TestNeverMask(t *testing.T) {
	d := newTestDetector(t)
	pat := "ghp_" + fakeHex64[:36]
	visa := luhnComplete("4", 16)
	text := "token " + pat + " and " + kv("password", "=", fakeRand) + " card " + group(visa, " ", 4, 4, 4, 4)
	before := valuesOf(d.Find(text))
	for _, w := range []string{pat, fakeRand, visa} {
		if !slices.Contains(before, w) {
			t.Fatalf("value of %d characters not found before the never list", len(w))
		}
	}
	// One compact entry covers every grouping of the card number.
	d.SetLists([]string{pat}, []string{pat, fakeRand, group(visa, "-", 4, 4, 4, 4)})
	after := valuesOf(d.Find(text))
	for _, w := range []string{pat, fakeRand, visa, group(visa, " ", 4, 4, 4, 4)} {
		if slices.Contains(after, w) {
			t.Errorf("never entry of %d characters still found", len(w))
		}
	}
	// The cache of the old lists is gone.
	d.SetLists(nil, nil)
	if got := valuesOf(d.Find(text)); !slices.Contains(got, pat) {
		t.Error("value not found again after the never list was emptied")
	}
}

func TestNeverMaskOnlyWholeValue(t *testing.T) {
	d := newTestDetector(t)
	d.SetLists(nil, []string{fakeRand[:10]})
	if got := valuesOf(d.Find(kv("password", "=", fakeRand))); !slices.Contains(got, fakeRand) {
		t.Error("a never entry that is part of a value hid the value")
	}
}

func TestSetListsWhileFinding(t *testing.T) {
	d := newTestDetector(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 200 {
				if i%2 == 0 {
					d.SetLists([]string{"word" + strings.Repeat("x", j%3)}, nil)
				} else {
					d.Find("text with wordx " + strings.Repeat("y", j))
				}
			}
		}()
	}
	wg.Wait()
}

package jsontree

import (
	"bytes"
	"testing"
)

func TestParseKeepsOffsetsAndDecodesStrings(t *testing.T) {
	src := []byte(`{"a": "x\"y", "b": [1, 2.50000000000000000001, true, null], "c": {"d": "é"}}`)
	root, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	a := root.Get("a")
	if a.Str != `x"y` {
		t.Errorf("a = %q", a.Str)
	}
	if got := string(src[a.Start:a.End]); got != `"x\"y"` {
		t.Errorf("a range = %q", got)
	}
	if got := string(root.Get("b").Elems[1].Raw); got != "2.50000000000000000001" {
		t.Errorf("number raw = %q, want the exact source digits", got)
	}
	if root.Get("c").GetString("d") != "é" {
		t.Errorf("nested string not decoded")
	}
}

func TestParseRejectsInvalidJSON(t *testing.T) {
	for _, src := range []string{``, `{`, `{"a" 1}`, `[1,]`, `"abc`, `{"a":1} x`, `tru`, `{"a":1,"a":2}`} {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("Parse(%q) gave no error", src)
		}
	}
}

func TestSpliceChangesOnlyTheEditedRanges(t *testing.T) {
	src := []byte(`{"z":1,"text":"secret <b>","n":12345678901234567890}`)
	root, _ := Parse(src)
	text := root.Get("text")
	out, err := Splice(src, []Edit{{Start: text.Start, End: text.End, Text: EncodeString("NONAA_X <b> & more")}})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"z":1,"text":"NONAA_X <b> & more","n":12345678901234567890}`
	if string(out) != want {
		t.Errorf("got  %s\nwant %s", out, want)
	}
}

func TestSpliceRejectsOverlap(t *testing.T) {
	if _, err := Splice([]byte("abcdef"), []Edit{{0, 3, nil}, {2, 4, nil}}); err == nil {
		t.Error("overlapping edits gave no error")
	}
}

func TestEncodeKeepsOrderAndRawScalars(t *testing.T) {
	src := []byte(`{"zeta": 1.0, "alpha": {"x": [1, "two"]}, "empty": {}}`)
	root, _ := Parse(src)
	root.Get("alpha").Set("new", NewString("v"))
	root.Set("last", NewArray())
	got := root.Encode("  ")
	want := "{\n  \"zeta\": 1.0,\n  \"alpha\": {\n    \"x\": [\n      1,\n      \"two\"\n    ],\n    \"new\": \"v\"\n  },\n  \"empty\": {},\n  \"last\": []\n}"
	if !bytes.Equal(got, []byte(want)) {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if !root.Delete("zeta") || root.Delete("zeta") {
		t.Error("Delete did not report presence correctly")
	}
}

func TestStringLeavesSkipsKeys(t *testing.T) {
	root, _ := Parse([]byte(`{"k1":"v1","k2":[{"k3":"v2"},3]}`))
	var got []string
	root.StringLeaves(func(n *Node) { got = append(got, n.Str) })
	if len(got) != 2 || got[0] != "v1" || got[1] != "v2" {
		t.Errorf("leaves = %v", got)
	}
}

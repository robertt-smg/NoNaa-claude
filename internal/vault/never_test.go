package vault

import (
	"strings"
	"testing"
)

func TestSetNever(t *testing.T) {
	v := New(testKey(3))
	long, short := "lo"+"ngvalue-42-xyz", "s3c"+"r!"
	phLong, phShort := v.Add(long), v.Add(short)
	v.Unmask(phShort) // short now counts as restored
	text := "a " + long + " b " + short + " c"
	if got := v.MaskRestored(v.MaskGlobal(text)); strings.Contains(got, long) || strings.Contains(got, short) {
		t.Fatalf("values not masked before SetNever: %q", got)
	}

	v.SetNever([]string{long, short})
	if got := v.MaskRestored(v.MaskGlobal(text)); got != text {
		t.Errorf("never values masked by MaskGlobal or MaskRestored: %q", got)
	}
	if got := v.MaskWords(text, []string{short}); got != text {
		t.Errorf("never value masked by MaskWords: %q", got)
	}
	// Placeholders already in the conversation still turn back into values.
	if got := v.Unmask(phLong + " " + phShort); got != long+" "+short {
		t.Errorf("Unmask = %q", got)
	}
	// A late Add of a never value, as from a request that started before
	// the reload, does not mask it again.
	v.Add(long)
	if got := v.MaskGlobal(text); got != text {
		t.Errorf("late Add masks again: %q", got)
	}
	// An empty never list masks again.
	v.SetNever(nil)
	if got := v.MaskGlobal(text); strings.Contains(got, long) {
		t.Errorf("value not masked after the never list was emptied: %q", got)
	}

	// One entry covers every way of writing a card number.
	digits := strings.Repeat("4005", 4)
	spaced := strings.Join([]string{"4005", "4005", "4005", "4005"}, " ")
	dashed := strings.ReplaceAll(spaced, " ", "-")
	v.Add(digits)
	v.Add(spaced)
	number := "pay " + digits + " or " + spaced
	v.SetNever([]string{dashed})
	if got := v.MaskGlobal(number); got != number {
		t.Errorf("number still masked: %q", got)
	}
	// Other values do not get this rule.
	v.Add("my pass-word number-1")
	v.SetNever([]string{"mypasswordnumber1"})
	if got := v.MaskGlobal("x my pass-word number-1 y"); strings.Contains(got, "my pass-word number-1") {
		t.Errorf("a never entry freed another value: %q", got)
	}
}

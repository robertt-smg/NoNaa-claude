package route

import (
	"strings"
	"testing"
)

func TestSafeAddress(t *testing.T) {
	credential := strings.Repeat("p", 12)
	query := strings.Repeat("q", 12)
	raw := "https://user:" + credential + "@gateway.example.com/path?token=" + query
	if got, want := SafeAddress(raw), "https://gateway.example.com"; got != want {
		t.Errorf("SafeAddress() = %q, want %q", got, want)
	}
	if got := SafeAddress("not a URL"); got != "<invalid address>" {
		t.Errorf("SafeAddress(invalid) = %q", got)
	}
}

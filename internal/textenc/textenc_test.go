package textenc

import (
	"testing"
	"unicode/utf8"
)

func TestToUTF8Latin1Eszett(t *testing.T) {
	in := "Wienerbergstra\xdfe 11"
	got := ToUTF8(in)
	if !utf8.ValidString(got) {
		t.Fatalf("not utf-8: %q", got)
	}
	if got != "Wienerbergstraße 11" {
		t.Fatalf("got %q", got)
	}
}

func TestToUTF8KeepsValidUTF8(t *testing.T) {
	in := "Wienerbergstraße 11"
	if got := ToUTF8(in); got != in {
		t.Fatalf("got %q", got)
	}
}

func TestFields(t *testing.T) {
	got := Fields([]string{"ok", "stra\xdfe"})
	if got[0] != "ok" || got[1] != "straße" {
		t.Fatalf("%q", got)
	}
}

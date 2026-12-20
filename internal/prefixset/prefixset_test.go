package prefixset

import (
	"testing"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
)

func TestPartialAndFull(t *testing.T) {
	s := New()
	if err := s.AddCIDR("1.1.1.0/25", "a"); err != nil {
		t.Fatal(err)
	}
	ip, _ := ipv4.ParseIPv4("1.1.1.0")
	idx := ipv4.Slash24Index(ip)
	if s.Cover(idx) != CoverPartial {
		t.Fatalf("got %s", s.Cover(idx))
	}
	if err := s.AddCIDR("1.1.1.128/25", "b"); err != nil {
		t.Fatal(err)
	}
	if s.Cover(idx) != CoverFull {
		t.Fatalf("union should be full, got %s", s.Cover(idx))
	}
}

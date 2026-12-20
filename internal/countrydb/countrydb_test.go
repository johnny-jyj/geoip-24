package countrydb

import (
	"testing"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
)

func TestMixedAndIncomplete(t *testing.T) {
	tab := New(false)
	a, _ := ipv4.ParseCIDR("5.62.60.0/25")
	b, _ := ipv4.ParseCIDR("5.62.60.128/25")
	tab.AddRange(a, "CZ")
	tab.AddRange(b, "DE")
	tab.Finalize()
	ip, _ := ipv4.ParseIPv4("5.62.60.0")
	idx := ipv4.Slash24Index(ip)
	if tab.Status(idx) != StatusMixed {
		t.Fatalf("status=%s countries=%s", tab.Status(idx), tab.Countries(idx))
	}

	tab = New(false)
	tab.AddRange(a, "CZ")
	tab.Finalize()
	if tab.Status(idx) != StatusIncomplete {
		t.Fatalf("expected incomplete, got %s", tab.Status(idx))
	}
}

package ipv4

import "testing"

func TestParseCIDRAndLACNICShort(t *testing.T) {
	r, err := ParseCIDR("2.152.0/22")
	if err != nil {
		t.Fatal(err)
	}
	if Format(r.Start) != "2.152.0.0" || Format(r.End) != "2.152.3.255" {
		t.Fatalf("got %s - %s", Format(r.Start), Format(r.End))
	}
}

func TestNormalizeCC(t *testing.T) {
	if NormalizeCC("uk") != "GB" {
		t.Fatal("UK should become GB")
	}
	if NormalizeCC("HK") != "HK" || NormalizeCC("TW") != "TW" || NormalizeCC("MO") != "MO" {
		t.Fatal("HK/MO/TW must stay independent")
	}
	if NormalizeCC("-") != "" || NormalizeCC("ZZ") != "" {
		t.Fatal("unknown markers should be empty")
	}
}

func TestReservedSample(t *testing.T) {
	mask := ReservedMask()
	ip, _ := ParseIPv4("192.168.0.0")
	if !mask[Slash24Index(ip)] {
		t.Fatal("192.168.0.0/24 should be reserved")
	}
}

func TestFullyCoveredSlash24s(t *testing.T) {
	r, _ := ParseRange("192.0.2.0 - 192.0.3.255")
	first, last, ok := FullyCoveredSlash24s(r)
	if !ok {
		t.Fatal("expected coverage")
	}
	if PrefixString(first) != "192.0.2.0/24" || PrefixString(last) != "192.0.3.0/24" {
		t.Fatalf("%s %s", PrefixString(first), PrefixString(last))
	}
}

package inetnum

import (
	"testing"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
	"github.com/johnny-jyj/geoip-24/internal/rpsl"
)

func TestMostSpecificAndParentColumns(t *testing.T) {
	parentRange, _ := ipv4.ParseRange("192.0.0.0 - 192.0.3.255")
	midRange, _ := ipv4.ParseRange("192.0.2.0 - 192.0.3.255")
	childRange, _ := ipv4.ParseRange("192.0.2.0 - 192.0.2.255")
	tab := NewTable()
	tab.Add(rpsl.Inetnum{Range: parentRange, CC: "AA", Netname: "PARENT-NET", RIR: "ripe", Kind: "rpsl"})
	tab.Add(rpsl.Inetnum{Range: midRange, CC: "AA", Netname: "MID-NET", RIR: "ripe", Kind: "rpsl"})
	tab.Add(rpsl.Inetnum{Range: childRange, CC: "BB", Netname: "CHILD-NET", RIR: "ripe", Kind: "rpsl"})
	tab.Build(func(uint32) string { return "ripe" })
	ip, _ := ipv4.ParseIPv4("192.0.2.1")
	idx := ipv4.Slash24Index(ip)
	best := tab.Best(idx)
	parent := tab.Parent(idx)
	top := tab.Top(idx)
	if best == nil || best.CC != "BB" || best.Netname != "CHILD-NET" {
		t.Fatalf("best=%+v", best)
	}
	if parent == nil || parent.Netname != "MID-NET" {
		t.Fatalf("parent=%+v", parent)
	}
	if top == nil || top.Netname != "PARENT-NET" {
		t.Fatalf("top=%+v", top)
	}
	if tab.ChainString(idx) == "" {
		t.Fatal("expected covering chain")
	}
}

func TestFilterByDelegatedRIR(t *testing.T) {
	rg, _ := ipv4.ParseRange("192.0.2.0 - 192.0.2.255")
	tab := NewTable()
	tab.Add(rpsl.Inetnum{Range: rg, CC: "JP", Netname: "FOREIGN", RIR: "apnic", Kind: "rpsl"})
	tab.Add(rpsl.Inetnum{Range: rg, CC: "GB", Netname: "RIPE-NET", RIR: "ripe", Kind: "rpsl"})
	tab.Build(func(uint32) string { return "ripe" })
	ip, _ := ipv4.ParseIPv4("192.0.2.1")
	idx := ipv4.Slash24Index(ip)
	best := tab.Best(idx)
	if best == nil || best.CC != "GB" || best.Netname != "RIPE-NET" {
		t.Fatalf("best=%+v", best)
	}
	anyBest := tab.AnyBest(idx)
	if anyBest == nil {
		t.Fatal("expected any-rir record")
	}
}

func TestLACNICCSVDoesNotOverrideRPSL(t *testing.T) {
	wide, _ := ipv4.ParseRange("192.0.0.0 - 192.0.3.255")
	narrow, _ := ipv4.ParseRange("192.0.2.0 - 192.0.2.255")
	tab := NewTable()
	tab.Add(rpsl.Inetnum{Range: wide, CC: "BR", Netname: "RPSL-NET", GeofeedURL: "https://example.invalid/feed.csv", RIR: "lacnic", Kind: "rpsl"})
	tab.Add(rpsl.Inetnum{Range: narrow, CC: "BR", RIR: "lacnic", Kind: "csv"})
	tab.Build(func(uint32) string { return "lacnic" })
	ip, _ := ipv4.ParseIPv4("192.0.2.1")
	idx := ipv4.Slash24Index(ip)
	best := tab.Best(idx)
	if best == nil || best.Netname != "RPSL-NET" || best.GeofeedURL == "" {
		t.Fatalf("csv should not hide rpsl, got %+v", best)
	}
}

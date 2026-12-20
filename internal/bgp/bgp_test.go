package bgp

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
)

func TestLongestMatchAndMOAS(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "table.txt")
	content := "192.0.2.0/24 64496\n192.0.2.0/25 64496\n198.51.100.0/24 64497\n198.51.100.0/24 64498\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	tab, err := LoadTableTxt(path)
	if err != nil {
		t.Fatal(err)
	}
	ip, _ := ipv4.ParseIPv4("192.0.2.0")
	row := tab.Lookup(ipv4.Slash24Index(ip))
	if row.LongestPrefix != "192.0.2.0/24" || row.LongestASN != "64496" {
		t.Fatalf("%+v", row)
	}
	if row.CoveringPrefixes != "192.0.2.0/24;192.0.2.0/25" {
		t.Fatalf("covering=%s", row.CoveringPrefixes)
	}
	if !row.MoreSpecificThan24 {
		t.Fatal("expected /25 more specific")
	}
	ip, _ = ipv4.ParseIPv4("198.51.100.0")
	row = tab.Lookup(ipv4.Slash24Index(ip))
	if !row.MOAS {
		t.Fatalf("expected MOAS, got %+v", row)
	}
}

func TestJSONLAddsMissingPrefix(t *testing.T) {
	dir := t.TempDir()
	txt := filepath.Join(dir, "table.txt")
	jsonl := filepath.Join(dir, "table.jsonl")
	if err := os.WriteFile(txt, []byte("192.0.2.0/24 64496\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jsonl, []byte("{\"CIDR\":\"198.51.100.0/24\",\"ASN\":64497,\"Hits\":12}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tab, err := LoadTableTxt(txt)
	if err != nil {
		t.Fatal(err)
	}
	if err := tab.LoadJSONL(jsonl); err != nil {
		t.Fatal(err)
	}
	ip, _ := ipv4.ParseIPv4("198.51.100.0")
	row := tab.Lookup(ipv4.Slash24Index(ip))
	if row.LongestPrefix != "198.51.100.0/24" || row.LongestASN != "64497" || row.LongestHits != "12" {
		t.Fatalf("%+v", row)
	}
}

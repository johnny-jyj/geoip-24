package mrt

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
)

func TestParseTableDumpV2IPv4(t *testing.T) {
	// Minimal PEER_INDEX_TABLE + one RIB_IPV4_UNICAST for 192.0.2.0/24 origin AS64496.
	peer := make([]byte, 0, 32)
	peer = append(peer, 0, 0, 0, 0) // collector BGP ID
	peer = append(peer, 0, 0)       // view name len
	peer = append(peer, 0, 1)       // peer count
	peer = append(peer, 0)          // peer type: IPv4, 2-byte ASN
	peer = append(peer, 0, 0, 0, 0) // peer BGP ID
	peer = append(peer, 192, 0, 2, 1)
	peer = append(peer, 0xfb, 0xf0) // AS64496

	asPath := []byte{2, 1, 0xfb, 0xf0} // AS_SEQUENCE, 1 ASN, 2-byte
	attr := []byte{0x40, 2, byte(len(asPath))}
	attr = append(attr, asPath...)

	rib := make([]byte, 0, 64)
	seq := make([]byte, 4)
	binary.BigEndian.PutUint32(seq, 1)
	rib = append(rib, seq...)
	rib = append(rib, 24)         // prefix len
	rib = append(rib, 192, 0, 2)  // prefix
	rib = append(rib, 0, 1)       // entry count
	rib = append(rib, 0, 0)       // peer index
	rib = append(rib, 0, 0, 0, 0) // originated
	alen := make([]byte, 2)
	binary.BigEndian.PutUint16(alen, uint16(len(attr)))
	rib = append(rib, alen...)
	rib = append(rib, attr...)

	var buf []byte
	buf = append(buf, mrtRecord(13, 1, peer)...)
	buf = append(buf, mrtRecord(13, 2, rib)...)

	dir := t.TempDir()
	path := filepath.Join(dir, "rib.mrt")
	if err := os.WriteFile(path, buf, 0o644); err != nil {
		t.Fatal(err)
	}
	tab, stats, err := LoadRIB(path, "test")
	if err != nil {
		t.Fatal(err)
	}
	if stats.Prefixes == 0 {
		t.Fatalf("no prefixes parsed: %+v", stats)
	}
	ip, _ := ipv4.ParseIPv4("192.0.2.0")
	row := tab.Lookup(ipv4.Slash24Index(ip))
	if row.LongestPrefix != "192.0.2.0/24" || row.LongestASN != "64496" {
		t.Fatalf("%+v stats=%+v", row, stats)
	}
}

func mrtRecord(typ, subtype uint16, body []byte) []byte {
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[4:6], typ)
	binary.BigEndian.PutUint16(hdr[6:8], subtype)
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(body)))
	return append(hdr, body...)
}

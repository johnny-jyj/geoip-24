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

func TestSkipIPv6RIBDoesNotPanic(t *testing.T) {
	// RIPE RIS latest-bview.gz mixes IPv4 and IPv6. TABLE_DUMP_V2 subtype 4 is
	// RIB_IPV6_UNICAST; treating it as IPv4 used to panic on prefix lengths > 32.
	peer := peerIndexTable()
	ipv4RIB := ipv4UnicastRIB(24, []byte{192, 0, 2}, 64496)
	ipv6RIB := []byte{
		0, 0, 0, 2, // sequence
		48,                                 // prefix length
		0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, // 2001:db8::/48
		0, 1, // entry count
		0, 0, // peer index
		0, 0, 0, 0, // originated
		0, 0, // empty attributes
	}

	var buf []byte
	buf = append(buf, mrtRecord(13, 1, peer)...)
	buf = append(buf, mrtRecord(13, 2, ipv4RIB)...)
	buf = append(buf, mrtRecord(13, 4, ipv6RIB)...)
	buf = append(buf, mrtRecord(13, 5, ipv6RIB)...)
	buf = append(buf, mrtRecord(13, 10, ipv6RIB)...)
	buf = append(buf, mrtRecord(13, 11, ipv6RIB)...)

	path := filepath.Join(t.TempDir(), "mixed.mrt")
	if err := os.WriteFile(path, buf, 0o644); err != nil {
		t.Fatal(err)
	}
	tab, stats, err := LoadRIB(path, "test")
	if err != nil {
		t.Fatal(err)
	}
	if stats.Prefixes == 0 {
		t.Fatalf("no ipv4 prefixes parsed: %+v", stats)
	}
	ip, _ := ipv4.ParseIPv4("192.0.2.0")
	row := tab.Lookup(ipv4.Slash24Index(ip))
	if row.LongestPrefix != "192.0.2.0/24" || row.LongestASN != "64496" {
		t.Fatalf("%+v stats=%+v", row, stats)
	}
}

func TestInvalidIPv4PrefixLengthDoesNotPanic(t *testing.T) {
	peer := peerIndexTable()
	bad := []byte{
		0, 0, 0, 1,
		48,
		192, 0, 2, 0, 0, 0,
		0, 1,
		0, 0,
		0, 0, 0, 0,
		0, 0,
	}
	good := ipv4UnicastRIB(24, []byte{198, 51, 100}, 64497)

	var buf []byte
	buf = append(buf, mrtRecord(13, 1, peer)...)
	buf = append(buf, mrtRecord(13, 2, bad)...)
	buf = append(buf, mrtRecord(13, 2, good)...)

	path := filepath.Join(t.TempDir(), "bad-plen.mrt")
	if err := os.WriteFile(path, buf, 0o644); err != nil {
		t.Fatal(err)
	}
	tab, stats, err := LoadRIB(path, "test")
	if err != nil {
		t.Fatal(err)
	}
	if stats.ParseErrors == 0 {
		t.Fatalf("expected parse error for invalid prefix length: %+v", stats)
	}
	ip, _ := ipv4.ParseIPv4("198.51.100.0")
	row := tab.Lookup(ipv4.Slash24Index(ip))
	if row.LongestPrefix != "198.51.100.0/24" || row.LongestASN != "64497" {
		t.Fatalf("%+v stats=%+v", row, stats)
	}
}

func TestParseIPv4MulticastAndAddPath(t *testing.T) {
	peer := peerIndexTable()
	mcast := ipv4UnicastRIB(24, []byte{192, 0, 2}, 64496)
	addPath := ipv4AddPathRIB(24, []byte{198, 51, 100}, 64497)

	var buf []byte
	buf = append(buf, mrtRecord(13, 1, peer)...)
	buf = append(buf, mrtRecord(13, 3, mcast)...)
	buf = append(buf, mrtRecord(13, 8, addPath)...)

	path := filepath.Join(t.TempDir(), "mcast-addpath.mrt")
	if err := os.WriteFile(path, buf, 0o644); err != nil {
		t.Fatal(err)
	}
	tab, stats, err := LoadRIB(path, "test")
	if err != nil {
		t.Fatal(err)
	}
	if stats.Prefixes < 2 {
		t.Fatalf("expected multicast and add-path prefixes: %+v", stats)
	}
	ip1, _ := ipv4.ParseIPv4("192.0.2.0")
	row1 := tab.Lookup(ipv4.Slash24Index(ip1))
	if row1.LongestPrefix != "192.0.2.0/24" || row1.LongestASN != "64496" {
		t.Fatalf("multicast %+v stats=%+v", row1, stats)
	}
	ip2, _ := ipv4.ParseIPv4("198.51.100.0")
	row2 := tab.Lookup(ipv4.Slash24Index(ip2))
	if row2.LongestPrefix != "198.51.100.0/24" || row2.LongestASN != "64497" {
		t.Fatalf("add-path %+v stats=%+v", row2, stats)
	}
}

func peerIndexTable() []byte {
	peer := make([]byte, 0, 32)
	peer = append(peer, 0, 0, 0, 0)
	peer = append(peer, 0, 0)
	peer = append(peer, 0, 1)
	peer = append(peer, 0)
	peer = append(peer, 0, 0, 0, 0)
	peer = append(peer, 192, 0, 2, 1)
	peer = append(peer, 0xfb, 0xf0)
	return peer
}

func ipv4UnicastRIB(plen byte, prefix []byte, asn uint16) []byte {
	asPath := []byte{2, 1, byte(asn >> 8), byte(asn)}
	attr := []byte{0x40, 2, byte(len(asPath))}
	attr = append(attr, asPath...)

	rib := make([]byte, 0, 64)
	seq := make([]byte, 4)
	binary.BigEndian.PutUint32(seq, 1)
	rib = append(rib, seq...)
	rib = append(rib, plen)
	rib = append(rib, prefix...)
	rib = append(rib, 0, 1)
	rib = append(rib, 0, 0)
	rib = append(rib, 0, 0, 0, 0)
	alen := make([]byte, 2)
	binary.BigEndian.PutUint16(alen, uint16(len(attr)))
	rib = append(rib, alen...)
	rib = append(rib, attr...)
	return rib
}

func ipv4AddPathRIB(plen byte, prefix []byte, asn uint16) []byte {
	asPath := []byte{2, 1, byte(asn >> 8), byte(asn)}
	attr := []byte{0x40, 2, byte(len(asPath))}
	attr = append(attr, asPath...)

	rib := make([]byte, 0, 64)
	seq := make([]byte, 4)
	binary.BigEndian.PutUint32(seq, 1)
	rib = append(rib, seq...)
	rib = append(rib, plen)
	rib = append(rib, prefix...)
	rib = append(rib, 0, 1)
	rib = append(rib, 0, 0)       // peer index
	rib = append(rib, 0, 0, 0, 1) // path identifier
	rib = append(rib, 0, 0, 0, 0) // originated
	alen := make([]byte, 2)
	binary.BigEndian.PutUint16(alen, uint16(len(attr)))
	rib = append(rib, alen...)
	rib = append(rib, attr...)
	return rib
}

func mrtRecord(typ, subtype uint16, body []byte) []byte {
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[4:6], typ)
	binary.BigEndian.PutUint16(hdr[6:8], subtype)
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(body)))
	return append(hdr, body...)
}

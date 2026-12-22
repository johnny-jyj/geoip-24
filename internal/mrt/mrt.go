package mrt

import (
	"compress/bzip2"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/johnny-jyj/geoip-24/internal/bgp"
	"github.com/johnny-jyj/geoip-24/internal/ipv4"
)

const (
	typeTableDump   = 12
	typeTableDumpV2 = 13

	subtypePeerIndexTable          = 1
	subtypeRIBIPv4Unicast          = 2
	subtypeRIBIPv4Multicast        = 3
	subtypeRIBIPv6Unicast          = 4
	subtypeRIBIPv6Multicast        = 5
	subtypeRIBIPv4UnicastAddPath   = 8
	subtypeRIBIPv4MulticastAddPath = 9
	subtypeRIBIPv6UnicastAddPath   = 10
	subtypeRIBIPv6MulticastAddPath = 11

	attrASPath  = 2
	attrAS4Path = 17

	asSet      = 1
	asSequence = 2
)

type Stats struct {
	Records     int
	IPv4RIB     int
	Prefixes    int
	ParseErrors int
}

func LoadRIB(path, source string) (*bgp.Table, Stats, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, Stats{}, err
	}
	defer f.Close()
	r, closer, err := decompress(path, f)
	if err != nil {
		return nil, Stats{}, err
	}
	if closer != nil {
		defer closer.Close()
	}
	tab := bgp.NewTable(source)
	stats, err := parseRIB(r, tab)
	if err != nil {
		return tab, stats, err
	}
	if stats.Prefixes == 0 {
		return tab, stats, fmt.Errorf("MRT RIB contained no IPv4 prefixes")
	}
	return tab, stats, nil
}

func decompress(path string, f *os.File) (io.Reader, io.Closer, error) {
	var hdr [3]byte
	n, err := f.Read(hdr[:])
	if err != nil && err != io.EOF {
		return nil, nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, nil, err
	}
	lower := strings.ToLower(path)
	if n >= 2 && hdr[0] == 0x1f && hdr[1] == 0x8b || strings.HasSuffix(lower, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, nil, err
		}
		return gz, gz, nil
	}
	if n >= 3 && hdr[0] == 'B' && hdr[1] == 'Z' && hdr[2] == 'h' || strings.HasSuffix(lower, ".bz2") {
		return bzip2.NewReader(f), nil, nil
	}
	return f, nil, nil
}

func parseRIB(r io.Reader, tab *bgp.Table) (Stats, error) {
	var stats Stats
	hdr := make([]byte, 12)
	asnWidth := 2
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return stats, nil
			}
			return stats, err
		}
		typ := binary.BigEndian.Uint16(hdr[4:6])
		subtype := binary.BigEndian.Uint16(hdr[6:8])
		length := binary.BigEndian.Uint32(hdr[8:12])
		body := make([]byte, length)
		if _, err := io.ReadFull(r, body); err != nil {
			stats.ParseErrors++
			return stats, fmt.Errorf("truncated MRT record: %w", err)
		}
		stats.Records++
		switch typ {
		case typeTableDumpV2:
			if subtype == subtypePeerIndexTable {
				if w := peerASNWidth(body); w > 0 {
					asnWidth = w
				}
				continue
			}
			if subtype == subtypeRIBIPv6Unicast || subtype == subtypeRIBIPv6Multicast || subtype == subtypeRIBIPv6UnicastAddPath || subtype == subtypeRIBIPv6MulticastAddPath {
				continue
			}
			addPath := subtype == subtypeRIBIPv4UnicastAddPath || subtype == subtypeRIBIPv4MulticastAddPath
			if subtype == subtypeRIBIPv4Unicast || subtype == subtypeRIBIPv4Multicast || addPath {
				n, err := parseRIBIPv4V2(body, tab, addPath)
				if err != nil {
					stats.ParseErrors++
					continue
				}
				stats.IPv4RIB++
				stats.Prefixes += n
			}
		case typeTableDump:
			if subtype == 1 { // IPv4
				if err := parseTableDumpIPv4(body, subtype, tab); err != nil {
					stats.ParseErrors++
					continue
				}
				stats.IPv4RIB++
				stats.Prefixes++
			}
			_ = asnWidth
		}
	}
}

func peerASNWidth(body []byte) int {
	// collector BGP ID(4) + view name len(2) + view + peer count(2) + peers
	if len(body) < 8 {
		return 0
	}
	viewLen := int(binary.BigEndian.Uint16(body[4:6]))
	off := 6 + viewLen
	if off+2 > len(body) {
		return 0
	}
	count := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	width := 2
	for i := 0; i < count; i++ {
		if off >= len(body) {
			break
		}
		typ := body[off]
		off++
		off += 4 // BGP ID
		if typ&2 != 0 {
			off += 16
		} else {
			off += 4
		}
		if typ&1 != 0 {
			width = 4
			off += 4
		} else {
			off += 2
		}
	}
	return width
}

func parseRIBIPv4V2(body []byte, tab *bgp.Table, addPath bool) (int, error) {
	if len(body) < 8 {
		return 0, fmt.Errorf("short RIB_IPV4")
	}
	plen := int(body[4])
	if plen > 32 {
		return 0, fmt.Errorf("invalid IPv4 prefix length %d", plen)
	}
	nbytes := (plen + 7) / 8
	off := 5
	if off+nbytes+2 > len(body) {
		return 0, fmt.Errorf("short prefix")
	}
	var addr uint32
	for i := 0; i < nbytes; i++ {
		addr |= uint32(body[off+i]) << (24 - 8*i)
	}
	if plen == 0 {
		addr = 0
	} else if plen < 32 {
		addr &= ^uint32(0) << (32 - plen)
	}
	off += nbytes
	entries := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	pfx := ipv4.Format(addr) + "/" + itoa(plen)
	added := 0
	entryHdr := 8
	if addPath {
		entryHdr = 12
	}
	for i := 0; i < entries; i++ {
		if off+entryHdr > len(body) {
			return added, fmt.Errorf("short RIB entry")
		}
		off += 2 // peer index
		if addPath {
			off += 4 // path identifier
		}
		off += 4 // originated time
		attrLen := int(binary.BigEndian.Uint16(body[off : off+2]))
		off += 2
		if off+attrLen > len(body) {
			return added, fmt.Errorf("short attributes")
		}
		origins := originASNs(body[off : off+attrLen])
		off += attrLen
		for _, asn := range origins {
			tab.AddPrefix(pfx, asn, 0)
			added++
		}
	}
	return added, nil
}

func parseTableDumpIPv4(body []byte, subtype uint16, tab *bgp.Table) error {
	// view(2) seq(2) prefix(4) plen(1) status(1) originated(4) peer IP(4) peer AS(2) attrlen(2)
	if len(body) < 20 {
		return fmt.Errorf("short TABLE_DUMP")
	}
	plen := int(body[8])
	var addr uint32
	binary.BigEndian.PutUint32(make([]byte, 4), 0)
	addr = binary.BigEndian.Uint32(body[4:8])
	attrLen := int(binary.BigEndian.Uint16(body[18:20]))
	if 20+attrLen > len(body) {
		return fmt.Errorf("short TABLE_DUMP attrs")
	}
	pfx := ipv4.Format(addr) + "/" + itoa(plen)
	for _, asn := range originASNs(body[20 : 20+attrLen]) {
		tab.AddPrefix(pfx, asn, 0)
	}
	_ = subtype
	return nil
}

func originASNs(attrs []byte) []uint32 {
	asPath := []uint32{}
	as4Path := []uint32{}
	off := 0
	for off+3 <= len(attrs) {
		flags := attrs[off]
		typ := attrs[off+1]
		off += 2
		var alen int
		if flags&0x10 != 0 {
			if off+2 > len(attrs) {
				break
			}
			alen = int(binary.BigEndian.Uint16(attrs[off : off+2]))
			off += 2
		} else {
			if off+1 > len(attrs) {
				break
			}
			alen = int(attrs[off])
			off++
		}
		if off+alen > len(attrs) {
			break
		}
		val := attrs[off : off+alen]
		off += alen
		switch typ {
		case attrASPath:
			asPath = parseASPath(val, 0)
		case attrAS4Path:
			as4Path = parseASPath(val, 4)
		}
	}
	if len(as4Path) > 0 {
		return as4Path
	}
	return asPath
}

func parseASPath(val []byte, forceWidth int) []uint32 {
	width := 2
	if forceWidth == 4 || looksAS4(val) {
		width = 4
	}
	off := 0
	var lastSeq []uint32
	var lastSet []uint32
	for off+2 <= len(val) {
		segType := val[off]
		segLen := int(val[off+1])
		off += 2
		need := segLen * width
		if off+need > len(val) {
			// retry with the other width once
			if forceWidth == 0 && width == 2 {
				return parseASPath(val, 4)
			}
			break
		}
		asns := make([]uint32, 0, segLen)
		for i := 0; i < segLen; i++ {
			if width == 4 {
				asns = append(asns, binary.BigEndian.Uint32(val[off:off+4]))
				off += 4
			} else {
				asns = append(asns, uint32(binary.BigEndian.Uint16(val[off:off+2])))
				off += 2
			}
		}
		if segType == asSequence {
			lastSeq = asns
			lastSet = nil
		} else if segType == asSet {
			lastSet = asns
			lastSeq = nil
		}
	}
	if len(lastSeq) > 0 {
		return []uint32{lastSeq[len(lastSeq)-1]}
	}
	return unique(lastSet)
}

func looksAS4(val []byte) bool {
	off := 0
	for off+2 <= len(val) {
		segLen := int(val[off+1])
		off += 2
		if off+segLen*4 == len(val) && off+segLen*2 != len(val) {
			return true
		}
		if off+segLen*2 > len(val) && off+segLen*4 <= len(val) {
			return true
		}
		off += segLen * 2
	}
	return false
}

func unique(in []uint32) []uint32 {
	seen := map[uint32]struct{}{}
	var out []uint32
	for _, v := range in {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

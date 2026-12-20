package ipv4

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const Slash24Count = 1 << 24

func ParseIPv4(s string) (uint32, bool) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return 0, false
	}
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(v4), true
}

func Format(n uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return net.IP(b[:]).String()
}

func PrefixString(idx uint32) string {
	return Format(idx<<8) + "/24"
}

func Slash24Index(ip uint32) uint32 {
	return ip >> 8
}

func Slash24Start(idx uint32) uint32 { return idx << 8 }
func Slash24End(idx uint32) uint32   { return idx<<8 | 255 }

func NormalizeCC(cc string) string {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if cc == "" || cc == "-" || cc == "*" || cc == "ZZ" || cc == "NULL" {
		return ""
	}
	if i := strings.IndexAny(cc, " #"); i >= 0 {
		cc = strings.TrimSpace(cc[:i])
	}
	if cc == "UK" {
		return "GB"
	}
	if len(cc) != 2 {
		return ""
	}
	for _, c := range cc {
		if c < 'A' || c > 'Z' {
			return ""
		}
	}
	return cc
}

type Range struct {
	Start uint32
	End   uint32
}

func (r Range) Size() uint64 {
	if r.End < r.Start {
		return 0
	}
	return uint64(r.End) - uint64(r.Start) + 1
}

func (r Range) PrefixLenGuess() int {
	size := r.Size()
	if size == 0 {
		return 0
	}
	// If the range is an aligned power-of-two CIDR, report that length.
	if size&(size-1) == 0 {
		plen := 32
		for s := size; s > 1; s >>= 1 {
			plen--
		}
		mask := uint32(0)
		if plen > 0 {
			mask = ^uint32(0) << (32 - plen)
		}
		if r.Start&mask == r.Start && r.Start+uint32(size)-1 == r.End {
			return plen
		}
	}
	return 0
}

func ParseRange(s string) (Range, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Range{}, fmt.Errorf("empty range")
	}
	if strings.Contains(s, "/") {
		return ParseCIDR(s)
	}
	if strings.Contains(s, "-") {
		parts := strings.SplitN(s, "-", 2)
		start, ok1 := ParseIPv4(parts[0])
		end, ok2 := ParseIPv4(parts[1])
		if !ok1 || !ok2 || end < start {
			return Range{}, fmt.Errorf("bad range %q", s)
		}
		return Range{Start: start, End: end}, nil
	}
	ip, ok := ParseIPv4(s)
	if !ok {
		return Range{}, fmt.Errorf("bad ip %q", s)
	}
	return Range{Start: ip, End: ip}, nil
}

func ParseCIDR(s string) (Range, error) {
	s = strings.TrimSpace(s)
	parts := strings.Split(s, "/")
	if len(parts) != 2 {
		return Range{}, fmt.Errorf("bad cidr %q", s)
	}
	ipStr := parts[0]
	// LACNIC sometimes writes 2.152.0/22
	octets := strings.Split(ipStr, ".")
	for len(octets) < 4 {
		octets = append(octets, "0")
	}
	ipStr = strings.Join(octets, ".")
	ip, ok := ParseIPv4(ipStr)
	if !ok {
		return Range{}, fmt.Errorf("bad cidr ip %q", s)
	}
	plen, err := strconv.Atoi(parts[1])
	if err != nil || plen < 0 || plen > 32 {
		return Range{}, fmt.Errorf("bad cidr len %q", s)
	}
	var mask uint32
	if plen == 0 {
		mask = 0
	} else {
		mask = ^uint32(0) << (32 - plen)
	}
	start := ip & mask
	end := start | ^mask
	return Range{Start: start, End: end}, nil
}

func CIDRString(r Range) string {
	if plen := r.PrefixLenGuess(); plen > 0 || (r.Start == 0 && r.End == ^uint32(0)) {
		if r.Start == 0 && r.End == ^uint32(0) {
			return "0.0.0.0/0"
		}
		return Format(r.Start) + "/" + strconv.Itoa(plen)
	}
	return Format(r.Start) + " - " + Format(r.End)
}

func Overlaps(a Range, start, end uint32) bool {
	return a.Start <= end && start <= a.End
}

func Covers(a Range, start, end uint32) bool {
	return a.Start <= start && a.End >= end
}

func FullyCoveredSlash24s(r Range) (first, last uint32, ok bool) {
	start := r.Start
	if start&255 != 0 {
		if start > ^uint32(0)-255 {
			return 0, 0, false
		}
		start = (start + 255) &^ 255
	}
	end := r.End
	if end&255 != 255 {
		if end < 255 {
			return 0, 0, false
		}
		end = end&^255 - 1
	}
	if end < start {
		return 0, 0, false
	}
	return start >> 8, end >> 8, true
}

func OverlappingSlash24s(r Range) (first, last uint32) {
	return r.Start >> 8, r.End >> 8
}

var reservedRanges = []Range{
	mustCIDR("0.0.0.0/8"),
	mustCIDR("10.0.0.0/8"),
	mustCIDR("100.64.0.0/10"),
	mustCIDR("127.0.0.0/8"),
	mustCIDR("169.254.0.0/16"),
	mustCIDR("172.16.0.0/12"),
	mustCIDR("192.0.0.0/24"),
	mustCIDR("192.0.2.0/24"),
	mustCIDR("192.168.0.0/16"),
	mustCIDR("198.18.0.0/15"),
	mustCIDR("198.51.100.0/24"),
	mustCIDR("203.0.113.0/24"),
	mustCIDR("224.0.0.0/4"),
	mustCIDR("240.0.0.0/4"),
}

func mustCIDR(s string) Range {
	r, err := ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return r
}

func ReservedMask() []bool {
	out := make([]bool, Slash24Count)
	for _, r := range reservedRanges {
		first, last := OverlappingSlash24s(r)
		for i := first; i <= last; i++ {
			out[i] = true
		}
	}
	return out
}

func IsWholeIPv4(r Range) bool {
	return r.Start == 0 && r.End == ^uint32(0)
}

func NormalizeRIR(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	if i := strings.IndexAny(s, " #"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, "-grs")
	switch s {
	case "ripencc", "ripe-ncc", "ripe":
		return "ripe"
	case "apnic", "arin", "lacnic", "afrinic":
		return s
	default:
		return s
	}
}

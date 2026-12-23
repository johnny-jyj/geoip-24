package bgp

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
	"github.com/johnny-jyj/geoip-24/internal/textenc"
)

type Entry struct {
	Prefix string
	Len    int
	ASNs   []uint32
	Hits   []int
}

type ASNInfo struct {
	Name  string
	Class string
	CC    string
}

type Table struct {
	// byLen[plen][network] = origin ASNs, plen <= 24
	byLen  [25]map[uint32][]uint32
	hits   [25]map[uint32][]int
	more   map[uint32][]Entry // slash24 index -> prefixes longer than /24
	asns   map[uint32]ASNInfo
	Source string
}

type Row struct {
	Announced          bool
	LongestPrefix      string
	LongestASN         string
	LongestASNName     string
	LongestASNClass    string
	LongestASNCC       string
	LongestLen         string
	LongestHits        string
	CoveringPrefixes   string
	OriginASNs         string
	OriginASNNames     string
	MOAS               bool
	MoreSpecificThan24 bool
}

func LoadTableTxt(path string) (*Table, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	t := NewTable("bgp.tools/table.txt")
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pfx := fields[0]
		if strings.Contains(pfx, ":") {
			continue
		}
		asn64, err := strconv.ParseUint(strings.TrimPrefix(fields[1], "AS"), 10, 32)
		if err != nil {
			continue
		}
		t.AddPrefix(pfx, uint32(asn64), 0)
	}
	return t, sc.Err()
}

func NewTable(source string) *Table {
	t := &Table{more: make(map[uint32][]Entry), asns: make(map[uint32]ASNInfo), Source: source}
	for i := 0; i <= 24; i++ {
		t.byLen[i] = make(map[uint32][]uint32)
		t.hits[i] = make(map[uint32][]int)
	}
	return t
}

func (t *Table) AddPrefix(pfx string, asn uint32, hits int) {
	if strings.Contains(pfx, ":") {
		return
	}
	r, err := ipv4.ParseCIDR(pfx)
	if err != nil {
		return
	}
	plen := cidrLen(pfx)
	if plen < 0 {
		plen = r.PrefixLenGuess()
	}
	if plen <= 24 {
		t.byLen[plen][r.Start] = appendUnique(t.byLen[plen][r.Start], asn)
		if hits > 0 {
			t.hits[plen][r.Start] = appendHit(t.hits[plen][r.Start], hits)
		}
		return
	}
	idx := r.Start >> 8
	for i := range t.more[idx] {
		if t.more[idx][i].Prefix == pfx {
			t.more[idx][i].ASNs = appendUnique(t.more[idx][i].ASNs, asn)
			if hits > 0 {
				t.more[idx][i].Hits = appendHit(t.more[idx][i].Hits, hits)
			}
			return
		}
	}
	e := Entry{Prefix: pfx, Len: plen, ASNs: []uint32{asn}}
	if hits > 0 {
		e.Hits = []int{hits}
	}
	t.more[idx] = append(t.more[idx], e)
}

type jsonlRow struct {
	CIDR string `json:"CIDR"`
	ASN  uint32 `json:"ASN"`
	Hits int    `json:"Hits"`
}

func (t *Table) LoadJSONL(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec jsonlRow
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if strings.Contains(rec.CIDR, ":") {
			continue
		}
		t.AddPrefix(rec.CIDR, rec.ASN, rec.Hits)
	}
	return sc.Err()
}

func (t *Table) LoadASNs(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return err
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	for {
		rec, err := r.Read()
		if err != nil {
			break
		}
		asnIdx, ok := col["asn"]
		if !ok || asnIdx >= len(rec) {
			continue
		}
		asn64, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(rec[asnIdx]), "AS"), 10, 32)
		if err != nil {
			continue
		}
		info := ASNInfo{}
		if i, ok := col["name"]; ok && i < len(rec) {
			info.Name = textenc.ToUTF8(rec[i])
		}
		if i, ok := col["class"]; ok && i < len(rec) {
			info.Class = textenc.ToUTF8(rec[i])
		}
		if i, ok := col["cc"]; ok && i < len(rec) {
			info.CC = textenc.ToUTF8(rec[i])
		}
		t.asns[uint32(asn64)] = info
	}
	return nil
}

func cidrLen(pfx string) int {
	i := strings.LastIndexByte(pfx, '/')
	if i < 0 || i+1 >= len(pfx) {
		return -1
	}
	n, err := strconv.Atoi(pfx[i+1:])
	if err != nil || n < 0 || n > 32 {
		return -1
	}
	return n
}

func appendHit(in []int, v int) []int {
	for _, x := range in {
		if x == v {
			return in
		}
	}
	return append(in, v)
}

func appendUnique(in []uint32, v uint32) []uint32 {
	for _, x := range in {
		if x == v {
			return in
		}
	}
	return append(in, v)
}

func (t *Table) Lookup(idx uint32) Row {
	start := idx << 8
	var (
		covering []string
		asns     []uint32
		longest  string
		longLen  = -1
		longASN  []uint32
		longHits []int
	)
	for plen := 24; plen >= 0; plen-- {
		var mask uint32
		if plen == 0 {
			mask = 0
		} else {
			mask = ^uint32(0) << (32 - plen)
		}
		net := start & mask
		owners, ok := t.byLen[plen][net]
		if !ok {
			continue
		}
		pfx := ipv4.Format(net) + "/" + strconv.Itoa(plen)
		covering = append(covering, pfx)
		asns = appendUniqueList(asns, owners)
		if plen > longLen {
			longLen = plen
			longest = pfx
			longASN = owners
			longHits = t.hits[plen][net]
		}
	}
	more := t.more[idx]
	row := Row{MoreSpecificThan24: len(more) > 0}
	if len(covering) == 0 && len(more) == 0 {
		return row
	}
	row.Announced = len(covering) > 0 || len(more) > 0
	if longLen >= 0 {
		row.LongestPrefix = longest
		row.LongestLen = strconv.Itoa(longLen)
		row.LongestASN = joinASNs(longASN)
		row.LongestHits = joinInts(longHits)
		row.LongestASNName, row.LongestASNClass, row.LongestASNCC = t.asnFields(longASN)
	} else if len(more) > 0 {
		best := more[0]
		for _, e := range more[1:] {
			if e.Len > best.Len {
				best = e
			}
		}
		row.LongestPrefix = best.Prefix
		row.LongestLen = strconv.Itoa(best.Len)
		row.LongestASN = joinASNs(best.ASNs)
		row.LongestHits = joinInts(best.Hits)
		row.LongestASNName, row.LongestASNClass, row.LongestASNCC = t.asnFields(best.ASNs)
		row.Announced = true
	}
	for _, e := range more {
		covering = append(covering, e.Prefix)
		asns = appendUniqueList(asns, e.ASNs)
	}
	row.CoveringPrefixes = strings.Join(covering, ";")
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
	row.OriginASNs = joinASNs(asns)
	row.OriginASNNames = t.asnNames(asns)
	row.MOAS = len(asns) > 1
	return row
}

func (t *Table) asnFields(asns []uint32) (name, class, cc string) {
	if len(asns) == 0 {
		return "", "", ""
	}
	names, classes, ccs := []string{}, []string{}, []string{}
	cp := append([]uint32(nil), asns...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	for _, a := range cp {
		info := t.asns[a]
		names = append(names, info.Name)
		classes = append(classes, info.Class)
		ccs = append(ccs, info.CC)
	}
	return strings.Join(names, ";"), strings.Join(classes, ";"), strings.Join(ccs, ";")
}

func (t *Table) asnNames(asns []uint32) string {
	name, _, _ := t.asnFields(asns)
	return name
}

func joinInts(vals []int) string {
	if len(vals) == 0 {
		return ""
	}
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, ";")
}

func appendUniqueList(dst, src []uint32) []uint32 {
	for _, v := range src {
		dst = appendUnique(dst, v)
	}
	return dst
}

func joinASNs(asns []uint32) string {
	if len(asns) == 0 {
		return ""
	}
	cp := append([]uint32(nil), asns...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	parts := make([]string, len(cp))
	for i, a := range cp {
		parts[i] = strconv.FormatUint(uint64(a), 10)
	}
	return strings.Join(parts, ";")
}

// PrefixesByASN returns currently announced IPv4 prefixes for the given ASNs.
func PrefixesByASN(path string, wanted map[uint32]string) (map[string][]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := make(map[string][]string)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || strings.Contains(fields[0], ":") {
			continue
		}
		asn64, err := strconv.ParseUint(strings.TrimPrefix(fields[1], "AS"), 10, 32)
		if err != nil {
			continue
		}
		name, ok := wanted[uint32(asn64)]
		if !ok {
			continue
		}
		out[name] = append(out[name], fields[0])
	}
	return out, sc.Err()
}

package inetnum

import (
	"strconv"
	"strings"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
	"github.com/johnny-jyj/geoip-24/internal/rpsl"
)

type Record struct {
	rpsl.Inetnum
	Size uint64
}

type Table struct {
	recs     []Record
	best     []int32
	parent   []int32
	top      []int32
	anyBest  []int32
	chainOff []uint32
	chainLen []uint16
	chainIDs []int32
	built    bool
}

func NewTable() *Table {
	return &Table{}
}

func (t *Table) AddAll(recs []rpsl.Inetnum) {
	for _, rec := range recs {
		t.Add(rec)
	}
}

func (t *Table) Add(rec rpsl.Inetnum) {
	if ipv4.IsWholeIPv4(rec.Range) {
		return
	}
	if rec.Kind == "" {
		rec.Kind = "rpsl"
	}
	rec.RIR = ipv4.NormalizeRIR(rec.RIR)
	t.recs = append(t.recs, Record{Inetnum: rec, Size: rec.Range.Size()})
	t.built = false
}

func (t *Table) RecordCount() int { return len(t.recs) }

func completeness(r Record) int {
	n := 0
	if r.Kind != "csv" {
		n += 8
	}
	if r.Netname != "" {
		n += 4
	}
	if r.GeofeedURL != "" {
		n += 2
	}
	if r.CC != "" {
		n++
	}
	if r.Org != "" || r.Descr != "" {
		n++
	}
	return n
}

func betterRec(a, b Record) bool {
	if a.Size != b.Size {
		return a.Size < b.Size
	}
	return completeness(a) > completeness(b)
}

func coversFull(rec Record, idx uint32) bool {
	return rec.Range.Start <= ipv4.Slash24Start(idx) && rec.Range.End >= ipv4.Slash24End(idx)
}

func (t *Table) Build(rirOf func(uint32) string) {
	n := ipv4.Slash24Count
	t.best = filledNeg(n)
	t.parent = filledNeg(n)
	t.top = filledNeg(n)
	t.anyBest = filledNeg(n)
	counts := make([]uint16, n)
	for id := range t.recs {
		rec := t.recs[id]
		first, last := ipv4.OverlappingSlash24s(rec.Range)
		for idx := first; idx <= last; idx++ {
			if counts[idx] < ^uint16(0) {
				counts[idx]++
			}
		}
	}
	total := 0
	t.chainOff = make([]uint32, n)
	t.chainLen = make([]uint16, n)
	for i := 0; i < n; i++ {
		t.chainOff[i] = uint32(total)
		total += int(counts[i])
	}
	t.chainIDs = make([]int32, total)
	fill := make([]uint16, n)
	for id := range t.recs {
		rec := t.recs[id]
		first, last := ipv4.OverlappingSlash24s(rec.Range)
		for idx := first; idx <= last; idx++ {
			off := t.chainOff[idx] + uint32(fill[idx])
			if fill[idx] < counts[idx] {
				t.chainIDs[off] = int32(id)
				fill[idx]++
			}
		}
	}

	for i := 0; i < n; i++ {
		idx := uint32(i)
		ids := t.idsAt(idx)
		want := ""
		if rirOf != nil {
			want = ipv4.NormalizeRIR(rirOf(idx))
		}
		anyID := pickBest(t.recs, ids, "", idx, false)
		t.anyBest[idx] = anyID

		primary := pickBest(t.recs, ids, want, idx, true)
		if primary < 0 && want == "" {
			primary = anyID
		}
		t.best[idx] = primary
		if primary < 0 {
			t.chainLen[idx] = 0
			continue
		}
		chain := coveringChain(t.recs, ids, t.recs[primary].RIR, idx, t.recs[primary].Kind == "csv")
		if len(chain) == 0 || chain[0] != primary {
			chain = append([]int32{primary}, chain...)
		}
		t.chainLen[idx] = uint16(len(chain))
		copy(t.chainIDs[t.chainOff[idx]:], chain)
		if len(chain) >= 2 {
			t.parent[idx] = chain[1]
			t.top[idx] = chain[len(chain)-1]
		} else if len(chain) == 1 {
			t.top[idx] = chain[0]
		}
	}
	t.compactChains()
	t.built = true
}

func (t *Table) compactChains() {
	n := len(t.chainOff)
	total := 0
	for i := 0; i < n; i++ {
		total += int(t.chainLen[i])
	}
	packed := make([]int32, total)
	off := 0
	for i := 0; i < n; i++ {
		ln := int(t.chainLen[i])
		if ln > 0 {
			copy(packed[off:off+ln], t.chainIDs[t.chainOff[i]:t.chainOff[i]+uint32(ln)])
		}
		t.chainOff[i] = uint32(off)
		off += ln
	}
	t.chainIDs = packed
}

func filledNeg(n int) []int32 {
	out := make([]int32, n)
	for i := 0; i < n; i++ {
		out[i] = -1
	}
	return out
}

func (t *Table) idsAt(idx uint32) []int32 {
	if t.chainOff == nil {
		return nil
	}
	// During fill, chainLen is not yet the filtered chain. Use stored packed ids
	// only after Build finishes. During Build we reconstruct from chainOff and
	// the original packed fill length stored temporarily in chainLen?
	// We overwrite chainLen later. Keep original counts in a local?
	// After packing, original count is nextOff-off except last.
	start := t.chainOff[idx]
	var end uint32
	if int(idx)+1 < len(t.chainOff) {
		end = t.chainOff[idx+1]
	} else {
		end = uint32(len(t.chainIDs))
	}
	return t.chainIDs[start:end]
}

func pickBest(recs []Record, ids []int32, wantRIR string, idx uint32, preferRPSL bool) int32 {
	bestFull, bestPartial := int32(-1), int32(-1)
	hasRPSLFull := false
	if preferRPSL && wantRIR != "" {
		for _, id := range ids {
			rec := recs[id]
			if rec.RIR == wantRIR && rec.Kind != "csv" && coversFull(rec, idx) {
				hasRPSLFull = true
				break
			}
		}
	}
	for _, id := range ids {
		rec := recs[id]
		if wantRIR != "" && rec.RIR != wantRIR {
			continue
		}
		if preferRPSL && hasRPSLFull && rec.Kind == "csv" {
			continue
		}
		if coversFull(rec, idx) {
			if bestFull < 0 || betterRec(rec, recs[bestFull]) {
				bestFull = id
			}
			continue
		}
		if bestPartial < 0 || betterRec(rec, recs[bestPartial]) {
			bestPartial = id
		}
	}
	if bestFull >= 0 {
		return bestFull
	}
	return bestPartial
}

func coveringChain(recs []Record, ids []int32, rir string, idx uint32, csvOnly bool) []int32 {
	var chain []int32
	for _, id := range ids {
		rec := recs[id]
		if rir != "" && rec.RIR != rir {
			continue
		}
		if !csvOnly && rec.Kind == "csv" {
			continue
		}
		if csvOnly && rec.Kind != "csv" {
			continue
		}
		if !coversFull(rec, idx) {
			continue
		}
		chain = append(chain, id)
	}
	for i := 1; i < len(chain); i++ {
		j := i
		for j > 0 && recs[chain[j]].Size < recs[chain[j-1]].Size {
			chain[j], chain[j-1] = chain[j-1], chain[j]
			j--
		}
	}
	// unique by size+range, keep most complete
	out := chain[:0]
	for _, id := range chain {
		if len(out) > 0 && recs[out[len(out)-1]].Size == recs[id].Size && recs[out[len(out)-1]].Range == recs[id].Range {
			if completeness(recs[id]) > completeness(recs[out[len(out)-1]]) {
				out[len(out)-1] = id
			}
			continue
		}
		out = append(out, id)
	}
	return out
}

func (t *Table) ensureBuilt() {
	if !t.built {
		t.Build(nil)
	}
}

func (t *Table) recAt(ids []int32, idx uint32) *Record {
	if ids == nil {
		return nil
	}
	id := ids[idx]
	if id < 0 {
		return nil
	}
	return &t.recs[id]
}

func (t *Table) Best(idx uint32) *Record {
	t.ensureBuilt()
	return t.recAt(t.best, idx)
}

func (t *Table) Parent(idx uint32) *Record {
	t.ensureBuilt()
	return t.recAt(t.parent, idx)
}

func (t *Table) Top(idx uint32) *Record {
	t.ensureBuilt()
	return t.recAt(t.top, idx)
}

func (t *Table) AnyBest(idx uint32) *Record {
	t.ensureBuilt()
	return t.recAt(t.anyBest, idx)
}

func (t *Table) Chain(idx uint32) []*Record {
	t.ensureBuilt()
	n := int(t.chainLen[idx])
	if n == 0 {
		return nil
	}
	start := t.chainOff[idx]
	out := make([]*Record, 0, n)
	for i := 0; i < n; i++ {
		id := t.chainIDs[start+uint32(i)]
		out = append(out, &t.recs[id])
	}
	return out
}

func (t *Table) ChainString(idx uint32) string {
	chain := t.Chain(idx)
	if len(chain) == 0 {
		return ""
	}
	parts := make([]string, len(chain))
	for i, rec := range chain {
		parts[i] = RangeString(rec) + "|" + rec.CC + "|" + rec.Netname + "|" + rec.RIR
	}
	return strings.Join(parts, ";")
}

func RangeString(rec *Record) string {
	if rec == nil {
		return ""
	}
	return ipv4.Format(rec.Range.Start) + " - " + ipv4.Format(rec.Range.End)
}

func PrefixLen(rec *Record) string {
	if rec == nil {
		return ""
	}
	if plen := rec.Range.PrefixLenGuess(); plen > 0 {
		return strconv.Itoa(plen)
	}
	return ""
}

func CollectGeofeedURLs(t *Table) []string {
	seen := make(map[string]struct{})
	var out []string
	for i := range t.recs {
		u := t.recs[i].GeofeedURL
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}

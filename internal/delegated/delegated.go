package delegated

import (
	"bufio"
	"os"
	"strconv"
	"strings"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
)

type Record struct {
	RIR    string
	CC     string
	Start  uint32
	Value  uint32
	Status string
	Date   string
}

type Table struct {
	rir     []uint8
	cc      []uint16
	status  []uint16
	start   []uint32
	value   []uint32
	date    []uint16
	covers  []bool
	alloc   []bool
	size    []uint64
	rank    []uint8
	rirName []string
	dict    []string
	dictIdx map[string]uint16
}

func NewTable() *Table {
	n := ipv4.Slash24Count
	return &Table{
		rir:     make([]uint8, n),
		cc:      make([]uint16, n),
		status:  make([]uint16, n),
		start:   make([]uint32, n),
		value:   make([]uint32, n),
		date:    make([]uint16, n),
		covers:  make([]bool, n),
		alloc:   make([]bool, n),
		size:    make([]uint64, n),
		rank:    make([]uint8, n),
		dict:    []string{""},
		dictIdx: map[string]uint16{"": 0},
	}
}

func (t *Table) intern(s string) uint16 {
	if id, ok := t.dictIdx[s]; ok {
		return id
	}
	id := uint16(len(t.dict))
	t.dict = append(t.dict, s)
	t.dictIdx[s] = id
	return id
}

func (t *Table) dictAt(id uint16) string {
	if int(id) >= len(t.dict) {
		return ""
	}
	return t.dict[id]
}

func rirID(t *Table, name string) uint8 {
	name = ipv4.NormalizeRIR(name)
	for i, n := range t.rirName {
		if n == name {
			return uint8(i + 1)
		}
	}
	t.rirName = append(t.rirName, name)
	return uint8(len(t.rirName))
}

func (t *Table) RIR(idx uint32) string {
	id := t.rir[idx]
	if id == 0 {
		return ""
	}
	return t.rirName[id-1]
}

func (t *Table) CC(idx uint32) string     { return t.dictAt(t.cc[idx]) }
func (t *Table) Status(idx uint32) string { return t.dictAt(t.status[idx]) }
func (t *Table) Date(idx uint32) string   { return t.dictAt(t.date[idx]) }
func (t *Table) Start(idx uint32) string {
	if t.start[idx] == 0 && t.value[idx] == 0 && t.rir[idx] == 0 {
		return ""
	}
	return ipv4.Format(t.start[idx])
}
func (t *Table) Value(idx uint32) string {
	if t.value[idx] == 0 {
		return ""
	}
	return strconv.FormatUint(uint64(t.value[idx]), 10)
}
func (t *Table) CoversFull(idx uint32) bool { return t.covers[idx] }
func (t *Table) Allocated(idx uint32) bool  { return t.alloc[idx] }

func LoadFile(path, fallbackRIR string, table *Table) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 7 {
			continue
		}
		if parts[2] != "ipv4" {
			continue
		}
		start, ok := ipv4.ParseIPv4(parts[3])
		if !ok {
			continue
		}
		value64, err := strconv.ParseUint(parts[4], 10, 32)
		if err != nil || value64 == 0 {
			continue
		}
		value := uint32(value64)
		end := start + value - 1
		if end < start {
			end = ^uint32(0)
		}
		rec := Record{
			RIR:    parts[0],
			CC:     ipv4.NormalizeCC(parts[1]),
			Start:  start,
			Value:  value,
			Status: strings.ToLower(parts[6]),
			Date:   parts[5],
		}
		if rec.RIR == "" || rec.RIR == "*" {
			rec.RIR = fallbackRIR
		}
		table.apply(rec, start, end)
		n++
	}
	return n, sc.Err()
}

func allocatedStatus(status string) bool {
	return status == "allocated" || status == "assigned"
}

func statusRank(status string) uint8 {
	if allocatedStatus(status) {
		return 2
	}
	if status == "reserved" {
		return 1
	}
	return 0
}

func (t *Table) apply(rec Record, start, end uint32) {
	rg := ipv4.Range{Start: start, End: end}
	size := rg.Size()
	first, last := ipv4.OverlappingSlash24s(rg)
	id := rirID(t, rec.RIR)
	alloc := allocatedStatus(rec.Status)
	rank := statusRank(rec.Status)
	for idx := first; idx <= last; idx++ {
		s := ipv4.Slash24Start(idx)
		e := ipv4.Slash24End(idx)
		covers := rg.Start <= s && rg.End >= e
		if alloc && covers {
			t.alloc[idx] = true
		}
		better := false
		if t.rir[idx] == 0 {
			better = true
		} else if rank > t.rank[idx] {
			better = true
		} else if rank == t.rank[idx] && size < t.size[idx] {
			better = true
		} else if rank == t.rank[idx] && size == t.size[idx] && covers && !t.covers[idx] {
			better = true
		}
		if !better {
			continue
		}
		t.rir[idx] = id
		t.cc[idx] = t.intern(rec.CC)
		t.status[idx] = t.intern(rec.Status)
		t.start[idx] = rec.Start
		t.value[idx] = rec.Value
		t.date[idx] = t.intern(rec.Date)
		t.covers[idx] = covers
		t.size[idx] = size
		t.rank[idx] = rank
	}
}

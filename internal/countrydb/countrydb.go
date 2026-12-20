package countrydb

import (
	"archive/zip"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
)

const (
	StatusUniform       = "uniform"
	StatusMixed         = "mixed"
	StatusIncomplete    = "incomplete"
	StatusUnknown       = "unknown"
	StatusSourceMissing = "source_missing"
)

const (
	statusUnknownCode uint8 = iota
	statusUniformCode
	statusMixedCode
	statusIncompleteCode
	statusSourceMissingCode
)

type Table struct {
	Missing      bool
	cc           []string
	status       []string
	countries    []string
	ccIdx        []uint16
	countriesIdx []uint16
	statusCode   []uint8
	dict         []string
	dictIdx      map[string]uint16
	seen         []bool
	full         []bool
	mixed        []bool
	bits         map[uint32]*[4]uint64
	set          map[uint32]map[string]struct{}
	intern       map[string]string
}

func (t *Table) internCC(cc string) string {
	if cc == "" {
		return ""
	}
	if t.intern == nil {
		t.intern = make(map[string]string)
	}
	if v, ok := t.intern[cc]; ok {
		return v
	}
	t.intern[cc] = cc
	return cc
}

func New(missing bool) *Table {
	if missing {
		return &Table{Missing: true}
	}
	n := ipv4.Slash24Count
	return &Table{
		cc:        make([]string, n),
		status:    make([]string, n),
		countries: make([]string, n),
		seen:      make([]bool, n),
		full:      make([]bool, n),
		mixed:     make([]bool, n),
		bits:      make(map[uint32]*[4]uint64),
		set:       make(map[uint32]map[string]struct{}),
	}
}

func (t *Table) AddRange(r ipv4.Range, cc string) {
	if t.Missing {
		return
	}
	cc = t.internCC(ipv4.NormalizeCC(cc))
	first, last := ipv4.OverlappingSlash24s(r)
	for idx := first; idx <= last; idx++ {
		t.seen[idx] = true
		start := ipv4.Slash24Start(idx)
		end := ipv4.Slash24End(idx)
		covers := r.Start <= start && r.End >= end
		if cc != "" {
			m := t.set[idx]
			if m == nil {
				m = make(map[string]struct{})
				t.set[idx] = m
			}
			m[cc] = struct{}{}
			if t.cc[idx] == "" {
				t.cc[idx] = cc
			} else if t.cc[idx] != cc {
				t.mixed[idx] = true
			}
		}
		if covers {
			t.full[idx] = true
			delete(t.bits, idx)
			continue
		}
		if t.full[idx] {
			continue
		}
		b := t.bits[idx]
		if b == nil {
			b = &[4]uint64{}
			t.bits[idx] = b
		}
		ovStart := r.Start
		if ovStart < start {
			ovStart = start
		}
		ovEnd := r.End
		if ovEnd > end {
			ovEnd = end
		}
		for ip := ovStart; ip <= ovEnd; ip++ {
			off := ip - start
			b[off/64] |= 1 << (off % 64)
			if ip == ^uint32(0) {
				break
			}
		}
		if b[0] == ^uint64(0) && b[1] == ^uint64(0) && b[2] == ^uint64(0) && b[3] == ^uint64(0) {
			t.full[idx] = true
			delete(t.bits, idx)
		}
	}
}

func (t *Table) dictID(s string) uint16 {
	if s == "" {
		return 0
	}
	if t.dictIdx == nil {
		t.dictIdx = map[string]uint16{"": 0}
		t.dict = []string{""}
	}
	if id, ok := t.dictIdx[s]; ok {
		return id
	}
	id := uint16(len(t.dict))
	t.dict = append(t.dict, s)
	t.dictIdx[s] = id
	return id
}

func statusToCode(s string) uint8 {
	switch s {
	case StatusUniform:
		return statusUniformCode
	case StatusMixed:
		return statusMixedCode
	case StatusIncomplete:
		return statusIncompleteCode
	case StatusSourceMissing:
		return statusSourceMissingCode
	default:
		return statusUnknownCode
	}
}

func codeToStatus(c uint8) string {
	switch c {
	case statusUniformCode:
		return StatusUniform
	case statusMixedCode:
		return StatusMixed
	case statusIncompleteCode:
		return StatusIncomplete
	case statusSourceMissingCode:
		return StatusSourceMissing
	default:
		return StatusUnknown
	}
}

func (t *Table) Compact() {
	t.seen = nil
	t.full = nil
	t.mixed = nil
	t.bits = nil
	t.set = nil
	t.intern = nil
	if t.Missing || t.statusCode != nil || t.status == nil {
		return
	}
	n := ipv4.Slash24Count
	t.ccIdx = make([]uint16, n)
	t.countriesIdx = make([]uint16, n)
	t.statusCode = make([]uint8, n)
	t.dictIdx = map[string]uint16{"": 0}
	t.dict = []string{""}
	for i := 0; i < n; i++ {
		t.ccIdx[i] = t.dictID(t.cc[i])
		t.countriesIdx[i] = t.dictID(t.countries[i])
		t.statusCode[i] = statusToCode(t.status[i])
	}
	t.cc = nil
	t.status = nil
	t.countries = nil
	t.dictIdx = nil
}

func (t *Table) Finalize() {
	if t.Missing {
		t.Compact()
		return
	}
	for i := 0; i < ipv4.Slash24Count; i++ {
		idx := uint32(i)
		if !t.seen[idx] {
			t.status[idx] = StatusUnknown
			t.cc[idx] = ""
			continue
		}
		countries := keys(t.set[idx])
		t.countries[idx] = t.internCC(strings.Join(countries, ";"))
		switch {
		case t.mixed[idx] || len(countries) > 1:
			t.status[idx] = StatusMixed
			t.cc[idx] = ""
		case !t.full[idx]:
			t.status[idx] = StatusIncomplete
		case len(countries) == 0:
			t.status[idx] = StatusUnknown
			t.cc[idx] = ""
		default:
			t.status[idx] = StatusUniform
			t.cc[idx] = countries[0]
		}
	}
	t.Compact()
}

func keys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		j := i
		for j > 0 && out[j] < out[j-1] {
			out[j], out[j-1] = out[j-1], out[j]
			j--
		}
	}
	return out
}

func (t *Table) CC(idx uint32) string {
	if t.Missing {
		return ""
	}
	if t.ccIdx != nil {
		return t.dict[t.ccIdx[idx]]
	}
	if t.cc == nil {
		return ""
	}
	return t.cc[idx]
}
func (t *Table) Status(idx uint32) string {
	if t.Missing {
		return StatusSourceMissing
	}
	if t.statusCode != nil {
		return codeToStatus(t.statusCode[idx])
	}
	if t.status == nil {
		return StatusUnknown
	}
	return t.status[idx]
}
func (t *Table) Countries(idx uint32) string {
	if t.Missing {
		return ""
	}
	if t.countriesIdx != nil {
		return t.dict[t.countriesIdx[idx]]
	}
	if t.countries == nil {
		return ""
	}
	return t.countries[idx]
}

func (t *Table) CountStatus() map[string]int {
	out := map[string]int{
		StatusUniform: 0, StatusMixed: 0, StatusIncomplete: 0, StatusUnknown: 0, StatusSourceMissing: 0,
	}
	if t.Missing {
		out[StatusSourceMissing] = ipv4.Slash24Count
		return out
	}
	for i := 0; i < ipv4.Slash24Count; i++ {
		out[t.Status(uint32(i))]++
	}
	return out
}

func LoadIP2Location(path string, t *Table) error {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer zr.Close()
	var rc io.ReadCloser
	for _, f := range zr.File {
		if strings.HasSuffix(strings.ToUpper(f.Name), ".CSV") {
			rc, err = f.Open()
			if err != nil {
				return err
			}
			break
		}
	}
	if rc == nil {
		return fmt.Errorf("no csv in %s", path)
	}
	defer rc.Close()
	cr := csv.NewReader(rc)
	cr.FieldsPerRecord = -1
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if len(rec) < 3 {
			continue
		}
		start, err1 := strconv.ParseUint(strings.Trim(rec[0], `"`), 10, 32)
		end, err2 := strconv.ParseUint(strings.Trim(rec[1], `"`), 10, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		t.AddRange(ipv4.Range{Start: uint32(start), End: uint32(end)}, rec[2])
	}
	return nil
}

func LoadDBIP(path string, t *Table) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	cr := csv.NewReader(gz)
	cr.FieldsPerRecord = -1
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if len(rec) < 3 {
			continue
		}
		if strings.Contains(rec[0], ":") {
			continue
		}
		start, ok1 := ipv4.ParseIPv4(rec[0])
		end, ok2 := ipv4.ParseIPv4(rec[1])
		if !ok1 || !ok2 {
			continue
		}
		t.AddRange(ipv4.Range{Start: start, End: end}, rec[2])
	}
	return nil
}

func LoadIPInfoLite(path string, t *Table) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	}
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil {
		return err
	}
	idxNet, idxCC, idxStart, idxEnd := -1, -1, -1, -1
	for i, h := range header {
		switch strings.ToLower(strings.TrimSpace(h)) {
		case "network", "prefix", "cidr":
			idxNet = i
		case "country_code", "country", "cc":
			if idxCC < 0 || strings.EqualFold(h, "country_code") {
				idxCC = i
			}
		case "start_ip", "start":
			idxStart = i
		case "end_ip", "end":
			idxEnd = i
		}
	}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		cc := ""
		if idxCC >= 0 && idxCC < len(rec) {
			cc = rec[idxCC]
		}
		if idxNet >= 0 && idxNet < len(rec) {
			rg, err := ipv4.ParseCIDR(rec[idxNet])
			if err != nil {
				rg, err = ipv4.ParseRange(rec[idxNet])
			}
			if err == nil {
				t.AddRange(rg, cc)
			}
			continue
		}
		if idxStart >= 0 && idxEnd >= 0 && idxStart < len(rec) && idxEnd < len(rec) {
			start, ok1 := ipv4.ParseIPv4(rec[idxStart])
			end, ok2 := ipv4.ParseIPv4(rec[idxEnd])
			if ok1 && ok2 {
				t.AddRange(ipv4.Range{Start: start, End: end}, cc)
			}
		}
	}
	return nil
}

func LoadGeoLite2(zipPath string, t *Table) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	var blocks, locations *zip.File
	for _, f := range zr.File {
		base := filepath.Base(f.Name)
		if base == "GeoLite2-Country-Blocks-IPv4.csv" {
			blocks = f
		}
		if base == "GeoLite2-Country-Locations-en.csv" {
			locations = f
		}
	}
	if blocks == nil || locations == nil {
		return fmt.Errorf("geolite2 csv files missing")
	}
	locMap, err := readGeoLiteLocations(locations)
	if err != nil {
		return err
	}
	rc, err := blocks.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	cr := csv.NewReader(rc)
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil {
		return err
	}
	col := map[string]int{}
	for i, h := range header {
		col[h] = i
	}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		neti, ok := col["network"]
		if !ok || neti >= len(rec) {
			continue
		}
		if strings.Contains(rec[neti], ":") {
			continue
		}
		rg, err := ipv4.ParseCIDR(rec[neti])
		if err != nil {
			continue
		}
		gid := ""
		if i, ok := col["geoname_id"]; ok && i < len(rec) {
			gid = rec[i]
		}
		if gid == "" {
			if i, ok := col["registered_country_geoname_id"]; ok && i < len(rec) {
				gid = rec[i]
			}
		}
		t.AddRange(rg, locMap[gid])
	}
	return nil
}

func readGeoLiteLocations(f *zip.File) (map[string]string, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	cr := csv.NewReader(rc)
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil {
		return nil, err
	}
	idIdx, ccIdx := -1, -1
	for i, h := range header {
		if h == "geoname_id" {
			idIdx = i
		}
		if h == "country_iso_code" {
			ccIdx = i
		}
	}
	out := make(map[string]string)
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if idIdx < 0 || ccIdx < 0 || idIdx >= len(rec) || ccIdx >= len(rec) {
			continue
		}
		out[rec[idIdx]] = rec[ccIdx]
	}
	return out, nil
}

type googleJSON struct {
	Prefixes []struct {
		IPv4Prefix string `json:"ipv4Prefix"`
	} `json:"prefixes"`
}

func LoadGoogleJSON(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc googleJSON
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	var out []string
	for _, p := range doc.Prefixes {
		if p.IPv4Prefix != "" {
			out = append(out, p.IPv4Prefix)
		}
	}
	return out, nil
}

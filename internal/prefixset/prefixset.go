package prefixset

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
)

const (
	CoverNone    = "none"
	CoverPartial = "partial"
	CoverFull    = "full"
)

// Set tracks IPv4 coverage at /24 granularity, including prefixes longer than /24.
type Set struct {
	full    []bool
	partial map[uint32]*[4]uint64
	sources map[uint32]map[string]struct{}
}

func New() *Set {
	return &Set{
		full:    make([]bool, ipv4.Slash24Count),
		partial: make(map[uint32]*[4]uint64),
		sources: make(map[uint32]map[string]struct{}),
	}
}

func (s *Set) AddCIDR(cidr, source string) error {
	r, err := ipv4.ParseCIDR(cidr)
	if err != nil {
		// Accept raw ranges too.
		r, err = ipv4.ParseRange(cidr)
		if err != nil {
			return err
		}
	}
	s.AddRange(r, source)
	return nil
}

func (s *Set) AddRange(r ipv4.Range, source string) {
	first, last := ipv4.OverlappingSlash24s(r)
	for idx := first; idx <= last; idx++ {
		s.addSource(idx, source)
		start := ipv4.Slash24Start(idx)
		end := ipv4.Slash24End(idx)
		if r.Start <= start && r.End >= end {
			s.full[idx] = true
			delete(s.partial, idx)
			continue
		}
		if s.full[idx] {
			continue
		}
		bits := s.partial[idx]
		if bits == nil {
			bits = &[4]uint64{}
			s.partial[idx] = bits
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
			bits[off/64] |= 1 << (off % 64)
			if ip == ^uint32(0) {
				break
			}
		}
		if bits[0] == ^uint64(0) && bits[1] == ^uint64(0) && bits[2] == ^uint64(0) && bits[3] == ^uint64(0) {
			s.full[idx] = true
			delete(s.partial, idx)
		}
	}
}

func (s *Set) addSource(idx uint32, source string) {
	if source == "" {
		return
	}
	m := s.sources[idx]
	if m == nil {
		m = make(map[string]struct{})
		s.sources[idx] = m
	}
	m[source] = struct{}{}
}

func (s *Set) Cover(idx uint32) string {
	if s.full[idx] {
		return CoverFull
	}
	if _, ok := s.partial[idx]; ok {
		return CoverPartial
	}
	return CoverNone
}

func (s *Set) Sources(idx uint32) []string {
	m := s.sources[idx]
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	// insertion sort for tiny slices
	for i := 1; i < len(out); i++ {
		j := i
		for j > 0 && out[j] < out[j-1] {
			out[j], out[j-1] = out[j-1], out[j]
			j--
		}
	}
	return out
}

func (s *Set) Merge(other *Set) {
	for i := 0; i < ipv4.Slash24Count; i++ {
		idx := uint32(i)
		if other.full[idx] {
			s.full[idx] = true
			delete(s.partial, idx)
		} else if bits, ok := other.partial[idx]; ok && !s.full[idx] {
			dst := s.partial[idx]
			if dst == nil {
				cp := *bits
				s.partial[idx] = &cp
			} else {
				dst[0] |= bits[0]
				dst[1] |= bits[1]
				dst[2] |= bits[2]
				dst[3] |= bits[3]
				if dst[0] == ^uint64(0) && dst[1] == ^uint64(0) && dst[2] == ^uint64(0) && dst[3] == ^uint64(0) {
					s.full[idx] = true
					delete(s.partial, idx)
				}
			}
		}
		for src := range other.sources[idx] {
			s.addSource(idx, src)
		}
	}
}

func LoadPrefixFile(path, source string, set *Set) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return LoadPrefixReader(f, source, set)
}

func LoadPrefixReader(r io.Reader, source string, set *Set) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// geofeed-like: prefix,cc,...
		if i := strings.IndexByte(line, ','); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		tok := fields[0]
		if strings.Contains(tok, ":") {
			continue
		}
		if err := set.AddCIDR(tok, source); err != nil {
			continue
		}
		n++
	}
	return n, sc.Err()
}

func LoadPrefixTree(root, sourcePrefix string, set *Set) (int, error) {
	total := 0
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		name := info.Name()
		if !strings.HasSuffix(name, ".txt") && !strings.HasSuffix(name, ".csv") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		src := sourcePrefix + filepath.ToSlash(rel)
		n, err := LoadPrefixFile(path, src, set)
		total += n
		return err
	})
	return total, err
}

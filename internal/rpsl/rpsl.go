package rpsl

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
	"github.com/johnny-jyj/geoip-24/internal/textenc"
)

var urlRE = regexp.MustCompile(`https?://[^\s,;]+`)

type Inetnum struct {
	Range      ipv4.Range
	CC         string
	Netname    string
	Status     string
	Org        string
	Descr      string
	GeofeedURL string
	RIR        string
	Kind       string
}

type ParseStats struct {
	Objects        int
	Inetnums       int
	SkippedNoRange int
	BadRange       int
	WholeIPv4      int
	Failures       []string
}

func (s ParseStats) Summary() string {
	return fmt.Sprintf("objects=%d inetnums=%d skipped_no_range=%d bad_range=%d whole_ipv4=%d failures=%d",
		s.Objects, s.Inetnums, s.SkippedNoRange, s.BadRange, s.WholeIPv4, len(s.Failures))
}

func ParseInetnums(r io.Reader, defaultRIR string) ([]Inetnum, error) {
	recs, _, err := ParseInetnumsStats(r, defaultRIR)
	return recs, err
}

func ParseInetnumsStats(r io.Reader, defaultRIR string) ([]Inetnum, ParseStats, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var (
		out     []Inetnum
		cur     map[string][]string
		lastKey string
		stats   ParseStats
	)
	flush := func() {
		if cur == nil {
			return
		}
		defer func() { cur = nil; lastKey = "" }()
		stats.Objects++
		raw := first(cur, "inetnum")
		if raw == "" {
			stats.SkippedNoRange++
			return
		}
		rg, err := ipv4.ParseRange(raw)
		if err != nil {
			stats.BadRange++
			if len(stats.Failures) < 50 {
				stats.Failures = append(stats.Failures, fmt.Sprintf("%s: %v", raw, err))
			}
			return
		}
		if ipv4.IsWholeIPv4(rg) {
			stats.WholeIPv4++
			return
		}
		item := Inetnum{
			Range:   rg,
			CC:      ipv4.NormalizeCC(first(cur, "country")),
			Netname: first(cur, "netname"),
			Status:  first(cur, "status"),
			Org:     first(cur, "org"),
			Descr:   strings.Join(trimAll(cur["descr"]), " | "),
			RIR:     ipv4.NormalizeRIR(defaultRIR),
			Kind:    "rpsl",
		}
		if src := first(cur, "source"); src != "" {
			item.RIR = ipv4.NormalizeRIR(src)
		}
		item.GeofeedURL = extractGeofeed(cur)
		out = append(out, item)
		stats.Inetnums++
	}
	for sc.Scan() {
		line := textenc.ToUTF8(sc.Text())
		if strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "+")) && lastKey != "" && cur != nil {
			vals := cur[lastKey]
			if len(vals) > 0 {
				vals[len(vals)-1] += " " + strings.TrimSpace(strings.TrimPrefix(line, "+"))
				cur[lastKey] = vals
			}
			continue
		}
		key, val, ok := splitAttr(line)
		if !ok {
			continue
		}
		if cur == nil {
			cur = make(map[string][]string)
		}
		cur[key] = append(cur[key], val)
		lastKey = key
	}
	flush()
	return out, stats, sc.Err()
}

func splitAttr(line string) (string, string, bool) {
	i := strings.IndexByte(line, ':')
	if i <= 0 {
		return "", "", false
	}
	return strings.ToLower(strings.TrimSpace(line[:i])), strings.TrimSpace(line[i+1:]), true
}

func first(m map[string][]string, key string) string {
	vals := m[key]
	if len(vals) == 0 {
		return ""
	}
	return strings.TrimSpace(vals[0])
}

func trimAll(vals []string) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func extractGeofeed(m map[string][]string) string {
	for _, v := range m["geofeed"] {
		if u := firstURL(v); u != "" {
			return u
		}
	}
	for _, key := range []string{"remarks", "comment", "descr"} {
		for _, v := range m[key] {
			lv := strings.ToLower(v)
			if strings.Contains(lv, "geofeed") {
				if u := firstURL(v); u != "" {
					return u
				}
			}
		}
	}
	return ""
}

func firstURL(s string) string {
	m := urlRE.FindString(s)
	return strings.TrimRight(m, ".)]>\"'")
}

package lacnic

import (
	"bufio"
	"os"
	"strconv"
	"strings"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
	"github.com/johnny-jyj/geoip-24/internal/rpsl"
	"github.com/johnny-jyj/geoip-24/internal/textenc"
)

// LoadCSV reads LACNIC's public assignment CSV, including reallocations.
// Format: registry|cc|type|start|value|date|status|opaque|city|changed
func LoadCSV(path string) ([]rpsl.Inetnum, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []rpsl.Inetnum
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(textenc.ToUTF8(sc.Text()))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 7 || parts[2] != "ipv4" {
			continue
		}
		start, ok := ipv4.ParseIPv4(parts[3])
		if !ok {
			continue
		}
		value, err := strconv.ParseUint(parts[4], 10, 32)
		if err != nil || value == 0 {
			continue
		}
		end := start + uint32(value) - 1
		status := strings.ToLower(parts[6])
		if status == "available" || status == "reserved" {
			continue
		}
		out = append(out, rpsl.Inetnum{
			Range:  ipv4.Range{Start: start, End: end},
			CC:     ipv4.NormalizeCC(parts[1]),
			Status: status,
			RIR:    "lacnic",
			Kind:   "csv",
		})
	}
	return out, sc.Err()
}

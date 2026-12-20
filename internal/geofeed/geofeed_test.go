package geofeed

import (
	"strings"
	"testing"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
)

func TestFeedScanFillsWithoutInetnumURL(t *testing.T) {
	hits, err := ParseFeed(strings.NewReader("# comment\n203.0.113.0/24,CC,CC,City,0\n"), "https://example.invalid/geofeed.csv")
	if err != nil {
		t.Fatal(err)
	}
	st := NewStore()
	st.Ingest(map[string]*Feed{
		"https://example.invalid/geofeed.csv": {URL: "https://example.invalid/geofeed.csv", OK: true, Entries: hits},
	})
	ip, _ := ipv4.ParseIPv4("203.0.113.0")
	res := st.Lookup(ipv4.Slash24Index(ip), "", "")
	if res.CC != "CC" || res.URLFrom != "feed_scan" || res.Status != "covered" {
		t.Fatalf("%+v", res)
	}
}

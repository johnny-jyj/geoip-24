package rpsl

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseInetnumAndGeofeed(t *testing.T) {
	dump := `
inetnum:        192.0.2.0 - 192.0.2.127
netname:        CHILD-NET
country:        BB
status:         ASSIGNED PA
geofeed:        https://example.invalid/child.csv
source:         RIPE

inetnum:        192.0.2.0 - 192.0.2.255
netname:        PARENT-NET
country:        AA
status:         ALLOCATED PA
remarks:        Geofeed https://example.invalid/parent.csv
source:         RIPE
`
	recs, err := ParseInetnums(strings.NewReader(dump), "ripe")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("got %d", len(recs))
	}
	if recs[0].CC != "BB" || recs[0].GeofeedURL == "" {
		t.Fatalf("%+v", recs[0])
	}
	if recs[1].Netname != "PARENT-NET" || recs[1].GeofeedURL == "" {
		t.Fatalf("%+v", recs[1])
	}
}

func TestSkipWholeIPv4Placeholder(t *testing.T) {
	dump := `
inetnum:        0.0.0.0 - 255.255.255.255
netname:        IANA-BLK
country:        EU
source:         AFRINIC
`
	recs, err := ParseInetnums(strings.NewReader(dump), "afrinic")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 0 {
		t.Fatalf("placeholder should be skipped, got %d", len(recs))
	}
}

func TestParseLatin1Descr(t *testing.T) {
	dump := "inetnum:        192.0.2.0 - 192.0.2.255\n" +
		"netname:        LATIN1-NET\n" +
		"descr:          Wienerbergstra\xdfe 11\n" +
		"country:        AT\n" +
		"source:         RIPE\n"
	recs, err := ParseInetnums(strings.NewReader(dump), "ripe")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d", len(recs))
	}
	if !utf8.ValidString(recs[0].Descr) {
		t.Fatalf("descr not utf-8: %q", recs[0].Descr)
	}
	if recs[0].Descr != "Wienerbergstraße 11" {
		t.Fatalf("descr %q", recs[0].Descr)
	}
}

func TestBadRangeRecorded(t *testing.T) {
	dump := `
inetnum:        not-an-ip
netname:        BAD
source:         RIPE
`
	recs, stats, err := ParseInetnumsStats(strings.NewReader(dump), "ripe")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 0 {
		t.Fatalf("got %d", len(recs))
	}
	if stats.BadRange != 1 || len(stats.Failures) == 0 {
		t.Fatalf("%+v", stats)
	}
}

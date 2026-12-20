package arin

import (
	"archive/zip"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
	"github.com/johnny-jyj/geoip-24/internal/rpsl"
)

type netXML struct {
	XMLName xml.Name `xml:"net"`
	Name    string   `xml:"name"`
	Handle  string   `xml:"handle"`
	Org     string   `xml:"orgHandle"`
	Comment []string `xml:"comment>line"`
	Blocks  []struct {
		Start string `xml:"startAddress"`
		End   string `xml:"endAddress"`
		Type  string `xml:"type"`
		Desc  string `xml:"description"`
	} `xml:"netBlocks>netBlock"`
	Start string `xml:"startAddress"`
	End   string `xml:"endAddress"`
}

func LoadBulkWhois(path string) ([]rpsl.Inetnum, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return loadXMLFile(path)
	}
	defer zr.Close()
	for _, f := range zr.File {
		name := strings.ToLower(f.Name)
		if strings.HasSuffix(name, ".xml") {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			recs, err := parseXML(rc)
			rc.Close()
			return recs, err
		}
	}
	return nil, fmt.Errorf("no xml in ARIN bulk whois zip")
}

func loadXMLFile(path string) ([]rpsl.Inetnum, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseXML(f)
}

func parseXML(r io.Reader) ([]rpsl.Inetnum, error) {
	dec := xml.NewDecoder(r)
	var out []rpsl.Inetnum
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "net" {
			continue
		}
		var n netXML
		if err := dec.DecodeElement(&n, &se); err != nil {
			return out, err
		}
		blocks := n.Blocks
		if len(blocks) == 0 && n.Start != "" && n.End != "" {
			blocks = append(blocks, struct {
				Start string `xml:"startAddress"`
				End   string `xml:"endAddress"`
				Type  string `xml:"type"`
				Desc  string `xml:"description"`
			}{Start: n.Start, End: n.End})
		}
		descr := strings.Join(n.Comment, " | ")
		for _, b := range blocks {
			start, ok1 := ipv4.ParseIPv4(b.Start)
			end, ok2 := ipv4.ParseIPv4(b.End)
			if !ok1 || !ok2 || end < start {
				continue
			}
			rg := ipv4.Range{Start: start, End: end}
			if ipv4.IsWholeIPv4(rg) {
				continue
			}
			status := b.Type
			if status == "" {
				status = b.Desc
			}
			out = append(out, rpsl.Inetnum{
				Range:   rg,
				Netname: n.Name,
				Status:  status,
				Org:     n.Org,
				Descr:   descr,
				RIR:     "arin",
				Kind:    "bulkwhois",
			})
		}
	}
	return out, nil
}

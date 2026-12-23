package pipeline

import (
	"archive/zip"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/johnny-jyj/geoip-24/internal/arin"
	"github.com/johnny-jyj/geoip-24/internal/bgp"
	"github.com/johnny-jyj/geoip-24/internal/cloud"
	"github.com/johnny-jyj/geoip-24/internal/countrydb"
	"github.com/johnny-jyj/geoip-24/internal/delegated"
	"github.com/johnny-jyj/geoip-24/internal/fetch"
	"github.com/johnny-jyj/geoip-24/internal/geofeed"
	"github.com/johnny-jyj/geoip-24/internal/inetnum"
	"github.com/johnny-jyj/geoip-24/internal/ipv4"
	"github.com/johnny-jyj/geoip-24/internal/lacnic"
	"github.com/johnny-jyj/geoip-24/internal/mrt"
	"github.com/johnny-jyj/geoip-24/internal/prefixset"
	"github.com/johnny-jyj/geoip-24/internal/rpsl"
	"github.com/johnny-jyj/geoip-24/internal/textenc"
)

type Options struct {
	DataDir string
	OutDir  string
	UA      string
	RepoURL string
	Contact string
}

type Manifest struct {
	GeneratedAt string         `json:"generated_at"`
	Inputs      []fetch.Result `json:"inputs"`
}

var ribNameRE = regexp.MustCompile(`rib\.[0-9]{8}\.[0-9]{4}\.bz2`)

func Run(opt Options) error {
	if opt.DataDir == "" {
		opt.DataDir = "data"
	}
	if opt.OutDir == "" {
		opt.OutDir = "out"
	}
	if opt.UA == "" {
		opt.UA = "geoip-24/0.1 (https://github.com/johnny-jyj/geoip-24; contact=johnnyjyj@126.com)"
	}
	if err := os.MkdirAll(opt.DataDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(opt.OutDir, 0o755); err != nil {
		return err
	}

	client := fetch.New(opt.DataDir, opt.UA)
	var inputs []fetch.Result
	missing := []string{}
	parseNotes := map[string]any{}
	must := func(name string, urls []string) (fetch.Result, error) {
		fmt.Fprintf(os.Stderr, "download %s\n", name)
		res := client.Get(name, urls, true)
		inputs = append(inputs, res)
		if !res.OK {
			return res, fmt.Errorf("required input %s failed: %s", name, res.Error)
		}
		if res.UsedSnapshot {
			fmt.Fprintf(os.Stderr, "  using snapshot for %s dated %s\n", name, res.SnapshotDate)
		}
		return res, nil
	}

	bgpRes, err := must("bgp-table.txt", []string{"https://bgp.tools/table.txt"})
	if err != nil {
		return err
	}
	bgpJSONL, err := must("bgp-table.jsonl", []string{"https://bgp.tools/table.jsonl"})
	if err != nil {
		return err
	}
	bgpASNs, err := must("bgp-asns.csv", []string{"https://bgp.tools/asns.csv"})
	if err != nil {
		return err
	}

	rvURLs, err := latestRouteViewsURLs(opt.UA)
	if err != nil {
		return fmt.Errorf("routeviews rib url: %w", err)
	}
	rvRes, err := must("routeviews-rib.bz2", rvURLs)
	if err != nil {
		return err
	}
	risRes, err := must("ris-bview.gz", []string{
		"https://data.ris.ripe.net/rrc00/latest-bview.gz",
		"https://data.ris.ripe.net/rrc01/latest-bview.gz",
		"https://data.ris.ripe.net/rrc03/latest-bview.gz",
	})
	if err != nil {
		return err
	}

	if _, err := must("delegated-apnic", []string{
		"https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
		"https://ftp.ripe.net/pub/stats/apnic/delegated-apnic-extended-latest",
		"https://ftp.iana.org/pub/mirror/rirstats/apnic/delegated-apnic-extended-latest",
	}); err != nil {
		return err
	}
	if _, err := must("delegated-ripe", []string{
		"https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
		"https://ftp.iana.org/pub/mirror/rirstats/ripencc/delegated-ripencc-extended-latest",
		"https://ftp.apnic.net/stats/ripe-ncc/delegated-ripencc-extended-latest",
		"https://ftp.lacnic.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
	}); err != nil {
		return err
	}
	if _, err := must("delegated-arin", []string{
		"https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
		"https://ftp.ripe.net/pub/stats/arin/delegated-arin-extended-latest",
		"https://ftp.apnic.net/stats/arin/delegated-arin-extended-latest",
		"https://ftp.iana.org/pub/mirror/rirstats/arin/delegated-arin-extended-latest",
	}); err != nil {
		return err
	}
	if _, err := must("delegated-lacnic", []string{
		"https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
		"https://ftp.ripe.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
		"https://ftp.apnic.net/stats/lacnic/delegated-lacnic-extended-latest",
		"https://ftp.iana.org/pub/mirror/rirstats/lacnic/delegated-lacnic-extended-latest",
	}); err != nil {
		return err
	}
	if _, err := must("delegated-afrinic", []string{
		"https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
		"https://ftp.ripe.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
		"https://ftp.iana.org/pub/mirror/rirstats/afrinic/delegated-afrinic-extended-latest",
		"https://ftp.lacnic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
		"https://ftp.apnic.net/stats/afrinic/delegated-afrinic-extended-latest",
		"https://mirror.nju.edu.cn/afrinic/pub/stats/afrinic/delegated-afrinic-extended-latest",
		"http://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
	}); err != nil {
		return err
	}

	if _, err := must("ripe.db.inetnum.gz", []string{
		"https://ftp.ripe.net/ripe/dbase/split/ripe.db.inetnum.utf8.gz",
		"https://ftp.ripe.net/ripe/dbase/split/ripe.db.inetnum.gz",
	}); err != nil {
		return err
	}
	if _, err := must("apnic.db.inetnum.gz", []string{
		"https://ftp.apnic.net/apnic/whois/apnic.db.inetnum.gz",
		"https://ftp.apnic.net/pub/apnic/whois/apnic.db.inetnum.gz",
	}); err != nil {
		return err
	}
	if _, err := must("afrinic.db.gz", []string{
		"https://ftp.afrinic.net/pub/dbase/afrinic.db.gz",
		"https://ftp.afrinic.net/pub/pub/dbase/afrinic.db.gz",
		"https://ftp.afrinic.net/dbase/afrinic.db.gz",
		"http://ftp.afrinic.net/pub/dbase/afrinic.db.gz",
		"https://mirror.nju.edu.cn/afrinic/pub/dbase/afrinic.db.gz",
	}); err != nil {
		return err
	}
	if _, err := must("lacnic.db.gz", []string{"https://ftp.lacnic.net/lacnic/dbase/lacnic.db.gz"}); err != nil {
		return err
	}
	lacnicCSV, err := must("lacnic.db.csv.gz", []string{"https://ftp.lacnic.net/lacnic/dbase/lacnic.db.csv.gz"})
	if err != nil {
		return err
	}
	if _, err := must("arin.db.gz", []string{"https://ftp.arin.net/pub/rr/arin.db.gz"}); err != nil {
		return err
	}

	arinKey := strings.TrimSpace(os.Getenv("ARIN_API_KEY"))
	var arinBulk fetch.Result
	if arinKey != "" {
		arinBulk, err = must("arin-bulkwhois-nets.zip", []string{
			"https://accountws.arin.net/public/rest/downloads/bulkwhois/nets.zip?apikey=" + arinKey,
		})
		if err != nil {
			return err
		}
	} else {
		arinBulk = fetch.Result{Name: "arin-bulkwhois-nets.zip", Error: "ARIN_API_KEY missing; using ARIN IRR dump only"}
		inputs = append(inputs, arinBulk)
		missing = append(missing, "arin-bulkwhois")
	}

	chinaRes, err := must("china-rir.txt", []string{
		"https://china-operator-ip.yfgao.com/china-rir.txt",
		"https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china-rir.txt",
	})
	if err != nil {
		return err
	}
	v2datRes, err := must("mosdns_rule.zip", []string{"https://github.com/johnny-jyj/v2dat/releases/latest/download/mosdns_rule.zip"})
	if err != nil {
		return err
	}

	googRes, err := must("goog.json", []string{"https://www.gstatic.com/ipranges/goog.json"})
	if err != nil {
		return err
	}
	gcpRes, err := must("cloud.json", []string{"https://www.gstatic.com/ipranges/cloud.json"})
	if err != nil {
		return err
	}
	awsRes, err := must("aws-ip-ranges.json", []string{"https://ip-ranges.amazonaws.com/ip-ranges.json"})
	if err != nil {
		return err
	}
	oracleRes, err := must("oracle-public-ip-ranges.json", []string{
		"https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
		"https://docs.oracle.com/iaas/tools/public_ip_ranges.json",
	})
	if err != nil {
		return err
	}
	doRes, err := must("digitalocean-geofeed.csv", []string{"https://www.digitalocean.com/geo/google.csv"})
	if err != nil {
		return err
	}
	linodeRes, err := must("linode-geofeed.csv", []string{"https://geoip.linode.com/"})
	if err != nil {
		return err
	}
	vultrRes, err := must("vultr-geofeed.csv", []string{"https://geofeed.constant.com/"})
	if err != nil {
		return err
	}
	hetznerRes, err := must("hetzner-geofeed.csv", []string{"https://www.hetzner.com/geofeed.csv"})
	if err != nil {
		return err
	}

	azureURL, azureErr := cloud.ResolveAzureURL(opt.UA)
	var azureRes fetch.Result
	if azureErr != nil {
		azureRes = fetch.Result{Name: "azure-servicetags.json", Error: azureErr.Error()}
		inputs = append(inputs, azureRes)
		return fmt.Errorf("azure servicetags url: %w", azureErr)
	}
	azureRes, err = must("azure-servicetags.json", []string{azureURL})
	if err != nil {
		return err
	}

	ip2lRes, err := must("IP2LOCATION-LITE-DB1.CSV.ZIP", []string{"https://download.ip2location.com/lite/IP2LOCATION-LITE-DB1.CSV.ZIP"})
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	dbipName := fmt.Sprintf("dbip-country-lite-%s.csv.gz", now.Format("2006-01"))
	prev := now.AddDate(0, -1, 0)
	dbipPrev := fmt.Sprintf("dbip-country-lite-%s.csv.gz", prev.Format("2006-01"))
	dbipRes, err := must("dbip-country-lite.csv.gz", []string{
		"https://download.db-ip.com/free/" + dbipName,
		"https://download.db-ip.com/free/" + dbipPrev,
	})
	if err != nil {
		return err
	}

	ipinfoToken := strings.TrimSpace(os.Getenv("IPINFO_TOKEN"))
	var ipinfoRes fetch.Result
	if ipinfoToken == "" {
		ipinfoRes = fetch.Result{Name: "ipinfo_lite.csv.gz", Error: "IPINFO_TOKEN missing"}
		inputs = append(inputs, ipinfoRes)
		missing = append(missing, "ipinfo")
	} else {
		ipinfoRes = client.Get("ipinfo_lite.csv.gz", []string{"https://ipinfo.io/data/ipinfo_lite.csv.gz?token=" + ipinfoToken}, false)
		inputs = append(inputs, ipinfoRes)
		if !ipinfoRes.OK {
			missing = append(missing, "ipinfo")
		}
	}
	maxmindKey := strings.TrimSpace(os.Getenv("MAXMIND_LICENSE_KEY"))
	geoliteURLs := []string{
		"https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-Country-CSV.zip",
		"https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/GeoLite2-Country-CSV.zip",
		"https://fastly.jsdelivr.net/gh/Loyalsoldier/geoip@release/GeoLite2-Country-CSV.zip",
	}
	if maxmindKey != "" {
		geoliteURLs = append([]string{
			"https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&license_key=" + maxmindKey + "&suffix=zip",
		}, geoliteURLs...)
	}
	fmt.Fprintln(os.Stderr, "download GeoLite2-Country-CSV.zip")
	geoliteRes := client.Get("GeoLite2-Country-CSV.zip", geoliteURLs, false)
	inputs = append(inputs, geoliteRes)
	if !geoliteRes.OK {
		missing = append(missing, "geolite2")
	} else if maxmindKey == "" || geoliteRes.Mirror {
		fmt.Fprintln(os.Stderr, "  using Loyalsoldier GeoLite2-Country-CSV.zip mirror")
	}

	fmt.Fprintln(os.Stderr, "parse delegated")
	del := delegated.NewTable()
	for _, item := range []struct{ file, rir string }{
		{"delegated-apnic", "apnic"},
		{"delegated-ripe", "ripencc"},
		{"delegated-arin", "arin"},
		{"delegated-lacnic", "lacnic"},
		{"delegated-afrinic", "afrinic"},
	} {
		if _, err := delegated.LoadFile(filepath.Join(opt.DataDir, item.file), item.rir, del); err != nil {
			return err
		}
	}

	fmt.Fprintln(os.Stderr, "parse bgp")
	bgpTable, err := bgp.LoadTableTxt(bgpRes.Path)
	if err != nil {
		return err
	}
	if err := bgpTable.LoadJSONL(bgpJSONL.Path); err != nil {
		return err
	}
	if err := bgpTable.LoadASNs(bgpASNs.Path); err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr, "parse routeviews rib")
	rvTable, rvStats, err := mrt.LoadRIB(rvRes.Path, "routeviews/route-views2")
	if err != nil {
		return err
	}
	parseNotes["routeviews"] = rvStats
	if rvStats.Prefixes == 0 {
		return fmt.Errorf("routeviews rib parsed 0 ipv4 prefixes")
	}
	if err := rvTable.LoadASNs(bgpASNs.Path); err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr, "parse ripe ris rib")
	risTable, risStats, err := mrt.LoadRIB(risRes.Path, "ripe-ris")
	if err != nil {
		return err
	}
	parseNotes["ripe_ris"] = risStats
	if risStats.Prefixes == 0 {
		return fmt.Errorf("ripe ris rib parsed 0 ipv4 prefixes")
	}
	if err := risTable.LoadASNs(bgpASNs.Path); err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr, "parse inetnum dumps")
	inet := inetnum.NewTable()
	rpslStats := map[string]rpsl.ParseStats{}
	loadDump := func(file, rir, kind string) error {
		recs, stats, err := loadRPSLGz(filepath.Join(opt.DataDir, file), rir)
		if err != nil {
			return err
		}
		if kind != "" {
			for i := range recs {
				recs[i].Kind = kind
				if recs[i].RIR == "" {
					recs[i].RIR = rir
				}
			}
		}
		rpslStats[file] = stats
		fmt.Fprintf(os.Stderr, "  %s %s\n", file, stats.Summary())
		inet.AddAll(recs)
		return nil
	}
	if err := loadDump("ripe.db.inetnum.gz", "ripe", "rpsl"); err != nil {
		return err
	}
	if err := loadDump("apnic.db.inetnum.gz", "apnic", "rpsl"); err != nil {
		return err
	}
	if err := loadDump("afrinic.db.gz", "afrinic", "rpsl"); err != nil {
		return err
	}
	if err := loadDump("lacnic.db.gz", "lacnic", "rpsl"); err != nil {
		return err
	}
	if err := loadDump("arin.db.gz", "arin", "irr"); err != nil {
		return err
	}
	recs, err := loadLACNICCSVGz(lacnicCSV.Path)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "  lacnic csv records: %d\n", len(recs))
	inet.AddAll(recs)
	if arinBulk.OK {
		bulk, err := arin.LoadBulkWhois(arinBulk.Path)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "  arin bulk whois records: %d\n", len(bulk))
		inet.AddAll(bulk)
	}
	inet.Build(func(idx uint32) string { return del.RIR(idx) })
	parseNotes["rpsl"] = rpslStats
	parseNotes["inetnum_records"] = inet.RecordCount()

	fmt.Fprintln(os.Stderr, "parse china-rir")
	china := prefixset.New()
	if _, err := prefixset.LoadPrefixFile(chinaRes.Path, "china-rir", china); err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr, "parse v2dat and cloud supplements")
	unzipDir := filepath.Join(opt.DataDir, "v2dat")
	if err := unzip(v2datRes.Path, unzipDir); err != nil {
		return err
	}
	mosdnsIP, err := cloud.FindMosdnsIP(unzipDir)
	if err != nil {
		return err
	}
	v2cloud, v2anycast, err := cloud.LoadV2DAT(mosdnsIP)
	if err != nil {
		return err
	}
	cloudSet := prefixset.New()
	cloudSet.Merge(v2cloud)
	if prefs, err := countrydb.LoadGoogleJSON(googRes.Path); err != nil {
		return err
	} else {
		cloud.AddPrefixList(cloudSet, prefs, "google:goog.json")
	}
	if prefs, err := countrydb.LoadGoogleJSON(gcpRes.Path); err != nil {
		return err
	} else {
		cloud.AddPrefixList(cloudSet, prefs, "google:cloud.json")
	}
	if prefs, err := cloud.LoadAWSJSON(awsRes.Path); err != nil {
		return err
	} else {
		cloud.AddPrefixList(cloudSet, prefs, "aws:ip-ranges.json")
	}
	if prefs, err := cloud.LoadAzureJSON(azureRes.Path); err != nil {
		return err
	} else {
		cloud.AddPrefixList(cloudSet, prefs, "azure:servicetags")
	}
	if prefs, err := cloud.LoadOracleJSON(oracleRes.Path); err != nil {
		return err
	} else {
		cloud.AddPrefixList(cloudSet, prefs, "oracle:public_ip_ranges")
	}
	if err := cloud.LoadPrefixCSV(doRes.Path, "digitalocean:geofeed", cloudSet); err != nil {
		return err
	}
	if err := cloud.LoadPrefixCSV(linodeRes.Path, "linode:geofeed", cloudSet); err != nil {
		return err
	}
	if err := cloud.LoadPrefixCSV(vultrRes.Path, "vultr:geofeed", cloudSet); err != nil {
		return err
	}
	if err := cloud.LoadPrefixCSV(hetznerRes.Path, "hetzner:geofeed", cloudSet); err != nil {
		return err
	}
	if err := cloud.AddASNPrefixes(bgpRes.Path, cloudSet); err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr, "parse country databases")
	ip2l := countrydb.New(false)
	if err := countrydb.LoadIP2Location(ip2lRes.Path, ip2l); err != nil {
		return err
	}
	ip2l.Finalize()
	dbip := countrydb.New(false)
	if err := countrydb.LoadDBIP(dbipRes.Path, dbip); err != nil {
		return err
	}
	dbip.Finalize()
	ipinfo := countrydb.New(!ipinfoRes.OK)
	if ipinfoRes.OK {
		if err := countrydb.LoadIPInfoLite(ipinfoRes.Path, ipinfo); err != nil {
			return err
		}
	}
	ipinfo.Finalize()
	geolite := countrydb.New(!geoliteRes.OK)
	if geoliteRes.OK {
		if err := countrydb.LoadGeoLite2(geoliteRes.Path, geolite); err != nil {
			return err
		}
	}
	geolite.Finalize()

	fmt.Fprintln(os.Stderr, "download geofeeds")
	urls := inetnum.CollectGeofeedURLs(inet)
	urls = append(urls,
		"https://www.datawave.sh/iplocation/geo/geofeed.csv",
		"https://geofeed.ipxo.com/geofeed.txt",
	)
	feeds := geofeed.DownloadAll(urls, filepath.Join(opt.DataDir, "geofeed"), opt.UA, 24)
	geoStore := geofeed.NewStore()
	geoStore.Ingest(feeds)
	feedOK, feedFail := 0, 0
	for _, f := range feeds {
		if f != nil && f.OK {
			feedOK++
		} else {
			feedFail++
		}
	}
	fmt.Fprintf(os.Stderr, "geofeeds ok=%d fail=%d unique=%d\n", feedOK, feedFail, len(feeds))

	reserved := ipv4.ReservedMask()

	fmt.Fprintln(os.Stderr, "write slash24 table")
	outCSV := filepath.Join(opt.OutDir, "slash24.csv.gz")
	header := csvHeader()

	stats := newStats(header)
	if err := writeTable(outCSV, header, func(idx uint32) []string {
		row, notes := buildRow(idx, reserved, del, bgpTable, rvTable, risTable, inet, geoStore, china, v2cloud, cloudSet, v2anycast, ipinfo, ip2l, dbip, geolite)
		stats.add(row)
		_ = notes
		return row
	}); err != nil {
		return err
	}

	if err := writeSamples(outCSV, filepath.Join(opt.OutDir, "samples_check.csv"), header); err != nil {
		return err
	}

	redacted := make([]fetch.Result, len(inputs))
	for i, in := range inputs {
		redacted[i] = redactResult(in)
	}
	manifest := Manifest{GeneratedAt: time.Now().UTC().Format(time.RFC3339), Inputs: redacted}
	if err := writeJSON(filepath.Join(opt.OutDir, "manifest.json"), manifest); err != nil {
		return err
	}

	summary := stats.summary(manifest, missing, feedOK, feedFail, ipinfo, ip2l, dbip, geolite, parseNotes)
	if err := writeJSON(filepath.Join(opt.OutDir, "summary.json"), summary); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(opt.OutDir, "rpsl_parse_stats.json"), rpslStats); err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr, "done")
	return nil
}

func csvHeader() []string {
	return []string{
		"prefix", "reserved", "allocated",
		"bgp_announced", "bgp_longest_prefix", "bgp_longest_asn", "bgp_longest_asn_name",
		"bgp_longest_asn_class", "bgp_longest_asn_asns_cc", "bgp_longest_len", "bgp_longest_hits",
		"bgp_covering_prefixes", "bgp_origin_asns", "bgp_origin_asn_names", "bgp_moas", "bgp_more_specific_than_24", "bgp_source",
		"rv_announced", "rv_longest_prefix", "rv_longest_asn", "rv_longest_len", "rv_covering_prefixes", "rv_origin_asns", "rv_moas", "rv_more_specific_than_24", "rv_source",
		"ris_announced", "ris_longest_prefix", "ris_longest_asn", "ris_longest_len", "ris_covering_prefixes", "ris_origin_asns", "ris_moas", "ris_more_specific_than_24", "ris_source",
		"delegated_rir", "delegated_cc", "delegated_status", "delegated_date", "delegated_start", "delegated_value", "delegated_covers_full_24",
		"inetnum_cc", "inetnum_netname", "inetnum_status", "inetnum_org", "inetnum_descr", "inetnum_range", "inetnum_prefixlen", "inetnum_rir",
		"inetnum_geofeed_url", "inetnum_source", "inetnum_kind", "inetnum_cover_chain",
		"parent_cc", "parent_netname", "parent_status", "parent_org", "parent_range", "parent_rir", "parent_geofeed_url",
		"parent_top_cc", "parent_top_netname", "parent_top_range", "parent_top_rir", "parent_top_geofeed_url",
		"inetnum_any_cc", "inetnum_any_netname", "inetnum_any_range", "inetnum_any_rir", "inetnum_any_geofeed_url",
		"geofeed_cc", "geofeed_url", "geofeed_url_from", "geofeed_prefix", "geofeed_status",
		"china_rir_cover",
		"v2dat_cloud", "v2dat_cloud_sources", "cloud", "cloud_sources",
		"v2dat_anycast", "v2dat_anycast_sources", "arin_region",
		"ipinfo_cc", "ipinfo_status", "ipinfo_countries",
		"ip2location_cc", "ip2location_status", "ip2location_countries",
		"dbip_cc", "dbip_status", "dbip_countries",
		"geolite2_cc", "geolite2_status", "geolite2_countries",
		"notes",
	}
}

func bgpFields(row bgp.Row, source string) []string {
	return []string{
		boolStr(row.Announced),
		row.LongestPrefix,
		row.LongestASN,
		row.LongestLen,
		row.CoveringPrefixes,
		row.OriginASNs,
		boolStr(row.MOAS),
		boolStr(row.MoreSpecificThan24),
		source,
	}
}

func buildRow(
	idx uint32,
	reserved []bool,
	del *delegated.Table,
	bgpTable, rvTable, risTable *bgp.Table,
	inet *inetnum.Table,
	geoStore *geofeed.Store,
	china, v2cloud, cloudSet, v2anycast *prefixset.Set,
	ipinfo, ip2l, dbip, geolite *countrydb.Table,
) ([]string, string) {
	bgpRow := bgpTable.Lookup(idx)
	rvRow := rvTable.Lookup(idx)
	risRow := risTable.Lookup(idx)
	best := inet.Best(idx)
	parent := inet.Parent(idx)
	top := inet.Top(idx)
	anyBest := inet.AnyBest(idx)
	inetURL, parentURL := "", ""
	inetSource := ""
	arinRegion := ""
	notes := []string{}
	rir := ipv4.NormalizeRIR(del.RIR(idx))
	if best != nil {
		inetURL = best.GeofeedURL
		inetSource = best.RIR
	}
	if parent != nil {
		parentURL = parent.GeofeedURL
	}
	if rir == "arin" && (best == nil || ipv4.NormalizeRIR(best.RIR) != "arin") {
		inetSource = "arin_unavailable"
		arinRegion = "north_america"
		notes = append(notes, "inetnum_source=arin_unavailable")
		if best != nil {
			notes = append(notes, "foreign_inetnum="+best.RIR)
		}
	}
	if anyBest != nil && best != nil && (anyBest.Range != best.Range || anyBest.RIR != best.RIR) {
		notes = append(notes, "inetnum_any_differs")
	}
	geoURLs, geoFrom := []string{}, []string{}
	for i, rec := range inet.Chain(idx) {
		if rec.GeofeedURL == "" {
			continue
		}
		geoURLs = append(geoURLs, rec.GeofeedURL)
		if i == 0 {
			geoFrom = append(geoFrom, "inetnum")
		} else {
			geoFrom = append(geoFrom, "parent")
		}
	}
	if len(geoURLs) == 0 {
		if inetURL != "" {
			geoURLs = append(geoURLs, inetURL)
			geoFrom = append(geoFrom, "inetnum")
		}
		if parentURL != "" && parentURL != inetURL {
			geoURLs = append(geoURLs, parentURL)
			geoFrom = append(geoFrom, "parent")
		}
	}
	geo := geoStore.LookupChain(idx, geoURLs, geoFrom)
	if reserved[idx] {
		notes = append(notes, "reserved")
	}

	row := []string{
		ipv4.PrefixString(idx),
		boolStr(reserved[idx]),
		boolStr(del.Allocated(idx)),
		boolStr(bgpRow.Announced),
		bgpRow.LongestPrefix,
		bgpRow.LongestASN,
		bgpRow.LongestASNName,
		bgpRow.LongestASNClass,
		bgpRow.LongestASNCC,
		bgpRow.LongestLen,
		bgpRow.LongestHits,
		bgpRow.CoveringPrefixes,
		bgpRow.OriginASNs,
		bgpRow.OriginASNNames,
		boolStr(bgpRow.MOAS),
		boolStr(bgpRow.MoreSpecificThan24),
		"bgp.tools/table.txt+jsonl",
	}
	row = append(row, bgpFields(rvRow, "routeviews/route-views2")...)
	row = append(row, bgpFields(risRow, risTable.Source)...)
	row = append(row,
		del.RIR(idx),
		del.CC(idx),
		del.Status(idx),
		del.Date(idx),
		del.Start(idx),
		del.Value(idx),
		boolStr(del.CoversFull(idx)),
		recCC(best),
		recNetname(best),
		recStatus(best),
		recOrg(best),
		recDescr(best),
		inetnum.RangeString(best),
		inetnum.PrefixLen(best),
		recRIR(best),
		inetURL,
		inetSource,
		recKind(best),
		inet.ChainString(idx),
		recCC(parent),
		recNetname(parent),
		recStatus(parent),
		recOrg(parent),
		inetnum.RangeString(parent),
		recRIR(parent),
		parentURL,
		recCC(top),
		recNetname(top),
		inetnum.RangeString(top),
		recRIR(top),
		recGeofeed(top),
		recCC(anyBest),
		recNetname(anyBest),
		inetnum.RangeString(anyBest),
		recRIR(anyBest),
		recGeofeed(anyBest),
		geo.CC,
		geo.URL,
		geo.URLFrom,
		geo.Prefix,
		geo.Status,
		china.Cover(idx),
		v2cloud.Cover(idx),
		strings.Join(v2cloud.Sources(idx), ";"),
		cloudSet.Cover(idx),
		strings.Join(cloudSet.Sources(idx), ";"),
		v2anycast.Cover(idx),
		strings.Join(v2anycast.Sources(idx), ";"),
		arinRegion,
		ipinfo.CC(idx), ipinfo.Status(idx), ipinfo.Countries(idx),
		ip2l.CC(idx), ip2l.Status(idx), ip2l.Countries(idx),
		dbip.CC(idx), dbip.Status(idx), dbip.Countries(idx),
		geolite.CC(idx), geolite.Status(idx), geolite.Countries(idx),
		strings.Join(notes, ";"),
	)
	return row, strings.Join(notes, ";")
}

func recCC(r *inetnum.Record) string {
	if r == nil {
		return ""
	}
	return r.CC
}
func recNetname(r *inetnum.Record) string {
	if r == nil {
		return ""
	}
	return r.Netname
}
func recStatus(r *inetnum.Record) string {
	if r == nil {
		return ""
	}
	return r.Status
}
func recRIR(r *inetnum.Record) string {
	if r == nil {
		return ""
	}
	return r.RIR
}
func recOrg(r *inetnum.Record) string {
	if r == nil {
		return ""
	}
	return r.Org
}
func recDescr(r *inetnum.Record) string {
	if r == nil {
		return ""
	}
	return r.Descr
}
func recKind(r *inetnum.Record) string {
	if r == nil {
		return ""
	}
	return r.Kind
}
func recGeofeed(r *inetnum.Record) string {
	if r == nil {
		return ""
	}
	return r.GeofeedURL
}

func boolStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func writeTable(path string, header []string, rowFn func(uint32) []string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewWriterLevel(f, gzip.BestSpeed)
	if err != nil {
		return err
	}
	w := csv.NewWriter(gz)
	if err := w.Write(textenc.Fields(header)); err != nil {
		return err
	}
	for i := 0; i < ipv4.Slash24Count; i++ {
		if err := w.Write(textenc.Fields(rowFn(uint32(i)))); err != nil {
			return err
		}
		if i > 0 && i%1000000 == 0 {
			fmt.Fprintf(os.Stderr, "  wrote %d /24 rows\n", i)
			w.Flush()
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	return gz.Close()
}

var samplePrefixes = []string{
	"192.168.0.0/24",
	"1.1.1.0/24",
	"8.8.8.0/24",
	"34.64.0.0/24",
	"94.192.65.0/24",
	"3.11.53.0/24",
	"1.178.103.0/24",
	"4.144.0.0/24",
	"1.0.1.0/24",
	"1.1.8.0/24",
	"103.97.175.0/24",
	"82.110.234.0/24",
	"5.62.60.0/24",
	"27.109.128.0/24",
	"1.34.1.0/24",
}

func writeSamples(csvGz, outPath string, header []string) error {
	want := map[string]struct{}{}
	for _, p := range samplePrefixes {
		want[p] = struct{}{}
	}
	f, err := os.Open(csvGz)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	r := csv.NewReader(gz)
	r.FieldsPerRecord = -1
	out, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer out.Close()
	w := csv.NewWriter(out)
	if err := w.Write(header); err != nil {
		return err
	}
	if _, err := r.Read(); err != nil {
		return err
	}
	found := 0
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if len(rec) == 0 {
			continue
		}
		if _, ok := want[rec[0]]; ok {
			if err := w.Write(textenc.Fields(rec)); err != nil {
				return err
			}
			found++
		}
	}
	w.Flush()
	if found != len(samplePrefixes) {
		return fmt.Errorf("samples_check found %d/%d", found, len(samplePrefixes))
	}
	return w.Error()
}

type statsAcc struct {
	total, reserved, allocated, bgpAnnounced int
	rvAnnounced, risAnnounced                int
	chinaFull, chinaPartial                  int
	v2cloudFull, v2cloudPartial              int
	cloudFull, cloudPartial                  int
	anycastFull, anycastPartial              int
	arinNA                                   int
	inetDelegMismatch                        int
	inetParentMismatch                       int
	geofeedHasCC                             int
	geofeedInetMismatch                      int
	col                                      map[string]int
}

func newStats(header []string) *statsAcc {
	col := map[string]int{}
	for i, h := range header {
		col[h] = i
	}
	return &statsAcc{col: col}
}

func (s *statsAcc) add(row []string) {
	col := s.col
	s.total++
	if row[col["reserved"]] == "true" {
		s.reserved++
	}
	if row[col["allocated"]] == "true" {
		s.allocated++
	}
	if row[col["bgp_announced"]] == "true" {
		s.bgpAnnounced++
	}
	if row[col["rv_announced"]] == "true" {
		s.rvAnnounced++
	}
	if row[col["ris_announced"]] == "true" {
		s.risAnnounced++
	}
	switch row[col["china_rir_cover"]] {
	case "full":
		s.chinaFull++
	case "partial":
		s.chinaPartial++
	}
	switch row[col["v2dat_cloud"]] {
	case "full":
		s.v2cloudFull++
	case "partial":
		s.v2cloudPartial++
	}
	switch row[col["cloud"]] {
	case "full":
		s.cloudFull++
	case "partial":
		s.cloudPartial++
	}
	switch row[col["v2dat_anycast"]] {
	case "full":
		s.anycastFull++
	case "partial":
		s.anycastPartial++
	}
	if row[col["arin_region"]] == "north_america" {
		s.arinNA++
	}
	inetCC, delCC, parentCC, geoCC := row[col["inetnum_cc"]], row[col["delegated_cc"]], row[col["parent_cc"]], row[col["geofeed_cc"]]
	if inetCC != "" && delCC != "" && inetCC != delCC {
		s.inetDelegMismatch++
	}
	if inetCC != "" && parentCC != "" && inetCC != parentCC {
		s.inetParentMismatch++
	}
	if geoCC != "" {
		s.geofeedHasCC++
		if inetCC != "" && geoCC != inetCC {
			s.geofeedInetMismatch++
		}
	}
}

func (s *statsAcc) summary(man Manifest, missing []string, feedOK, feedFail int, ipinfo, ip2l, dbip, geolite *countrydb.Table, parseNotes map[string]any) map[string]any {
	inputs := map[string]any{}
	for _, in := range man.Inputs {
		inputs[in.Name] = redactResult(in)
	}
	return map[string]any{
		"generated_at":               man.GeneratedAt,
		"slash24_total":              s.total,
		"reserved":                   s.reserved,
		"allocated":                  s.allocated,
		"bgp_announced":              s.bgpAnnounced,
		"bgp_source":                 "bgp.tools/table.txt+jsonl (compiled table, not raw RIB)",
		"routeviews_announced":       s.rvAnnounced,
		"ripe_ris_announced":         s.risAnnounced,
		"china_rir_cover_full":       s.chinaFull,
		"china_rir_cover_partial":    s.chinaPartial,
		"v2dat_cloud_full":           s.v2cloudFull,
		"v2dat_cloud_partial":        s.v2cloudPartial,
		"cloud_full":                 s.cloudFull,
		"cloud_partial":              s.cloudPartial,
		"v2dat_anycast_full":         s.anycastFull,
		"v2dat_anycast_partial":      s.anycastPartial,
		"arin_region_north_america":  s.arinNA,
		"inetnum_cc_ne_delegated_cc": s.inetDelegMismatch,
		"inetnum_cc_ne_parent_cc":    s.inetParentMismatch,
		"geofeed_cc_present":         s.geofeedHasCC,
		"geofeed_cc_ne_inetnum_cc":   s.geofeedInetMismatch,
		"geofeed_download_ok":        feedOK,
		"geofeed_download_fail":      feedFail,
		"missing_sources":            missing,
		"parse":                      parseNotes,
		"country_db_status": map[string]any{
			"ipinfo":      ipinfo.CountStatus(),
			"ip2location": ip2l.CountStatus(),
			"dbip":        dbip.CountStatus(),
			"geolite2":    geolite.CountStatus(),
		},
		"inputs": inputs,
		"note":   "attribute table only; no voting; no final country result",
	}
}

func redactURL(u string) string {
	if u == "" {
		return u
	}
	repl := u
	for _, key := range []string{"token=", "license_key=", "apikey="} {
		if i := strings.Index(strings.ToLower(repl), key); i >= 0 {
			rest := repl[i+len(key):]
			end := len(rest)
			if amp := strings.IndexByte(rest, '&'); amp >= 0 {
				end = amp
			}
			repl = repl[:i+len(key)] + "REDACTED" + rest[end:]
		}
	}
	return repl
}

func redactResult(in fetch.Result) fetch.Result {
	out := in
	out.UsedURL = redactURL(in.UsedURL)
	out.URLs = make([]string, len(in.URLs))
	for i, u := range in.URLs {
		out.URLs[i] = redactURL(u)
	}
	return out
}

func loadRPSLGz(path, rir string) ([]rpsl.Inetnum, rpsl.ParseStats, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, rpsl.ParseStats{}, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, rpsl.ParseStats{}, err
	}
	defer gz.Close()
	return rpsl.ParseInetnumsStats(gz, rir)
}

func loadLACNICCSVGz(path string) ([]rpsl.Inetnum, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tmp, err := os.CreateTemp("", "lacnic-*.csv")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, gz); err != nil {
		tmp.Close()
		return nil, err
	}
	tmp.Close()
	return lacnic.LoadCSV(tmp.Name())
}

func unzip(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	for _, f := range r.File {
		name := filepath.Join(dest, f.Name)
		if !strings.HasPrefix(name, filepath.Clean(dest)+string(os.PathSeparator)) {
			return fmt.Errorf("illegal zip path %s", f.Name)
		}
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(name, 0o755)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.Create(name)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, rc)
		out.Close()
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func latestRouteViewsURLs(ua string) ([]string, error) {
	now := time.Now().UTC()
	var urls []string
	client := &http.Client{Timeout: 45 * time.Second}
	for _, month := range []time.Time{now, now.AddDate(0, -1, 0)} {
		for _, base := range []string{
			"https://archive.routeviews.org/route-views2/bgpdata/%s/RIBS/",
			"https://archive.routeviews.org/bgpdata/%s/RIBS/",
		} {
			dir := fmt.Sprintf(base, month.Format("2006.01"))
			name, err := latestRIBName(client, dir, ua)
			if err != nil || name == "" {
				continue
			}
			urls = append(urls, dir+name)
		}
	}
	if len(urls) == 0 {
		return nil, fmt.Errorf("no RouteViews RIB listing found")
	}
	return urls, nil
}

func latestRIBName(client *http.Client, dir, ua string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, dir, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	names := ribNameRE.FindAllString(string(body), -1)
	if len(names) == 0 {
		return "", fmt.Errorf("no rib files in %s", dir)
	}
	sort.Strings(names)
	return names[len(names)-1], nil
}

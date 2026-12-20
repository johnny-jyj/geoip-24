package cloud

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/johnny-jyj/geoip-24/internal/bgp"
	"github.com/johnny-jyj/geoip-24/internal/prefixset"
)

var azureJSONRE = regexp.MustCompile(`https://download\.microsoft\.com/download/[^"' ]+ServiceTags_Public_[0-9]+\.json`)

var v2datCloudFiles = []string{
	"cdn_ip_all.txt",
	"cloudfront_ip.txt",
	"cloudfront_global.txt",
	"cloudfront_origin_facing.txt",
	"azure_fd_ip.txt",
	"azure_fd_global.txt",
	"google_ip.txt",
	"gfe_ip.txt",
	"gcore_ip.txt",
}

var v2datCloudDirs = []string{
	"cloudfront_region",
	"cloudfront_pop",
	"cloudfront_origin_region",
	"aws_cc",
	"azure_cc",
	"azure_fd_cc",
	"akamai_cc",
	"cdn77_cc",
	"bunny_cc",
}

var v2datAnycastFiles = []string{
	"cloudflare_ip.txt",
	"fastly_ip.txt",
	"gfe_ip.txt",
	"ga_anycast.txt",
	"azure_fd_global.txt",
	"gcore_ip.txt",
}

var publicDNS = []string{
	"9.9.9.0/24",
	"149.112.112.0/24",
	"208.67.222.0/24",
	"208.67.220.0/24",
}

func FindMosdnsIP(root string) (string, error) {
	candidates := []string{
		filepath.Join(root, "mosdns_config", "mosdns_ip"),
		filepath.Join(root, "mosdns_ip"),
		root,
	}
	for _, c := range candidates {
		if st, err := os.Stat(filepath.Join(c, "cdn_ip_all.txt")); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	var found string
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if info.Name() == "cdn_ip_all.txt" {
			found = filepath.Dir(path)
			return io.EOF
		}
		return nil
	})
	if found == "" {
		return "", fmt.Errorf("cdn_ip_all.txt not found under %s", root)
	}
	return found, nil
}

func LoadV2DAT(mosdnsIP string) (cloudSet, anycastSet *prefixset.Set, err error) {
	cloudSet = prefixset.New()
	anycastSet = prefixset.New()
	for _, name := range v2datCloudFiles {
		path := filepath.Join(mosdnsIP, name)
		if _, err := os.Stat(path); err != nil {
			return nil, nil, fmt.Errorf("missing v2dat file %s", name)
		}
		if _, err := prefixset.LoadPrefixFile(path, "v2dat:"+name, cloudSet); err != nil {
			return nil, nil, err
		}
	}
	for _, dir := range v2datCloudDirs {
		path := filepath.Join(mosdnsIP, dir)
		if st, err := os.Stat(path); err != nil || !st.IsDir() {
			return nil, nil, fmt.Errorf("missing v2dat dir %s", dir)
		}
		if _, err := prefixset.LoadPrefixTree(path, "v2dat:"+dir+"/", cloudSet); err != nil {
			return nil, nil, err
		}
	}
	for _, name := range v2datAnycastFiles {
		path := filepath.Join(mosdnsIP, name)
		if _, err := os.Stat(path); err != nil {
			return nil, nil, fmt.Errorf("missing v2dat file %s", name)
		}
		if _, err := prefixset.LoadPrefixFile(path, "v2dat:"+name, anycastSet); err != nil {
			return nil, nil, err
		}
	}
	for _, cidr := range publicDNS {
		_ = anycastSet.AddCIDR(cidr, "public_dns:"+cidr)
	}
	if cloudSet.Cover(0) == prefixset.CoverNone {
		// cdn_ip_all should have populated something; still allow empty index 0.
	}
	if _, err := os.Stat(filepath.Join(mosdnsIP, "cdn_ip_all.txt")); err != nil {
		return nil, nil, fmt.Errorf("missing cdn_ip_all.txt")
	}
	if _, err := os.Stat(filepath.Join(mosdnsIP, "google_ip.txt")); err != nil {
		return nil, nil, fmt.Errorf("missing google_ip.txt")
	}
	return cloudSet, anycastSet, nil
}

func AddPrefixList(set *prefixset.Set, prefixes []string, source string) {
	for _, p := range prefixes {
		_ = set.AddCIDR(p, source)
	}
}

func LoadPrefixCSV(path, source string, set *prefixset.Set) error {
	_, err := prefixset.LoadPrefixFile(path, source, set)
	return err
}

type awsDoc struct {
	Prefixes []struct {
		IPPrefix string `json:"ip_prefix"`
	} `json:"prefixes"`
}

func LoadAWSJSON(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc awsDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	var out []string
	for _, p := range doc.Prefixes {
		if p.IPPrefix != "" {
			out = append(out, p.IPPrefix)
		}
	}
	return out, nil
}

type azureDoc struct {
	Values []struct {
		Properties struct {
			AddressPrefixes []string `json:"addressPrefixes"`
		} `json:"properties"`
	} `json:"values"`
}

func LoadAzureJSON(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc azureDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	var out []string
	for _, v := range doc.Values {
		for _, p := range v.Properties.AddressPrefixes {
			if strings.Contains(p, ":") {
				continue
			}
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out, nil
}

type oracleDoc struct {
	Regions []struct {
		CIDRs []struct {
			CIDR string `json:"cidr"`
		} `json:"cidrs"`
	} `json:"regions"`
}

func LoadOracleJSON(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc oracleDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	var out []string
	for _, r := range doc.Regions {
		for _, c := range r.CIDRs {
			if c.CIDR == "" || strings.Contains(c.CIDR, ":") {
				continue
			}
			if _, ok := seen[c.CIDR]; ok {
				continue
			}
			seen[c.CIDR] = struct{}{}
			out = append(out, c.CIDR)
		}
	}
	return out, nil
}

func ResolveAzureURL(ua string) (string, error) {
	client := &http.Client{Timeout: 45 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "https://www.microsoft.com/en-us/download/details.aspx?id=56519", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	text := string(body)
	m := azureJSONRE.FindString(text)
	if m == "" {
		alt := regexp.MustCompile(`https://download\.microsoft\.com/download/[^"' ]+ServiceTags[^"' ]+\.json`)
		m = alt.FindString(text)
	}
	if m == "" {
		return "", fmt.Errorf("azure servicetags json url not found")
	}
	return m, nil
}

func AddASNPrefixes(tablePath string, set *prefixset.Set) error {
	wanted := map[uint32]string{
		36351: "asn:ibm:36351",
		16276: "asn:ovh:16276",
		12876: "asn:scaleway:12876",
	}
	got, err := bgp.PrefixesByASN(tablePath, wanted)
	if err != nil {
		return err
	}
	for source, prefixes := range got {
		AddPrefixList(set, prefixes, source)
	}
	return nil
}

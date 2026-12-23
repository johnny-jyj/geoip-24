package geofeed

import (
	"bufio"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/johnny-jyj/geoip-24/internal/ipv4"
	"github.com/johnny-jyj/geoip-24/internal/textenc"
)

type Hit struct {
	Prefix string
	CC     string
	URL    string
	Len    int
}

type Feed struct {
	URL     string
	OK      bool
	Error   string
	Entries []Hit
}

type feedIndex struct {
	by24 map[uint32]*coverState
}

type Store struct {
	byURL     map[string]*Feed
	byURLIdx  map[string]*feedIndex
	coverBits map[uint32]*coverState
}

type coverState struct {
	countries map[string]struct{}
	bits      [4]uint64
	bestLen   int
	bestPfx   string
	bestURL   string
	bestCC    string
}

func NewStore() *Store {
	n := ipv4.Slash24Count
	_ = n
	return &Store{
		byURL:     make(map[string]*Feed),
		byURLIdx:  make(map[string]*feedIndex),
		coverBits: make(map[uint32]*coverState),
	}
}

func ParseFeed(r io.Reader, url string) ([]Hit, error) {
	br := bufio.NewReader(r)
	var hits []Hit
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimSpace(textenc.ToUTF8(line))
			if line != "" && !strings.HasPrefix(line, "#") {
				rec, perr := csv.NewReader(strings.NewReader(line)).Read()
				if perr != nil || len(rec) < 2 {
					fields := strings.Split(line, ",")
					if len(fields) >= 2 {
						rec = fields
					} else {
						if err == io.EOF {
							break
						}
						if err != nil {
							return hits, err
						}
						continue
					}
				}
				pfx := strings.TrimSpace(rec[0])
				cc := ipv4.NormalizeCC(rec[1])
				if strings.Contains(pfx, ":") {
					if err == io.EOF {
						break
					}
					if err != nil {
						return hits, err
					}
					continue
				}
				rg, perr := ipv4.ParseCIDR(pfx)
				if perr != nil {
					rg, perr = ipv4.ParseRange(pfx)
				}
				if perr == nil {
					plen := rg.PrefixLenGuess()
					hits = append(hits, Hit{Prefix: pfx, CC: cc, URL: url, Len: plen})
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return hits, err
		}
	}
	return hits, nil
}

func DownloadAll(urls []string, dir, ua string, workers int) map[string]*Feed {
	if workers < 1 {
		workers = 16
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		out := make(map[string]*Feed)
		for _, u := range urls {
			out[u] = &Feed{URL: u, Error: err.Error()}
		}
		return out
	}
	client := &http.Client{Timeout: 90 * time.Second}
	jobs := make(chan string)
	var mu sync.Mutex
	out := make(map[string]*Feed)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for u := range jobs {
				feed := downloadOne(client, u, dir, ua)
				mu.Lock()
				out[u] = feed
				mu.Unlock()
			}
		}()
	}
	seen := make(map[string]struct{})
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		jobs <- u
	}
	close(jobs)
	wg.Wait()
	return out
}

func downloadOne(client *http.Client, url, dir, ua string) *Feed {
	feed := &Feed{URL: url}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		feed.Error = err.Error()
		return feed
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		feed.Error = err.Error()
		return feed
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		feed.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return feed
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		feed.Error = err.Error()
		return feed
	}
	name := filepath.Join(dir, sanitize(url)+".csv")
	if err := os.WriteFile(name, body, 0o644); err != nil {
		feed.Error = err.Error()
		return feed
	}
	_ = os.WriteFile(filepath.Join(dir, sanitize(url)+".url.txt"), []byte(url+"\n"), 0o644)
	hits, err := ParseFeed(strings.NewReader(string(body)), url)
	if err != nil {
		feed.Error = err.Error()
		return feed
	}
	feed.OK = true
	feed.Entries = hits
	return feed
}

func sanitize(u string) string {
	u = strings.ReplaceAll(u, "://", "_")
	u = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return '_'
	}, u)
	if len(u) > 120 {
		u = u[:120]
	}
	return u
}

func (s *Store) Ingest(feeds map[string]*Feed) {
	s.byURL = feeds
	s.byURLIdx = make(map[string]*feedIndex)
	s.coverBits = make(map[uint32]*coverState)
	for url, feed := range feeds {
		if feed == nil || !feed.OK {
			continue
		}
		idx := &feedIndex{by24: make(map[uint32]*coverState)}
		for _, hit := range feed.Entries {
			applyHit(s.coverBits, hit)
			applyHit(idx.by24, hit)
		}
		s.byURLIdx[url] = idx
		feed.Entries = nil
	}
}

func applyHit(dst map[uint32]*coverState, hit Hit) {
	rg, err := ipv4.ParseCIDR(hit.Prefix)
	if err != nil {
		rg, err = ipv4.ParseRange(hit.Prefix)
		if err != nil {
			return
		}
	}
	first, last := ipv4.OverlappingSlash24s(rg)
	for idx := first; idx <= last; idx++ {
		st := dst[idx]
		if st == nil {
			st = &coverState{countries: make(map[string]struct{}), bestLen: -1}
			dst[idx] = st
		}
		if hit.CC != "" {
			st.countries[hit.CC] = struct{}{}
		}
		start := ipv4.Slash24Start(idx)
		end := ipv4.Slash24End(idx)
		ovStart := rg.Start
		if ovStart < start {
			ovStart = start
		}
		ovEnd := rg.End
		if ovEnd > end {
			ovEnd = end
		}
		for ip := ovStart; ip <= ovEnd; ip++ {
			off := ip - start
			st.bits[off/64] |= 1 << (off % 64)
			if ip == ^uint32(0) {
				break
			}
		}
		if hit.Len > st.bestLen || (hit.Len == st.bestLen && st.bestCC == "" && hit.CC != "") {
			st.bestLen = hit.Len
			st.bestPfx = hit.Prefix
			st.bestURL = hit.URL
			st.bestCC = hit.CC
		}
	}
}

func resultFromState(st *coverState, url, from string) Result {
	full := st.bits[0] == ^uint64(0) && st.bits[1] == ^uint64(0) && st.bits[2] == ^uint64(0) && st.bits[3] == ^uint64(0)
	res := Result{CC: st.bestCC, URL: url, URLFrom: from, Prefix: st.bestPfx}
	if url == "" {
		res.URL = st.bestURL
	}
	switch {
	case len(st.countries) > 1:
		res.Status = "mixed"
		res.CC = ""
	case !full:
		res.Status = "incomplete"
	case st.bestCC == "":
		res.Status = "incomplete"
	default:
		res.Status = "covered"
	}
	return res
}

type Result struct {
	CC      string
	URL     string
	URLFrom string
	Prefix  string
	Status  string
}

func (s *Store) Lookup(idx uint32, inetnumURL, parentURL string) Result {
	urls := []string{}
	from := []string{}
	if inetnumURL != "" {
		urls = append(urls, inetnumURL)
		from = append(from, "inetnum")
	}
	if parentURL != "" && parentURL != inetnumURL {
		urls = append(urls, parentURL)
		from = append(from, "parent")
	}
	return s.LookupChain(idx, urls, from)
}

func (s *Store) LookupChain(idx uint32, urls, from []string) Result {
	failedURL, failedFrom := "", ""
	for i, url := range urls {
		if url == "" {
			continue
		}
		label := "parent"
		if i < len(from) && from[i] != "" {
			label = from[i]
		} else if i == 0 {
			label = "inetnum"
		}
		if res, ok := s.lookupURL(idx, url, label); ok {
			return res
		}
		if feed, ok := s.byURL[url]; ok && (feed == nil || !feed.OK) && failedURL == "" {
			failedURL, failedFrom = url, label
		}
	}
	if res, ok := s.scanResult(idx); ok {
		return res
	}
	if failedURL != "" {
		return Result{URL: failedURL, URLFrom: failedFrom, Status: "download_failed"}
	}
	if len(urls) > 0 && urls[0] != "" {
		label := "inetnum"
		if len(from) > 0 && from[0] != "" {
			label = from[0]
		}
		return Result{URL: urls[0], URLFrom: label, Status: "missing"}
	}
	return Result{Status: "missing"}
}

func (s *Store) lookupURL(idx uint32, url, from string) (Result, bool) {
	feed, ok := s.byURL[url]
	if !ok || feed == nil || !feed.OK {
		return Result{}, false
	}
	fi := s.byURLIdx[url]
	if fi == nil {
		return Result{}, false
	}
	st := fi.by24[idx]
	if st == nil {
		return Result{}, false
	}
	return resultFromState(st, url, from), true
}

func (s *Store) scanResult(idx uint32) (Result, bool) {
	st := s.coverBits[idx]
	if st == nil {
		return Result{}, false
	}
	return resultFromState(st, st.bestURL, "feed_scan"), true
}

func (s *Store) Failed(url string) bool {
	feed, ok := s.byURL[url]
	return ok && (feed == nil || !feed.OK)
}

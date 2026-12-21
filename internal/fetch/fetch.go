package fetch

import (
	"archive/zip"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Result struct {
	Name         string   `json:"name"`
	URLs         []string `json:"urls"`
	UsedURL      string   `json:"used_url"`
	Path         string   `json:"path"`
	Bytes        int64    `json:"bytes"`
	SHA256       string   `json:"sha256"`
	Mirror       bool     `json:"mirror"`
	UsedSnapshot bool     `json:"used_snapshot"`
	SnapshotDate string   `json:"snapshot_date,omitempty"`
	Error        string   `json:"error,omitempty"`
	OK           bool     `json:"ok"`
}

type Client struct {
	HTTP      *http.Client
	UserAgent string
	DataDir   string
}

func New(dataDir, ua string) *Client {
	return &Client{
		HTTP: &http.Client{
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				DialContext: (&net.Dialer{
					Timeout:   30 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				TLSHandshakeTimeout:   45 * time.Second,
				ResponseHeaderTimeout: 60 * time.Second,
				IdleConnTimeout:       90 * time.Second,
			},
		},
		UserAgent: ua,
		DataDir:   dataDir,
	}
}

func (c *Client) snapshotPath(name string) string {
	return filepath.Join(c.DataDir, "snapshot", name)
}

func (c *Client) destPath(name string) string {
	return filepath.Join(c.DataDir, name)
}

func (c *Client) Get(name string, urls []string, required bool) Result {
	res := Result{Name: name, URLs: urls}
	if err := os.MkdirAll(filepath.Join(c.DataDir, "snapshot"), 0o755); err != nil {
		res.Error = err.Error()
		return res
	}
	dest := c.destPath(name)
	var errs []string
	for i, u := range urls {
		var last error
		for attempt := 1; attempt <= 3; attempt++ {
			last = c.download(u, dest)
			if last == nil {
				break
			}
			if isTimeoutErr(last) {
				break
			}
			time.Sleep(time.Duration(attempt) * 3 * time.Second)
		}
		if last != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", u, last))
			continue
		}
		if err := VerifyArchive(dest); err != nil {
			errs = append(errs, fmt.Sprintf("%s: verify: %v", u, err))
			_ = os.Remove(dest)
			continue
		}
		sum, n, err := fileSHA256(dest)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if err := linkOrCopy(dest, c.snapshotPath(name)); err != nil {
			errs = append(errs, "snapshot copy: "+err.Error())
		}
		res.UsedURL = u
		res.Path = dest
		res.Bytes = n
		res.SHA256 = sum
		res.Mirror = i > 0
		res.OK = true
		return res
	}
	snap := c.snapshotPath(name)
	if st, err := os.Stat(snap); err == nil && st.Size() > 0 {
		if err := linkOrCopy(snap, dest); err == nil {
			if err := VerifyArchive(dest); err != nil {
				res.Error = strings.Join(append(errs, "snapshot verify: "+err.Error()), " | ")
				return res
			}
			sum, n, err := fileSHA256(dest)
			if err == nil {
				res.UsedURL = "snapshot:" + snap
				res.Path = dest
				res.Bytes = n
				res.SHA256 = sum
				res.UsedSnapshot = true
				res.SnapshotDate = st.ModTime().UTC().Format(time.RFC3339)
				res.OK = true
				res.Error = strings.Join(errs, " | ")
				return res
			}
		}
	}
	res.Error = strings.Join(errs, " | ")
	if required {
		res.OK = false
	}
	return res
}

func (c *Client) download(url, dest string) error {
	tmp := dest + ".tmp"
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	var start int64
	if st, err := os.Stat(tmp); err == nil {
		start = st.Size()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("Accept", "*/*")
	if start > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", start))
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		os.Remove(tmp)
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	flag := os.O_CREATE | os.O_WRONLY
	if resp.StatusCode == http.StatusPartialContent && start > 0 {
		flag |= os.O_APPEND
	} else {
		flag |= os.O_TRUNC
		start = 0
	}
	f, err := os.OpenFile(tmp, flag, 0o644)
	if err != nil {
		return err
	}
	n, copyErr := copyWithStall(f, resp.Body, 90*time.Second, cancel)
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if start+n == 0 {
		os.Remove(tmp)
		return fmt.Errorf("empty body")
	}
	return os.Rename(tmp, dest)
}

func copyWithStall(dst io.Writer, src io.Reader, idle time.Duration, cancel context.CancelFunc) (int64, error) {
	buf := make([]byte, 32*1024)
	var written int64
	timer := time.NewTimer(idle)
	defer timer.Stop()
	type result struct {
		n   int
		err error
	}
	ch := make(chan result, 1)
	readOnce := func() {
		n, err := src.Read(buf)
		ch <- result{n, err}
	}
	go readOnce()
	for {
		select {
		case <-timer.C:
			cancel()
			return written, fmt.Errorf("download stalled for %s", idle)
		case r := <-ch:
			if r.n > 0 {
				nw, err := dst.Write(buf[:r.n])
				written += int64(nw)
				if err != nil {
					return written, err
				}
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(idle)
			}
			if r.err == io.EOF {
				return written, nil
			}
			if r.err != nil {
				return written, r.err
			}
			go readOnce()
		}
	}
}

func fileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func linkOrCopy(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	_ = os.Remove(dst)
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	return copyFile(src, dst)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	cerr := out.Close()
	if err != nil {
		return err
	}
	return cerr
}

func FileSHA256(path string) (string, int64, error) {
	return fileSHA256(path)
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "tls handshake timeout") ||
		strings.Contains(s, "i/o timeout") ||
		strings.Contains(s, "client.timeout") ||
		strings.Contains(s, "connection timed out")
}

func VerifyArchive(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var hdr [4]byte
	n, err := f.Read(hdr[:])
	if err != nil && err != io.EOF {
		return err
	}
	if n == 0 {
		return fmt.Errorf("empty file")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	lower := strings.ToLower(path)
	switch {
	case n >= 2 && hdr[0] == 0x1f && hdr[1] == 0x8b || strings.HasSuffix(lower, ".gz"):
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("gzip: %w", err)
		}
		_, copyErr := io.Copy(io.Discard, gz)
		closeErr := gz.Close()
		if copyErr != nil {
			return fmt.Errorf("gzip body: %w", copyErr)
		}
		return closeErr
	case n >= 2 && hdr[0] == 'P' && hdr[1] == 'K' || strings.HasSuffix(lower, ".zip"):
		st, err := f.Stat()
		if err != nil {
			return err
		}
		zr, err := zip.NewReader(f, st.Size())
		if err != nil {
			return fmt.Errorf("zip: %w", err)
		}
		if len(zr.File) == 0 {
			return fmt.Errorf("zip has no files")
		}
		for _, zf := range zr.File {
			rc, err := zf.Open()
			if err != nil {
				return err
			}
			_, err = io.Copy(io.Discard, rc)
			rc.Close()
			if err != nil {
				return fmt.Errorf("zip member %s: %w", zf.Name, err)
			}
		}
		return nil
	case n >= 3 && hdr[0] == 'B' && hdr[1] == 'Z' && hdr[2] == 'h' || strings.HasSuffix(lower, ".bz2"):
		_, err := io.Copy(io.Discard, bzip2.NewReader(f))
		if err != nil {
			return fmt.Errorf("bzip2: %w", err)
		}
		return nil
	default:
		return nil
	}
}

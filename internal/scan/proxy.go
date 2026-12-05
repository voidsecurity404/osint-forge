package scan

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ReplayResult summarises a replay through an intercepting proxy.
type ReplayResult struct {
	Sent     int    `json:"sent"`
	Failed   int    `json:"failed"`
	FirstErr string `json:"firstError,omitempty"` // why the first request failed
}

// ParseProxy validates an intercepting-proxy URL (Burp: http://127.0.0.1:8080).
func ParseProxy(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") {
		return nil, errors.New("укажите адрес прокси, например http://127.0.0.1:8080")
	}
	return u, nil
}

// ReplayThroughProxy sends a GET for every URL through the proxy so it lands
// in Burp's / ZAP's site map, ready for manual testing. TLS verification is
// off: the proxy re-signs traffic with its own CA. allowed gates each host
// (scope); conc bounds parallel requests.
func ReplayThroughProxy(ctx context.Context, proxy *url.URL, ua string, urls []string, allowed func(host string) bool, conc int) ReplayResult {
	client := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxy),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // the proxy re-signs TLS
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if conc <= 0 || conc > 8 {
		conc = 8
	}
	var sent, failed int64
	var errOnce sync.Once
	var firstErr string
	fail := func(err error) {
		atomic.AddInt64(&failed, 1)
		errOnce.Do(func() { firstErr = err.Error() })
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || !allowed(u.Hostname()) {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(raw string) {
			defer wg.Done()
			defer func() { <-sem }()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
			if err != nil {
				fail(err)
				return
			}
			req.Header.Set("User-Agent", ua)
			resp, err := client.Do(req)
			if err != nil {
				fail(err)
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			atomic.AddInt64(&sent, 1)
		}(raw)
	}
	wg.Wait()
	return ReplayResult{Sent: int(sent), Failed: int(failed), FirstErr: firstErr}
}

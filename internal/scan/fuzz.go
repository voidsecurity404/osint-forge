package scan

import (
	"context"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net/http"
	neturl "net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// notFoundMarkers are phrases that indicate a "not found" page even when the
// server wrongly returns HTTP 200 (soft-404). Matched case-insensitively.
var notFoundMarkers = []string{
	"404 not found", "error 404", "not found", "page not found",
	"page doesn't exist", "page does not exist", "does not exist",
	"no such file", "file not found", "cannot be found", "could not be found",
	"nothing found", "sahifa topilmadi", "не найдено", "страница не найдена",
}

var fuzzTitleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// FuzzSource performs content/path discovery against every live web host, using
// a SecLists wordlist and aggressive false-positive filtering (soft-404
// calibration, body "not found" markers, and wildcard-host suppression).
// Active (consent) only.
type FuzzSource struct {
	Cfg    config.Config
	filter StatusFilter
}

func (FuzzSource) Name() string                  { return "fuzz" }
func (FuzzSource) Stage() core.Stage             { return core.StageEnrich }
func (s FuzzSource) Applicable(core.Target) bool { return s.Cfg.FuzzEnabled }

func (s FuzzSource) Run(ctx context.Context, c *core.Collector) error {
	s.filter = ParseStatusFilter(s.Cfg.StatusCodes) // local copy; seen by worker goroutines
	bases := s.liveBases(c)
	if len(bases) == 0 {
		return nil
	}
	words, label := LoadWordlist(s.Cfg.FuzzWordlist)
	if len(words) == 0 {
		return nil
	}
	if sel := strings.TrimSpace(s.Cfg.FuzzWordlist); sel != label && !slices.Contains(WordlistNames(), sel) && sel != "" {
		c.Log(core.LogWarn, "словарь не читается или пуст: "+sel+" — используется "+label)
	}
	c.Log(core.LogInfo, fmt.Sprintf("фаззинг: хостов %d × путей %d (%s)", len(bases), len(words), label))

	// Recursive fuzzing: a directory we discover is fuzzed again inside, up to a
	// depth limit, so nested paths (/admin/, then /admin/users/) are found too —
	// like ffuf's -recursion. The shared per-host throttle paces every request,
	// so going deeper costs time, not politeness. A global cap on how many
	// directories we descend into keeps even a huge site bounded.
	maxDepth := 0
	if s.Cfg.FuzzRecursion {
		maxDepth = s.Cfg.FuzzRecursionDepth
		if maxDepth <= 0 {
			maxDepth = 2
		}
	}
	seen := map[string]bool{}
	level := bases
	descended := 0
	for depth := 0; depth <= maxDepth && len(level) > 0 && ctx.Err() == nil; depth++ {
		hostSem := make(chan struct{}, fuzzHostWorkers)
		var wg sync.WaitGroup
		var mu sync.Mutex
		var next []string
		for _, base := range level {
			if ctx.Err() != nil {
				break
			}
			if seen[base] || !inScopeURL(c, base) {
				continue
			}
			seen[base] = true
			if depth > 0 {
				descended++
				if descended > fuzzMaxDirs {
					c.Log(core.LogWarn, fmt.Sprintf("рекурсивный фаззинг: достигнут предел каталогов (%d), глубже не идём", fuzzMaxDirs))
					break
				}
			}
			wg.Add(1)
			hostSem <- struct{}{}
			go func(base string) {
				defer wg.Done()
				defer func() { <-hostSem }()
				defer core.Recover(c)
				dirs := s.fuzzBase(ctx, c, base, words)
				c.Flush()
				if depth < maxDepth && len(dirs) > 0 {
					mu.Lock()
					next = append(next, dirs...)
					mu.Unlock()
				}
			}(base)
		}
		wg.Wait()
		level = next
	}
	return nil
}

// fuzzHostWorkers is how many hosts/directories are fuzzed concurrently.
const fuzzHostWorkers = 4

// fuzzMaxDirs caps how many discovered directories recursive fuzzing descends
// into, so a deeply nested or wildcard site cannot explode the scan.
const fuzzMaxDirs = 40

// liveBases returns root URLs that responded to the http probe.
func (s FuzzSource) liveBases(c *core.Collector) []string { return liveBaseURLs(c) }

type fuzzHit struct {
	url      string
	word     string
	status   int
	size     int
	title    string
	location string // redirect target for 3xx hits
}

// fuzzClient is probeClient WITHOUT redirect following: a fuzzer must report
// the path's own status (301/302 → where), like ffuf/gobuster. Following the
// redirect recorded the final page's 200 instead, so 3xx never showed up.
var fuzzClient = &http.Client{
	Timeout:   probeClient.Timeout,
	Transport: probeClient.Transport,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// fuzzBase fuzzes one base URL and returns the directory-like paths worth
// recursing into. Request pacing is handled by the shared per-host throttle
// (through fuzzClient), so this only governs how many workers it spawns.
func (s FuzzSource) fuzzBase(ctx context.Context, c *core.Collector, base string, words []string) []string {
	// Calibrate twice against random paths to learn the soft-404 signature.
	s1, l1, _, _ := s.probe(ctx, base+"/"+randToken())
	s2, l2, _, _ := s.probe(ctx, base+"/"+randToken())
	softStatus := s1
	softLen := l1
	stableSoft := s1 == s2 && math.Abs(float64(l1-l2)) < 64
	if !stableSoft {
		// Soft-404 size is unstable (dynamic page); rely on status + markers only.
		softLen = -1
	}

	conc := s.Cfg.MaxConcurrent
	if conc <= 0 {
		conc = 16
	}

	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var hits []fuzzHit

	// Report sub-progress as words are probed, so the scan bar keeps moving
	// instead of sitting frozen on "fuzz" for the whole wordlist. Emit at most
	// ~100 times per base (plus the final one), to avoid flooding the UI.
	total := len(words)
	step := total / 100
	if step < 1 {
		step = 1
	}
	var probed atomic.Int64

	for _, word := range words {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(word string) {
			defer wg.Done()
			defer func() { <-sem }()
			defer core.Recover(c)
			defer func() {
				if v := int(probed.Add(1)); v%step == 0 || v == total {
					c.Progress(v, total)
				}
			}()
			if ctx.Err() != nil {
				return
			}
			target := base + "/" + word
			status, size, body, location := s.probe(ctx, target)
			if !s.filter.Allows(status) {
				return
			}
			// Reject soft-404s that return a "not found" page with HTTP 200/etc.
			if looksNotFound(body) {
				return
			}
			// Reject responses matching the calibrated soft-404 signature.
			if status == softStatus && softLen >= 0 && math.Abs(float64(size-softLen)) < tolerance(softLen) {
				return
			}
			mu.Lock()
			hits = append(hits, fuzzHit{url: target, word: word, status: status, size: size, title: pageTitle(body), location: location})
			mu.Unlock()
		}(word)
	}
	wg.Wait()

	// Wildcard-host guard: if a large fraction of paths "matched", the host
	// answers everything the same way — suppress to avoid a flood of noise.
	threshold := len(words) / 5
	if threshold < 120 {
		threshold = 120
	}
	if len(hits) > threshold {
		c.Log(core.LogWarn, fmt.Sprintf("%s → %d совпадений: похоже на wildcard/soft-404 хост, результаты скрыты", base, len(hits)))
		return nil
	}

	baseID := graph.NodeID(graph.NodeURL, base)
	var dirs []string
	for _, h := range hits {
		props := map[string]any{
			"status": h.status, "size": h.size, "title": h.title, "source": "fuzz",
		}
		if h.location != "" {
			props["location"] = h.location
		}
		id := c.Node(graph.NodeURL, h.url, "/"+h.word, props)
		c.Edge(baseID, id, "path")
		if isDirHit(h) {
			dirs = append(dirs, h.url)
		}
	}
	c.Log(core.LogInfo, fmt.Sprintf("%s → путей: %d", base, len(hits)))
	return dirs
}

// isDirHit reports whether a hit looks like a directory worth fuzzing inside:
// the server redirected the path to its trailing-slash form, or the path has
// no file extension and returned a "there's something here" status.
func isDirHit(h fuzzHit) bool {
	if isDirRedirect(h.url, h.location) {
		return true
	}
	if h.status == 200 || h.status == 403 {
		seg := h.word
		if i := strings.LastIndexByte(seg, '/'); i >= 0 {
			seg = seg[i+1:]
		}
		return seg != "" && !strings.Contains(seg, ".")
	}
	return false
}

// isDirRedirect is true when location is hitURL with a trailing slash added on
// the same host (the classic "/foo" → "/foo/" directory redirect).
func isDirRedirect(hitURL, location string) bool {
	if location == "" {
		return false
	}
	u, err := neturl.Parse(hitURL)
	if err != nil {
		return false
	}
	l, err := u.Parse(location)
	if err != nil {
		return false
	}
	return strings.EqualFold(l.Host, u.Host) &&
		strings.HasSuffix(l.Path, "/") &&
		strings.TrimRight(l.Path, "/") == strings.TrimRight(u.Path, "/")
}

func tolerance(softLen int) float64 {
	t := float64(softLen) * 0.05
	if t < 80 {
		t = 80
	}
	return t
}

// probe GETs a URL (without following redirects) and returns status, body
// size, a capped body copy and, for 3xx, the absolute redirect target.
func (s FuzzSource) probe(ctx context.Context, url string) (status, size int, body []byte, location string) {
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, nil, ""
	}
	req.Header.Set("User-Agent", s.Cfg.HTTPUserAgent)
	resp, err := fuzzClient.Do(req)
	if err != nil {
		return 0, 0, nil, ""
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc, err := resp.Location(); err == nil {
			location = loc.String()
		}
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	return resp.StatusCode, len(b), b, location
}

func looksNotFound(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	lower := strings.ToLower(string(body[:min(len(body), 8192)]))
	title := strings.ToLower(pageTitle(body))
	if strings.Contains(title, "not found") || strings.Contains(title, "404") {
		return true
	}
	for _, m := range notFoundMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func pageTitle(body []byte) string {
	if m := fuzzTitleRe.FindSubmatch(body); m != nil {
		return html(string(m[1]))
	}
	return ""
}

func randToken() string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 16)
	for i := range b {
		b[i] = chars[rand.Intn(len(chars))]
	}
	return "zz" + string(b) + "zz"
}

package recon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"osint-forge/internal/config"
	"osint-forge/internal/core"
	"osint-forge/internal/graph"
)

// waybackLimit caps how many archived URLs reach the graph, to keep it legible.
// waybackFetch is how many distinct URLs are pulled from the archive to choose
// them from: the CDX API returns URLs in alphabetical order, so taking only the
// first 60 used to yield nothing but junk like "/!", "/!!!" and "/$".
const (
	waybackLimit = 60
	waybackFetch = 1500
	// waybackPerPath keeps one endpoint with many query variants
	// (/search?q=a, /search?q=b, …) from filling the whole quota.
	waybackPerPath = 2
	// waybackPerDir keeps one directory (/wp-admin/*.php) from doing the same.
	waybackPerDir = 4
)

// htmlEntity matches an HTML-escaped character left in a URL scraped from
// markup: "&amp;", "&lt;", "&quot=" (the ";" was eaten as a separator)…
var htmlEntity = regexp.MustCompile(`(?i)&(amp|lt|gt|quot|apos|nbsp|#x?[0-9a-f]+)[;=&]`)

// WaybackSource pulls historical URLs for the target domain from the Internet
// Archive's CDX API (keyless). These reveal old endpoints and paths worth
// reviewing.
type WaybackSource struct {
	Cfg config.Config
	// Endpoint overrides the CDX API URL (tests).
	Endpoint string
}

func (WaybackSource) Name() string                  { return "wayback" }
func (WaybackSource) Stage() core.Stage             { return core.StageEnrich }
func (WaybackSource) Applicable(t core.Target) bool { return t.Domain != "" }

// plausibleArchivedURL filters out the broken/payload URLs the archive often
// holds (XSS payloads, truncated HTML fragments, control chars, scraped "#!"
// links) so they don't flood the graph. A usable URL parses cleanly and its
// decoded path+query has no whitespace, quotes, angle brackets, HTML entities
// or other markup characters.
func plausibleArchivedURL(u string) bool {
	if u == "" || len(u) > 512 {
		return false
	}
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" {
		return false
	}
	// HTML entities: the URL was scraped out of markup ("…&lt;/a&gt;").
	low := strings.ToLower(u)
	// "%25" is a double-encoded "%": an already-encoded URL encoded again.
	if htmlEntity.MatchString(u) || strings.Contains(low, "%25") {
		return false
	}
	// Decode %xx so payloads hidden behind encoding are caught too.
	decoded := p.Path
	// PathUnescape, not QueryUnescape: a literal "+" (search?q=a+b) must not
	// turn into a space and get an ordinary URL rejected; payload spaces
	// arrive as %20 and are still decoded.
	if q, err := url.PathUnescape(p.RawQuery); err == nil {
		decoded += q
	} else {
		decoded += p.RawQuery
	}
	if dp, err := url.PathUnescape(p.Path); err == nil {
		decoded = dp + decoded[len(p.Path):]
	}
	const bad = " \"'<>{}|\\^`"
	for _, r := range decoded {
		// Curly quotes and symbols (’ ” ❯ ■) come from scraped prose, not paths.
		if r < 0x20 || strings.ContainsRune(bad, r) || unicode.IsSpace(r) || !unicode.IsPrint(r) || r == utf8.RuneError ||
			unicode.In(r, unicode.Pi, unicode.Pf, unicode.So) {
			return false
		}
	}
	// "/!foo", "/$", "/@x": fragments of "#!" links and template junk, not paths.
	if seg := strings.TrimPrefix(p.Path, "/"); seg != "" && strings.ContainsRune("!$@*,;()[]+", rune(seg[0])) {
		return false
	}
	// "//x" (an empty segment), "*" (a pattern from docs), "/.,…" / "/.*":
	// a dot-file starts with a letter (.env, .git, .well-known), not punctuation.
	if strings.Contains(p.Path, "//") || strings.Contains(p.Path, "*") {
		return false
	}
	if seg := strings.TrimPrefix(p.Path, "/"); len(seg) > 1 && seg[0] == '.' && !isAlnum(seg[1]) {
		return false
	}
	return true
}

func isAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// normalizeArchivedURL makes equal URLs compare equal: lower-case scheme and
// host, no default port (http://x:80/ == http://x/), no fragment. The second
// result is false when the URL is not on the target domain or a subdomain.
func normalizeArchivedURL(raw, domain string) (string, bool) {
	p, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	p.Scheme = strings.ToLower(p.Scheme)
	host := strings.ToLower(p.Hostname())
	port := p.Port()
	if (p.Scheme == "http" && port == "80") || (p.Scheme == "https" && port == "443") {
		port = ""
	}
	if host != domain && !strings.HasSuffix(host, "."+domain) {
		return "", false
	}
	p.Host = host
	if port != "" {
		p.Host = net.JoinHostPort(host, port)
	}
	p.Fragment, p.RawFragment = "", ""
	if p.Path == "" {
		p.Path = "/"
	}
	return p.String(), true
}

var (
	// Endpoints that execute code or hold data: the useful part of an archive.
	interestingExt = map[string]int{
		".php": 3, ".asp": 3, ".aspx": 3, ".jsp": 3, ".do": 3, ".action": 3, ".cgi": 3, ".pl": 3,
		".json": 3, ".xml": 2, ".js": 2, ".txt": 2, ".env": 5, ".bak": 5, ".old": 4, ".sql": 5,
		".zip": 4, ".tar": 4, ".gz": 4, ".7z": 4, ".rar": 4, ".conf": 4, ".config": 4, ".cfg": 4,
		".yml": 4, ".yaml": 4, ".ini": 4, ".log": 4, ".db": 4, ".sqlite": 4, ".swp": 4, ".git": 5,
		".wsdl": 3, ".asmx": 3, ".svc": 3, ".pdf": 1, ".doc": 2, ".docx": 2, ".xls": 2, ".xlsx": 2, ".csv": 2,
	}
	// Static assets say little about the attack surface.
	boringExt = map[string]bool{
		".css": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".ico": true,
		".webp": true, ".bmp": true, ".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".otf": true,
		".mp4": true, ".mp3": true, ".webm": true, ".avi": true, ".mov": true,
	}
	interestingWords = []string{
		"api", "admin", "login", "logon", "signin", "auth", "oauth", "token", "upload", "config", "debug",
		"internal", "graphql", "swagger", "openapi", "backup", "dump", "export", "download", "redirect",
		"callback", "reset", "password", "account", "user", "dashboard", "console", "manage", "test", "dev",
		"staging", "private", "secret", "wp-admin", "wp-json", "phpmyadmin", ".git", ".env", "server-status",
	}
)

// archivedScore ranks an archived URL by how useful it is for testing.
func archivedScore(u *url.URL) int {
	score := 0
	if u.RawQuery != "" {
		score += 3 + strings.Count(u.RawQuery, "&") // parameters = input to test
	}
	ext := strings.ToLower(path.Ext(u.Path))
	if boringExt[ext] {
		score -= 5
	}
	score += interestingExt[ext]
	lp := strings.ToLower(u.Path)
	for _, w := range interestingWords {
		if strings.Contains(lp, w) {
			score += 2
			break
		}
	}
	if u.Path == "/" && u.RawQuery == "" {
		score -= 2 // the home page is probed anyway
	}
	return score
}

// pickArchived dedupes, filters and ranks archived URLs and returns at most
// limit of them, most useful first.
func pickArchived(raw []string, domain string, limit int) []string {
	type cand struct {
		u     string
		score int
	}
	seen := map[string]bool{}
	var list []cand
	for _, r := range raw {
		r = strings.TrimSpace(r)
		if !plausibleArchivedURL(r) {
			continue
		}
		n, ok := normalizeArchivedURL(r, domain)
		if !ok || seen[n] {
			continue
		}
		seen[n] = true
		pu, _ := url.Parse(n)
		list = append(list, cand{n, archivedScore(pu)})
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].score != list[j].score {
			return list[i].score > list[j].score
		}
		return list[i].u < list[j].u
	})
	perPath, perDir := map[string]int{}, map[string]int{}
	var out []string
	for _, c := range list {
		if len(out) >= limit {
			break
		}
		pu, _ := url.Parse(c.u)
		key, dir := pu.Host+pu.Path, pu.Host+path.Dir(pu.Path)
		// Top-level files (/login.php, /.env, /backup.sql) are all different
		// endpoints: only deeper directories are capped.
		capped := path.Dir(pu.Path) != "/" && perDir[dir] >= waybackPerDir
		if perPath[key] >= waybackPerPath || capped {
			continue
		}
		perPath[key]++
		perDir[dir]++
		out = append(out, c.u)
	}
	return out
}

// waybackInteresting selects, server-side, URLs that look like endpoints. The
// archive lists URLs alphabetically, so on a big domain the general query can
// return nothing but "%…"/"!…" junk; this one finds the useful URLs wherever
// they sort.
const waybackInteresting = `original:.*(\.php|\.aspx?|\.jsp|\.do|\.action|\.cgi|\.json|\.xml|\.env|\.bak|\.old|\.sql|\.zip|\.conf|\.config|\.ya?ml|\.log|/api/|/admin|/graphql|/swagger|login|signin|auth|upload|config|backup|debug|\?).*`

// cdx runs one CDX query and returns the "original" column.
func (s WaybackSource) cdx(ctx context.Context, domain string, extraFilter string) ([]string, error) {
	q := url.Values{
		"url":      {domain + "/*"},
		"output":   {"json"},
		"fl":       {"original"},
		"collapse": {"urlkey"},
		"limit":    {fmt.Sprint(waybackFetch)},
		// Pages that were 404/5xx when archived and images/fonts are noise.
		"filter": {"!statuscode:[45]..", "!mimetype:(image|font)/.*"},
	}
	if extraFilter != "" {
		q.Add("filter", extraFilter)
	}
	// HTTPS: the cleartext endpoint leaked the target domain on the wire.
	endpoint := s.Endpoint
	if endpoint == "" {
		endpoint = "https://web.archive.org/cdx/search/cdx"
	}
	// CDX returns a JSON array of arrays; the first row is the header.
	var rows [][]string
	if err := getJSON(ctx, s.Cfg, endpoint+"?"+q.Encode(), nil, &rows); err != nil {
		return nil, err
	}
	var out []string
	for i, row := range rows {
		if i == 0 || len(row) == 0 { // skip header
			continue
		}
		out = append(out, row[0])
	}
	return out, nil
}

func (s WaybackSource) Run(ctx context.Context, c *core.Collector) error {
	domain := c.Target.Domain
	// Both queries at once; either one alone is still a usable result.
	var (
		wg               sync.WaitGroup
		general, endpts  []string
		errGeneral, errE error
	)
	wg.Add(2)
	go func() { defer wg.Done(); general, errGeneral = s.cdx(ctx, domain, "") }()
	go func() { defer wg.Done(); endpts, errE = s.cdx(ctx, domain, waybackInteresting) }()
	wg.Wait()
	if errGeneral != nil && errE != nil {
		return fmt.Errorf("wayback: %w", errGeneral)
	}
	if errGeneral != nil || errE != nil {
		c.Log(core.LogWarn, fmt.Sprintf("wayback: один из запросов к архиву не удался (%v) — используется второй", errors.Join(errGeneral, errE)))
	}
	raw := append(endpts, general...)
	picked := pickArchived(raw, domain, waybackLimit)

	domID := graph.NodeID(graph.NodeDomain, domain)
	for _, u := range picked {
		id := c.Node(graph.NodeURL, u, u, map[string]any{"source": "wayback", "archived": true})
		c.Edge(domID, id, "archived")
	}
	c.Log(core.LogInfo, fmt.Sprintf("архивных URL: %d (отобрано самых полезных из %d в архиве)", len(picked), len(raw)))
	c.Flush()
	return nil
}

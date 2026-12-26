package scan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	stdhtml "html"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/graph"
)

// HTTPSource probes discovered hosts over HTTP/HTTPS, recording the live URL,
// status, page title and detected technologies.
type HTTPSource struct {
	Cfg    config.Config
	filter StatusFilter
}

func (HTTPSource) Name() string                { return "http-probe" }
func (HTTPSource) Stage() core.Stage           { return core.StageProbe }
func (HTTPSource) Applicable(core.Target) bool { return true }

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
var (
	metaRe        = regexp.MustCompile(`(?is)<meta\s[^>]*>`)
	metaGenRe     = regexp.MustCompile(`(?i)\sname\s*=\s*["']?generator["'\s/>]`)
	metaContentRe = regexp.MustCompile(`(?is)\scontent\s*=\s*(?:"([^"]+)"|'([^']+)')`)
)

// generator returns the content of <meta name="generator">, whatever the order
// of its attributes.
func generator(body []byte) string {
	for _, tag := range metaRe.FindAll(body, -1) {
		if !metaGenRe.Match(tag) {
			continue
		}
		if m := metaContentRe.FindSubmatch(tag); m != nil {
			return html(string(m[1]) + string(m[2]))
		}
	}
	return ""
}

var emailRe = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)

// maxEmailsPerPage caps harvested emails per page.
const maxEmailsPerPage = 15

// scopeCtxKey carries the scan's scope check on request contexts, so the shared
// http client can refuse to follow a redirect to an out-of-scope host.
type scopeCtxKey struct{}

// withScope attaches the collector's scope guard to ctx. Every active source
// derives its request contexts from it.
func withScope(ctx context.Context, c *core.Collector) context.Context {
	return context.WithValue(ctx, scopeCtxKey{}, c.InScope)
}

// originCtxKey carries a hostname -> IP override map on the scan context.
type originCtxKey struct{}

// WithOrigin attaches an origin-IP override map (lowercased host -> IP) to ctx.
// When a request's host matches, the TCP connection is sent to that IP instead
// of the resolved address, while the Host header and TLS SNI keep the original
// name — the standard way to reach an origin directly behind a CDN/WAF
// (e.g. Cloudflare) during an authorized assessment. Empty map: ctx unchanged.
func WithOrigin(ctx context.Context, origins map[string]string) context.Context {
	if len(origins) == 0 {
		return ctx
	}
	m := make(map[string]string, len(origins))
	for host, ip := range origins {
		host, ip = strings.ToLower(strings.TrimSpace(host)), strings.TrimSpace(ip)
		if host != "" && ip != "" {
			m[host] = ip
		}
	}
	if len(m) == 0 {
		return ctx
	}
	return context.WithValue(ctx, originCtxKey{}, m)
}

// OriginFromContext returns the origin-IP override map attached by WithOrigin,
// or nil if none is set. It is the single reader of the context key, used by
// the dialer and by callers that need to confirm the override is wired onto a
// scan's context.
func OriginFromContext(ctx context.Context) map[string]string {
	m, _ := ctx.Value(originCtxKey{}).(map[string]string)
	return m
}

// originDialer wraps scopedDialer. When the scan context carries an origin
// override (WithOrigin) and the dialed host matches, the connection is
// redirected to the mapped IP, keeping the original port. The request's Host
// header and TLS ServerName are set from the URL, not the dial address, so the
// origin still receives the real hostname. The scope guard still runs on the
// address actually dialed, so a private/local origin stays blocked unless it is
// explicitly in scope.
func originDialer(timeout time.Duration) func(context.Context, string, string) (net.Conn, error) {
	base := scopedDialer(timeout)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if m := OriginFromContext(ctx); len(m) > 0 {
			if host, port, err := net.SplitHostPort(address); err == nil {
				if ip := m[strings.ToLower(host)]; ip != "" {
					address = net.JoinHostPort(ip, port)
				}
			}
		}
		return base.DialContext(ctx, network, address)
	}
}

// errLocalAddress: a name of the target leads to this computer or its network.
var errLocalAddress = errors.New("локальный адрес вне области сканирования")

// scopedDialer connects anywhere except to local addresses outside the scope of
// the scan in the context. Names are resolved at the last moment, so checking
// the host name beforehand is not enough: "localhost.example.com" may point at
// the user's own machine.
func scopedDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, ControlContext: func(ctx context.Context, _, address string, _ syscall.RawConn) error {
		allow, ok := ctx.Value(scopeCtxKey{}).(func(string) bool)
		if !ok {
			return nil
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if i := strings.IndexByte(host, '%'); i >= 0 { // fe80::1%eth0
			host = host[:i]
		}
		if ip := net.ParseIP(host); ip != nil && core.IsLocalIP(ip) && !allow(ip.String()) {
			return errLocalAddress
		}
		return nil
	}}
}

// baseTransport is the raw transport shared by every target-facing client. TLS
// validation is skipped because recon targets often use self-signed or
// mismatched certs and we still want to fingerprint them. The injector uses it
// directly (pacing itself through activeThrottle) so its timing measurements
// are not polluted by the throttle's pre-request sleep.
var baseTransport = &http.Transport{
	DialContext:       originDialer(10 * time.Second),
	TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
	DisableKeepAlives: true,
}

// probeClient is the pooled client for recon/web sources. Its transport is
// wrapped by the shared per-host throttle, so every request it (and fuzzClient)
// makes is paced and backs off when the host pushes back.
var probeClient = &http.Client{
	Timeout:   15 * time.Second,
	Transport: &throttleTransport{base: baseTransport},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return http.ErrUseLastResponse
		}
		// Stay inside the scope: an in-scope host redirecting to another
		// organisation's server must not make us request that server. The 3xx
		// itself is returned (and recorded with its Location).
		if allow, ok := req.Context().Value(scopeCtxKey{}).(func(string) bool); ok && !allow(req.URL.Hostname()) {
			return http.ErrUseLastResponse
		}
		return nil
	},
}

// Page is a fetched HTTP response surfaced to the UI ("view HTML").
type Page struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Server string `json:"server"`
	Title  string `json:"title"`
	Body   string `json:"body"`
}

// FetchPage performs a single GET and returns status, server, title and the
// (size-capped) response body. Used by the detail panel to show a node's page.
func FetchPage(ctx context.Context, userAgent, rawurl string) (Page, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawurl, nil)
	if err != nil {
		return Page{}, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := probeClient.Do(req)
	if err != nil {
		return Page{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10)) // 256KB
	p := Page{URL: rawurl, Status: resp.StatusCode, Server: resp.Header.Get("Server"), Body: string(body)}
	if m := titleRe.FindSubmatch(body); m != nil {
		p.Title = html(string(m[1]))
	}
	return p, nil
}

func (s HTTPSource) Run(ctx context.Context, c *core.Collector) error {
	ctx = withScope(ctx, c)
	s.filter = ParseStatusFilter(s.Cfg.StatusCodes) // local copy; seen by probe goroutines
	hosts := map[string]graph.NodeType{}
	if c.Target.Domain != "" {
		hosts[c.Target.Domain] = graph.NodeDomain
	}
	for _, h := range c.ListByType(graph.NodeSubdomain) {
		hosts[h] = graph.NodeSubdomain
	}
	for _, ip := range c.ListByType(graph.NodeIP) {
		hosts[ip] = graph.NodeIP
	}

	conc := s.Cfg.MaxConcurrent
	if conc <= 0 {
		conc = 16
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup

	for host, ht := range hosts {
		if !c.InScope(host) || ctx.Err() != nil {
			continue
		}
		for _, scheme := range []string{"https", "http"} {
			wg.Add(1)
			sem <- struct{}{}
			go func(host string, ht graph.NodeType, scheme string) {
				defer wg.Done()
				defer func() { <-sem }()
				defer core.Recover(c)
				s.probe(ctx, c, host, "", graph.NodeID(ht, host), scheme)
			}(host, ht, scheme)
		}
	}
	wg.Wait()
	c.Flush()
	return nil
}

// probe GETs scheme://host[:port] and records the response as a URL node linked
// to parentID (the host node, or the port node for non-standard ports).
func (s HTTPSource) probe(ctx context.Context, c *core.Collector, host, port, parentID, scheme string) {
	url := scheme + "://" + urlHost(host)
	if port != "" {
		url += ":" + port
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", s.Cfg.HTTPUserAgent)
	resp, err := probeClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	// Only record responses whose status passes the user's status-code filter
	// (default excludes 404). Keeps noise like missing root pages off the graph.
	if !s.filter.Allows(resp.StatusCode) {
		return
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10)) // 512KB

	title := ""
	if m := titleRe.FindSubmatch(body); m != nil {
		title = html(string(m[1]))
	}

	hostID := parentID
	props := map[string]any{
		"status": resp.StatusCode,
		"title":  title,
		"server": resp.Header.Get("Server"),
	}
	if missing := missingSecurityHeaders(resp.Header); len(missing) > 0 {
		props["missing_security_headers"] = missing
	}
	if scheme == "https" {
		props["https"] = true
	}
	if vendor, waf := detectCDN(resp.Header); vendor != "" || waf {
		if vendor != "" {
			props["cdn"] = vendor
		}
		if waf {
			props["waf"] = true
		}
	}
	// Record where redirects ultimately landed (useful for apex→www, http→https).
	if resp.Request != nil && resp.Request.URL != nil {
		if final := resp.Request.URL.String(); final != "" && final != url {
			props["final_url"] = final
		}
	}
	// A redirect that was not followed (out of scope / too many hops).
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc, err := resp.Location(); err == nil {
			props["location"] = loc.String()
		}
	}
	if s.Cfg.FaviconHash {
		if h, ok := s.favicon(ctx, url); ok {
			props["favicon_hash"] = h // pivot on Shodan http.favicon.hash:<h>
		}
	}
	urlID := c.Node(graph.NodeURL, url, url, props)
	c.Edge(hostID, urlID, "http")

	// One host may run several web servers: each port has its own certificate and
	// versions. The standard ports share the plain host name.
	endpoint := host
	if port != "" {
		endpoint = host + ":" + port
	}

	// TLS certificate details (only present on https responses).
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		certHost, certFor := hostID, endpoint
		// After a redirect the certificate is the one of the final host.
		if u := resp.Request.URL; scheme != "https" || !strings.EqualFold(u.Host, req.URL.Host) {
			certFor = u.Hostname()
			if id, ok := c.Find(certFor); ok {
				certHost = id
			}
			if p := u.Port(); p != "" && p != "443" {
				certFor += ":" + p
			}
		}
		s.addCert(c, certHost, certFor, resp.TLS.PeerCertificates[0])
	}

	for _, tech := range detectTech(resp.Header, body) {
		tID := c.Node(graph.NodeTech, tech, tech, nil)
		c.Edge(urlID, tID, "has_technology")
	}
	// Turn version-bearing fingerprints (Server: nginx/1.18.0, X-Powered-By:
	// PHP/7.4, <meta generator="WordPress 6.2">) into service nodes so the CVE
	// engine can match them even when nmap never ran. Without this, a web-only
	// target with a known server version produced no CVEs at all.
	for _, raw := range techVersionCandidates(resp.Header, body) {
		if product, version, ok := parseProductVersion(raw); ok {
			key := "web:" + endpoint + ":" + strings.ToLower(product)
			label := strings.TrimSpace(product+" "+version) + " (web)"
			sID := c.Node(graph.NodeService, key, label, map[string]any{
				"name": strings.ToLower(product), "product": product, "version": version,
				"cpe": "", "source": "http-header", "host": host,
			})
			c.Edge(urlID, sID, "runs_service")
		}
	}
	for _, email := range harvestEmails(body) {
		eID := c.Node(graph.NodeEmail, email, email, nil)
		c.Edge(urlID, eID, "mentions")
	}
	c.Log(core.LogInfo, fmt.Sprintf("%s → %d %q", url, resp.StatusCode, title))
	c.Flush()
}

// favicon fetches /favicon.ico and returns its Shodan-style mmh3 hash.
func (s HTTPSource) favicon(ctx context.Context, base string) (int32, bool) {
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, base+"/favicon.ico", nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("User-Agent", s.Cfg.HTTPUserAgent)
	resp, err := probeClient.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		return 0, false // a catch-all page is not an icon
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if len(body) == 0 {
		return 0, false
	}
	return faviconHash(body), true
}

// addCert records the leaf TLS certificate and expands its SAN hostnames that
// belong to the target domain into subdomain nodes (certs often leak internal
// hostnames).
func (s HTTPSource) addCert(c *core.Collector, hostID, host string, cert *x509.Certificate) {
	issuer := cert.Issuer.CommonName
	if issuer == "" && len(cert.Issuer.Organization) > 0 {
		issuer = cert.Issuer.Organization[0]
	}
	certID := c.Node(graph.NodeCert, host, "cert: "+cert.Subject.CommonName, map[string]any{
		"subject_cn": cert.Subject.CommonName,
		"issuer":     issuer,
		"expires":    cert.NotAfter.Format("2006-01-02"),
		"sans":       cert.DNSNames,
	})
	c.Edge(hostID, certID, "issued_cert")

	dom := c.Target.Domain
	for _, san := range cert.DNSNames {
		san = strings.ToLower(strings.TrimPrefix(san, "*."))
		if dom == "" || !(san == dom || strings.HasSuffix(san, "."+dom)) {
			continue
		}
		sID := c.Node(graph.NodeSubdomain, san, san, map[string]any{"via": "tls-san"})
		c.Edge(certID, sID, "san")
	}
}

// urlHost brackets a bare IPv6 address so the URL authority is valid
// (https://2606:4700::1 is malformed; https://[2606:4700::1] is correct).
func urlHost(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			return "[" + host + "]"
		}
	}
	return host
}

// securityHeaders lists the response headers a hardened site should set.
var securityHeaders = []string{
	"Strict-Transport-Security",
	"Content-Security-Policy",
	"X-Frame-Options",
	"X-Content-Type-Options",
	"Referrer-Policy",
	"Permissions-Policy",
}

// missingSecurityHeaders returns which recommended security headers are absent.
func missingSecurityHeaders(h http.Header) []string {
	var missing []string
	for _, name := range securityHeaders {
		if h.Get(name) == "" {
			missing = append(missing, name)
		}
	}
	return missing
}

// detectTech applies lightweight header/body signatures (a mini-Wappalyzer).
func detectTech(h http.Header, body []byte) []string {
	var techs []string
	add := func(t string) {
		if t != "" {
			techs = append(techs, t)
		}
	}
	add(h.Get("Server"))
	add(h.Get("X-Powered-By"))
	add(generator(body))
	b := strings.ToLower(string(body))
	switch {
	case strings.Contains(b, "/wp-content/"):
		add("WordPress")
	case strings.Contains(b, "window.__nuxt__"):
		add("Nuxt.js")
	case strings.Contains(b, "data-reactroot") || strings.Contains(b, "__next_data__"):
		add("React/Next.js")
	}
	if h.Get("X-Drupal-Cache") != "" {
		add("Drupal")
	}
	return dedupe(techs)
}

// productVersionRe extracts "name/1.2.3" or "name 1.2.3" style product+version
// pairs from server banners and meta generators. It requires a dotted numeric
// version so bare product names (which would match the whole CVE database) are
// ignored.
var productVersionRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9._+\- ]*?)[/ ]v?(\d+(?:\.\d+)+)`)

func parseProductVersion(s string) (product, version string, ok bool) {
	s = strings.TrimSpace(s)
	m := productVersionRe.FindStringSubmatch(s)
	if m == nil {
		return "", "", false
	}
	product = strings.TrimSpace(m[1])
	if product == "" {
		return "", "", false
	}
	return product, m[2], true
}

// techVersionCandidates gathers raw strings that may carry a product+version.
func techVersionCandidates(h http.Header, body []byte) []string {
	var out []string
	if v := h.Get("Server"); v != "" {
		out = append(out, v)
	}
	if v := h.Get("X-Powered-By"); v != "" {
		out = append(out, v)
	}
	if v := generator(body); v != "" {
		out = append(out, v)
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// assetExt ends file names that look like addresses: logo@2x.png, vue@3.4.min.js.
var assetExt = map[string]bool{"png": true, "jpg": true, "jpeg": true, "gif": true, "webp": true, "avif": true,
	"svg": true, "ico": true, "js": true, "mjs": true, "css": true, "map": true, "json": true, "woff": true}

// harvestEmails extracts up to maxEmailsPerPage unique email addresses, skipping
// obvious asset filenames that resemble emails.
func harvestEmails(body []byte) []string {
	matches := emailRe.FindAll(body, -1)
	var out []string
	seen := map[string]bool{}
	for _, m := range matches {
		e := strings.ToLower(string(m))
		// Skip values that are really image/asset names (e.g. logo@2x.png).
		if assetExt[e[strings.LastIndexByte(e, '.')+1:]] || seen[e] {
			continue
		}
		seen[e] = true
		out = append(out, e)
		if len(out) >= maxEmailsPerPage {
			break
		}
	}
	return out
}

// html turns the text of an element into plain one-line text.
func html(s string) string {
	return strings.Join(strings.Fields(stdhtml.UnescapeString(s)), " ")
}

// WebPortsSource probes HTTP(S) services the port scan found on non-standard
// ports (8080, 8443, 3000, …). HTTPSource only tries scheme://host (80/443) and
// runs concurrently with the port scan, so without this stage web apps on other
// ports never got a URL node, a status code, fuzzing or web checks.
type WebPortsSource struct{ Cfg config.Config }

func (WebPortsSource) Name() string                { return "http-ports" }
func (WebPortsSource) Stage() core.Stage           { return core.StageWeb }
func (WebPortsSource) Applicable(core.Target) bool { return true }

// webPortHints are ports treated as web even when the service name is unknown.
var webPortHints = map[string]bool{
	"81": true, "591": true, "3000": true, "4443": true, "5000": true, "7001": true,
	"8000": true, "8008": true, "8080": true, "8081": true, "8443": true, "8888": true,
	"9000": true, "9090": true, "9443": true,
}

// maybeWeb reports whether a service name leaves room for a web server. An
// unidentified service has to be asked: nmap says "unknown" (or just "ssl")
// for many real web apps, and skipping them lost every finding behind them.
func maybeWeb(service string) bool {
	switch service {
	case "", "unknown", "ssl", "ssl/unknown", "tcpwrapped":
		return true
	}
	return strings.Contains(service, "http")
}

func (s WebPortsSource) Run(ctx context.Context, c *core.Collector) error {
	ctx = withScope(ctx, c)
	h := HTTPSource{Cfg: s.Cfg}
	h.filter = ParseStatusFilter(s.Cfg.StatusCodes)

	conc := s.Cfg.MaxConcurrent
	if conc <= 0 {
		conc = 16
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	count := 0
	for _, key := range c.ListByType(graph.NodePort) {
		// key: "<ip>:<port>/<proto>" (ip may be IPv6, so split on the LAST ':').
		hp, proto, _ := strings.Cut(key, "/")
		if proto != "tcp" {
			continue
		}
		i := strings.LastIndex(hp, ":")
		if i <= 0 {
			continue
		}
		ip, port := hp[:i], hp[i+1:]
		if port == "80" || port == "443" {
			continue // already covered by HTTPSource
		}
		n, ok := c.GetNode(graph.NodePort, key)
		if !ok {
			continue
		}
		svc, _ := n.Props["service"].(string)
		if !maybeWeb(strings.ToLower(svc)) && !webPortHints[port] {
			continue
		}
		if !c.InScope(ip) {
			continue
		}
		portID := graph.NodeID(graph.NodePort, key)
		for _, scheme := range []string{"https", "http"} {
			wg.Add(1)
			count++
			sem <- struct{}{}
			go func(ip, port, scheme string) {
				defer wg.Done()
				defer func() { <-sem }()
				defer core.Recover(c)
				if ctx.Err() == nil {
					h.probe(ctx, c, ip, port, portID, scheme)
				}
			}(ip, port, scheme)
		}
	}
	wg.Wait()
	c.Flush()
	if count > 0 {
		c.Log(core.LogInfo, fmt.Sprintf("проверено веб-портов: %d", count/2))
	}
	return nil
}

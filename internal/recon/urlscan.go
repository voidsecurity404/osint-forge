package recon

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"osint-forge/internal/config"
	"osint-forge/internal/core"
	"osint-forge/internal/graph"
)

// URLScanSource searches urlscan.io's public scan archive for pages on the
// target domain: it yields subdomains and real URLs (with their path) that
// someone already scanned. Works keyless (lower rate limit); an API key
// raises the limit. Nothing is sent to the target.
type URLScanSource struct {
	Cfg  config.Config
	Base string // test hook; "" = https://urlscan.io
}

func (URLScanSource) Name() string                  { return "urlscan" }
func (URLScanSource) Stage() core.Stage             { return core.StageDiscovery }
func (URLScanSource) Applicable(t core.Target) bool { return t.Domain != "" }

const urlscanMaxURLs = 300

func (s URLScanSource) Run(ctx context.Context, c *core.Collector) error {
	base := s.Base
	if base == "" {
		base = "https://urlscan.io"
	}
	domain := c.Target.Domain
	q := url.QueryEscape("domain:" + domain)
	u := fmt.Sprintf("%s/api/v1/search/?q=%s&size=1000", base, q)
	var headers map[string]string
	if s.Cfg.URLScanKey != "" {
		headers = map[string]string{"API-Key": s.Cfg.URLScanKey}
	}
	var resp struct {
		Results []struct {
			Page struct {
				Domain string `json:"domain"`
				URL    string `json:"url"`
			} `json:"page"`
			Task struct {
				URL string `json:"url"`
			} `json:"task"`
		} `json:"results"`
	}
	if err := getJSON(ctx, s.Cfg, u, headers, &resp); err != nil {
		if strings.Contains(err.Error(), "HTTP 429") {
			c.Log(core.LogWarn, "urlscan: лимит запросов (HTTP 429) — попробуйте позже или добавьте ключ API")
			return nil
		}
		return fmt.Errorf("urlscan: %w", err)
	}

	domID := graph.NodeID(graph.NodeDomain, domain)
	inDomain := func(h string) bool { return h == domain || strings.HasSuffix(h, "."+domain) }
	hosts, urls := map[string]bool{}, map[string]bool{}
	for _, r := range resp.Results {
		for _, raw := range []string{r.Page.URL, r.Task.URL} {
			p, err := url.Parse(strings.TrimSpace(raw))
			if err != nil || (p.Scheme != "http" && p.Scheme != "https") {
				continue
			}
			h := strings.ToLower(p.Hostname())
			if !inDomain(h) {
				continue
			}
			hosts[h] = true
			// Keep URLs with a real path or query: those are endpoints worth a look.
			if (p.Path != "" && p.Path != "/") || p.RawQuery != "" {
				p.Fragment = ""
				urls[p.String()] = true
			}
		}
		if h := strings.ToLower(r.Page.Domain); inDomain(h) {
			hosts[h] = true
		}
	}

	for h := range hosts {
		if h == domain {
			continue
		}
		id := c.Node(graph.NodeSubdomain, h, h, map[string]any{"via": "urlscan"})
		c.Edge(domID, id, "subdomain")
	}
	n := 0
	for raw := range urls {
		if n >= urlscanMaxURLs {
			break
		}
		p, _ := url.Parse(raw)
		host := strings.ToLower(p.Hostname())
		id := c.Node(graph.NodeURL, raw, p.Path, map[string]any{"source": "urlscan", "discovered": true})
		c.Edge(c.HostID(host), id, "url")
		n++
	}
	c.Log(core.LogInfo, fmt.Sprintf("urlscan: хостов %d, URL %d (из %d сканов)", len(hosts), n, len(resp.Results)))
	c.Flush()
	return nil
}

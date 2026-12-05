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

// VTSubdomainsSource lists the target's subdomains known to VirusTotal
// (passive DNS + crawled URLs). Requires a VirusTotal API key.
type VTSubdomainsSource struct {
	Cfg  config.Config
	Base string // test hook; "" = https://www.virustotal.com
}

func (VTSubdomainsSource) Name() string      { return "virustotal" }
func (VTSubdomainsSource) Stage() core.Stage { return core.StageDiscovery }
func (s VTSubdomainsSource) Applicable(t core.Target) bool {
	return t.Domain != "" && s.Cfg.VirusTotalKey != ""
}

// vtMaxPages bounds the cursor walk: the free API allows 4 requests/minute.
const vtMaxPages = 4

func (s VTSubdomainsSource) Run(ctx context.Context, c *core.Collector) error {
	base := s.Base
	if base == "" {
		base = "https://www.virustotal.com"
	}
	domain := c.Target.Domain
	domID := graph.NodeID(graph.NodeDomain, domain)
	headers := map[string]string{"x-apikey": s.Cfg.VirusTotalKey}

	found, cursor := 0, ""
	for page := 0; page < vtMaxPages && ctx.Err() == nil; page++ {
		u := fmt.Sprintf("%s/api/v3/domains/%s/subdomains?limit=40", base, url.PathEscape(domain))
		if cursor != "" {
			u += "&cursor=" + url.QueryEscape(cursor)
		}
		var resp struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
			Meta struct {
				Cursor string `json:"cursor"`
			} `json:"meta"`
		}
		if err := getJSON(ctx, s.Cfg, u, headers, &resp); err != nil {
			if strings.Contains(err.Error(), "HTTP 429") {
				c.Log(core.LogWarn, "virustotal: лимит запросов (HTTP 429) — получена только часть поддоменов")
				break
			}
			if page == 0 {
				return fmt.Errorf("virustotal: %w", err)
			}
			break
		}
		for _, d := range resp.Data {
			host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.ID), "."))
			if host == "" || host == domain || !strings.HasSuffix(host, "."+domain) {
				continue
			}
			id := c.Node(graph.NodeSubdomain, host, host, map[string]any{"via": "virustotal"})
			c.Edge(domID, id, "subdomain")
			found++
		}
		c.Flush()
		if resp.Meta.Cursor == "" {
			break
		}
		cursor = resp.Meta.Cursor
	}
	c.Log(core.LogInfo, fmt.Sprintf("virustotal: поддоменов %d", found))
	return nil
}

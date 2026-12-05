package recon

import (
	"context"
	"fmt"
	"net"
	"strings"

	"osint-forge/internal/config"
	"osint-forge/internal/core"
	"osint-forge/internal/graph"
)

// OTXSource queries AlienVault OTX passive DNS for hostnames and IPs
// historically associated with the target domain. The API needs a (free) key.
type OTXSource struct {
	Cfg      config.Config
	Endpoint string // overrides https://otx.alienvault.com (tests)
}

func (OTXSource) Name() string                  { return "otx" }
func (OTXSource) Stage() core.Stage             { return core.StageDiscovery }
func (OTXSource) Applicable(t core.Target) bool { return t.Domain != "" }

type otxPassiveDNS struct {
	PassiveDNS []struct {
		Hostname string `json:"hostname"`
		Address  string `json:"address"`
	} `json:"passive_dns"`
}

func (s OTXSource) Run(ctx context.Context, c *core.Collector) error {
	domain := c.Target.Domain
	// OTX answers 403 "Authentication required" without a key, so a keyless
	// request is not even sent: say what is missing instead of logging an error.
	if s.Cfg.OTXKey == "" {
		c.Log(core.LogInfo, "otx: пропущено — пассивному DNS OTX нужен бесплатный ключ API (Настройки → ключ AlienVault OTX)")
		return nil
	}
	endpoint := s.Endpoint
	if endpoint == "" {
		endpoint = "https://otx.alienvault.com"
	}
	url := fmt.Sprintf("%s/api/v1/indicators/domain/%s/passive_dns", endpoint, domain)
	var resp otxPassiveDNS
	if err := getJSON(ctx, s.Cfg, url, map[string]string{"X-OTX-API-KEY": s.Cfg.OTXKey}, &resp); err != nil {
		if strings.Contains(err.Error(), "HTTP 401") || strings.Contains(err.Error(), "HTTP 403") {
			return fmt.Errorf("otx: ключ API отклонён (проверьте ключ AlienVault OTX в настройках)")
		}
		// The keyless API rate-limits per IP: that is not a fault of the scan.
		if strings.Contains(err.Error(), "HTTP 429") {
			c.Log(core.LogWarn, "лимит запросов OTX (HTTP 429) — пассивный DNS в этот раз не получен, попробуйте позже")
			return nil
		}
		return fmt.Errorf("otx: %w", err)
	}

	domID := graph.NodeID(graph.NodeDomain, domain)
	seen := 0
	for _, r := range resp.PassiveDNS {
		if ctx.Err() != nil {
			break
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Hostname), "."))
		if host == "" || !(host == domain || strings.HasSuffix(host, "."+domain)) {
			continue
		}
		subID := c.Node(graph.NodeSubdomain, host, host, map[string]any{"via": "otx"})
		c.Edge(domID, subID, "subdomain")
		// Passive DNS is HISTORICAL: the address may have been reassigned to
		// someone else since, so it is linked but never marked as in-scope
		// (no MarkResolved) — only live resolution admits an IP for probing.
		if ip := net.ParseIP(strings.TrimSpace(r.Address)); ip != nil {
			ipID := c.Node(graph.NodeIP, ip.String(), ip.String(), nil)
			c.Edge(subID, ipID, "passive_dns")
		}
		seen++
	}
	c.Log(core.LogInfo, fmt.Sprintf("otx: записей пассивного DNS: %d", seen))
	c.Flush()
	return nil
}

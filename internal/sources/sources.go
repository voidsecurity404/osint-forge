// Package sources assembles the full source set for a scan. The web server and
// reconcli share it, so a new source is registered in exactly one place.
package sources

import (
	"osint-forge/internal/config"
	"osint-forge/internal/core"
	"osint-forge/internal/cve"
	"osint-forge/internal/recon"
	"osint-forge/internal/scan"
)

// Build returns every source for a scan. Active probing (nmap, portscan, http…)
// is only included when the user has asserted authorization (consent). CVE
// enrichment runs whenever the store is available (it is a no-op without
// discovered services).
func Build(cfg config.Config, consent bool, store *cve.Store) []core.Source {
	list := []core.Source{
		recon.DNSSource{},
		recon.WhoisSource{Cfg: cfg},
		recon.CrtShSource{Cfg: cfg},
		recon.ResolveSource{},
		recon.ReverseIPSource{Cfg: cfg},
		recon.ASNSource{Cfg: cfg},
		recon.WaybackSource{Cfg: cfg},
		recon.OTXSource{Cfg: cfg},
		recon.BruteforceSource{Cfg: cfg},
		recon.VTSubdomainsSource{Cfg: cfg},
		recon.URLScanSource{Cfg: cfg},
		recon.PermutationSource{Cfg: cfg},
		recon.ShodanSource{Cfg: cfg},
		recon.CensysSource{Cfg: cfg},
		recon.GitHubSource{Cfg: cfg},
		scan.ParamSource{Cfg: cfg},
	}
	if consent {
		list = append(list,
			scan.NmapSource{Cfg: cfg},
			scan.PortScanSource{Cfg: cfg},
			scan.HTTPSource{Cfg: cfg},
			scan.WebPortsSource{Cfg: cfg},
			scan.RobotsSource{Cfg: cfg},
			scan.FuzzSource{Cfg: cfg},
			scan.TLSSource{Cfg: cfg},
			scan.WebChecksSource{Cfg: cfg},
			scan.TakeoverSource{Cfg: cfg},
			scan.BuiltinChecksSource{Cfg: cfg},
			scan.NucleiSource{Cfg: cfg}, // optional: only if external nuclei is installed
			scan.ScreenshotSource{Cfg: cfg},
			scan.JSAnalyzeSource{Cfg: cfg},
			scan.BucketSource{Cfg: cfg}, // S3/GCS/Azure: referenced + guessed buckets
			recon.AXFRSource{Cfg: cfg},
			recon.HIBPSource{Cfg: cfg}, // reads emails harvested by the http probe
		)
	}
	if store != nil {
		list = append(list, cve.Source{
			Cfg:    cfg,
			Store:  store,
			Client: cve.NewClient(cfg.NVDKey, cfg.HTTPUserAgent),
		})
	}
	return list
}

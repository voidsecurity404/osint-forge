package report

import (
	"net/url"
	"sort"
	"strings"

	"osint-forge/internal/graph"
)

// URLList returns every http(s) URL in the graph, one per line, sorted — the
// input format of Burp ("Paste URLs"), ffuf, nuclei -l, httpx -l, etc.
// liveOnly keeps only URLs the scan actually requested (they carry a status).
func URLList(d graph.Delta, liveOnly bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range d.Nodes {
		if n.Type != graph.NodeURL {
			continue
		}
		if liveOnly {
			if s, ok := n.Props["status"]; !ok || s == nil {
				continue
			}
		}
		raw := strings.TrimPrefix(n.ID, string(graph.NodeURL)+":")
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		if !seen[raw] {
			seen[raw] = true
			out = append(out, raw)
		}
	}
	sort.Strings(out)
	return out
}

// Package risk ranks the scanned assets by how urgently they need attention.
//
// Every host (domain, subdomain, IP) collects the findings and CVEs hanging
// off it — through its URLs, ports and services — without crossing into
// another host, so one host's problems are not smeared over the whole graph.
// The raw score is a weighted sum (severity, CISA KEV, EPSS), squashed into
// 0–100 so a host with many medium issues ranks below one with a single
// actively exploited CVE.
package risk

import (
	"math"
	"sort"
	"strings"

	"osint-forge/internal/graph"
)

// Issue is one finding or CVE counted toward a host's score.
type Issue struct {
	ID       string  `json:"id"`
	Label    string  `json:"label"`
	Kind     string  `json:"kind"` // finding | cve
	Severity string  `json:"severity"`
	KEV      bool    `json:"kev,omitempty"`
	EPSS     float64 `json:"epss,omitempty"`
	Weight   float64 `json:"weight"`
}

// HostRisk is the assessment of one asset.
type HostRisk struct {
	ID       string  `json:"id"`
	Host     string  `json:"host"`
	Type     string  `json:"type"`
	Score    int     `json:"score"` // 0–100
	Level    string  `json:"level"` // critical | high | medium | low
	Critical int     `json:"critical"`
	High     int     `json:"high"`
	Medium   int     `json:"medium"`
	Low      int     `json:"low"`
	KEV      int     `json:"kev"`
	Issues   []Issue `json:"issues"` // highest weight first (max 10)
}

var findingWeight = map[string]float64{"critical": 40, "high": 20, "medium": 8, "low": 2}

// cveWeight: a version-matched CVE is less certain than a confirmed finding,
// so the base is halved; exploitation evidence (KEV, EPSS) brings it back up.
func cveWeight(sev string, kev bool, epss float64) float64 {
	w := findingWeight[sev] * 0.5
	if kev {
		w += 30
	}
	return w + 20*epss
}

func isHost(t graph.NodeType) bool {
	return t == graph.NodeDomain || t == graph.NodeSubdomain || t == graph.NodeIP
}

// falsePositive reports a node the pentester tagged as a false positive.
func falsePositive(n *graph.Node) bool {
	tags, _ := n.Props["pentester_tags"].(string)
	return strings.Contains(tags, "fp") || strings.Contains(strings.ToLower(tags), "ложн")
}

// Rank scores every host that carries at least one issue, riskiest first.
func Rank(d graph.Delta) []HostRisk {
	nodes := make(map[string]*graph.Node, len(d.Nodes))
	for _, n := range d.Nodes {
		nodes[n.ID] = n
	}
	out := map[string][]string{}
	for _, e := range d.Edges {
		out[e.Source] = append(out[e.Source], e.Target)
	}

	var res []HostRisk
	for _, h := range d.Nodes {
		if !isHost(h.Type) {
			continue
		}
		hr := HostRisk{ID: h.ID, Host: h.Label, Type: string(h.Type)}
		raw := 0.0
		seen := map[string]bool{h.ID: true}
		queue := []string{h.ID}
		for len(queue) > 0 {
			id := queue[0]
			queue = queue[1:]
			for _, nb := range out[id] {
				if seen[nb] {
					continue
				}
				seen[nb] = true
				n := nodes[nb]
				if n == nil || isHost(n.Type) {
					continue // never walk into another host
				}
				queue = append(queue, nb)
				if falsePositive(n) {
					continue
				}
				sev := strings.ToLower(propStr(n, "severity"))
				var is Issue
				switch n.Type {
				case graph.NodeFinding:
					is = Issue{ID: n.ID, Label: n.Label, Kind: "finding", Severity: sev, Weight: findingWeight[sev]}
				case graph.NodeCVE:
					kev, _ := n.Props["known_exploited"].(bool)
					epss, _ := n.Props["epss"].(float64)
					is = Issue{ID: n.ID, Label: n.Label, Kind: "cve", Severity: sev, KEV: kev, EPSS: epss, Weight: cveWeight(sev, kev, epss)}
					if kev {
						hr.KEV++
					}
				default:
					continue
				}
				switch sev {
				case "critical":
					hr.Critical++
				case "high":
					hr.High++
				case "medium":
					hr.Medium++
				case "low":
					hr.Low++
				}
				raw += is.Weight
				hr.Issues = append(hr.Issues, is)
			}
		}
		if raw <= 0 {
			continue
		}
		hr.Score = int(math.Round(100 * (1 - math.Exp(-raw/60))))
		if hr.Score < 1 {
			hr.Score = 1
		}
		hr.Level = level(hr.Score)
		sort.SliceStable(hr.Issues, func(i, j int) bool { return hr.Issues[i].Weight > hr.Issues[j].Weight })
		if len(hr.Issues) > 10 {
			hr.Issues = hr.Issues[:10]
		}
		res = append(res, hr)
	}
	sort.SliceStable(res, func(i, j int) bool {
		if res[i].Score != res[j].Score {
			return res[i].Score > res[j].Score
		}
		return res[i].Host < res[j].Host
	})
	return res
}

func level(score int) string {
	switch {
	case score >= 75:
		return "critical"
	case score >= 50:
		return "high"
	case score >= 25:
		return "medium"
	}
	return "low"
}

func propStr(n *graph.Node, k string) string {
	s, _ := n.Props[k].(string)
	return s
}

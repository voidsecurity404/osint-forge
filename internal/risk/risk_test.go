package risk

import (
	"testing"

	"osint-forge/internal/graph"
)

func node(id string, t graph.NodeType, props map[string]any) *graph.Node {
	return &graph.Node{ID: id, Type: t, Label: id, Props: props}
}
func edge(s, t string) *graph.Edge { return &graph.Edge{ID: s + ">" + t, Source: s, Target: t} }

func TestRankOrdersAndIsolatesHosts(t *testing.T) {
	d := graph.Delta{
		Nodes: []*graph.Node{
			node("domain:acme.com", graph.NodeDomain, nil),
			node("subdomain:www.acme.com", graph.NodeSubdomain, nil),
			node("subdomain:old.acme.com", graph.NodeSubdomain, nil),
			node("ip:1.2.3.4", graph.NodeIP, nil),
			node("port:1.2.3.4:22", graph.NodePort, nil),
			node("service:1.2.3.4:22", graph.NodeService, nil),
			node("cve:CVE-2024-6387", graph.NodeCVE, map[string]any{"severity": "high", "known_exploited": true, "epss": 0.9}),
			node("url:https://www.acme.com/", graph.NodeURL, nil),
			node("finding:cors:www", graph.NodeFinding, map[string]any{"severity": "medium"}),
			node("finding:fp:www", graph.NodeFinding, map[string]any{"severity": "critical", "pentester_tags": "fp"}),
			node("finding:git:old", graph.NodeFinding, map[string]any{"severity": "high"}),
		},
		Edges: []*graph.Edge{
			edge("domain:acme.com", "subdomain:www.acme.com"),
			edge("domain:acme.com", "subdomain:old.acme.com"),
			edge("subdomain:www.acme.com", "ip:1.2.3.4"),
			edge("ip:1.2.3.4", "port:1.2.3.4:22"),
			edge("port:1.2.3.4:22", "service:1.2.3.4:22"),
			edge("service:1.2.3.4:22", "cve:CVE-2024-6387"),
			edge("subdomain:www.acme.com", "url:https://www.acme.com/"),
			edge("url:https://www.acme.com/", "finding:cors:www"),
			edge("url:https://www.acme.com/", "finding:fp:www"),
			edge("subdomain:old.acme.com", "finding:git:old"),
		},
	}
	r := Rank(d)
	if len(r) != 3 {
		t.Fatalf("want 3 risky hosts (ip, old, www), got %d: %+v", len(r), r)
	}
	// The actively exploited CVE (KEV + EPSS 0.9) outranks a single high finding.
	if r[0].ID != "ip:1.2.3.4" || r[0].KEV != 1 {
		t.Errorf("top = %+v", r[0])
	}
	byID := map[string]HostRisk{}
	for _, h := range r {
		byID[h.ID] = h
	}
	if _, ok := byID["domain:acme.com"]; ok {
		t.Error("the root must not inherit its subdomains' issues")
	}
	www := byID["subdomain:www.acme.com"]
	if www.Critical != 0 || www.Medium != 1 || len(www.Issues) != 1 {
		t.Errorf("www must count only the CORS finding (fp skipped, IP not crossed): %+v", www)
	}
	if r[0].Score <= byID["subdomain:old.acme.com"].Score || byID["subdomain:old.acme.com"].Score <= www.Score {
		t.Errorf("ordering wrong: %+v", r)
	}
	for _, h := range r {
		if h.Score < 1 || h.Score > 100 || h.Level == "" {
			t.Errorf("bad score/level: %+v", h)
		}
	}
}

func TestRankEmpty(t *testing.T) {
	if r := Rank(graph.Delta{}); len(r) != 0 {
		t.Fatalf("got %v", r)
	}
}

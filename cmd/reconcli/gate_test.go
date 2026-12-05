package main

import (
	"testing"

	"osint-forge/internal/graph"
)

func TestEvaluateGate(t *testing.T) {
	d := graph.Delta{Nodes: []*graph.Node{
		{ID: "finding:a", Type: graph.NodeFinding, Label: "a", Props: map[string]any{"severity": "medium"}},
		{ID: "finding:b", Type: graph.NodeFinding, Label: "b", Props: map[string]any{"severity": "high"}},
		{ID: "cve:c", Type: graph.NodeCVE, Label: "c", Props: map[string]any{"severity": "LOW", "known_exploited": true}},
		{ID: "subdomain:x", Type: graph.NodeSubdomain, Label: "x"},
	}}
	if got := evaluateGate("t", d, "high", nil); len(got) != 2 {
		t.Fatalf("high: %v (KEV CVE must count as critical)", got)
	}
	if got := evaluateGate("t", d, "critical", nil); len(got) != 1 || !got[0].KEV {
		t.Fatalf("critical: %v", got)
	}
	if got := evaluateGate("t", d, "", nil); got != nil {
		t.Fatalf("no threshold → no gate: %v", got)
	}
	if got := evaluateGate("t", d, "medium", map[string]bool{"finding:a": true}); len(got) != 1 || got[0].Label != "a" {
		t.Fatalf("new-only: %v", got)
	}
}

func TestOutPath(t *testing.T) {
	cases := []struct {
		path, target string
		multi        bool
		want         string
	}{
		{"r.sarif", "a.com", false, "r.sarif"},
		{"r.sarif", "a.com", true, "r_a.com.sarif"},
		{"out/{target}.html", "a.com", true, "out/a.com.html"},
		{"out/{target}.html", "a.com", false, "out/a.com.html"},
		{"", "a.com", true, ""},
	}
	for _, c := range cases {
		if got := outPath(c.path, c.target, c.multi); got != c.want {
			t.Errorf("outPath(%q,%q,%v) = %q want %q", c.path, c.target, c.multi, got, c.want)
		}
	}
}

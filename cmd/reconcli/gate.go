package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"osint-forge/internal/graph"
)

// severityRank orders severities for the CI gate.
var severityRank = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

// gateHit is one finding/CVE at or above the -fail-on threshold.
type gateHit struct {
	Target, Severity, Label string
	KEV                     bool
}

// evaluateGate returns the findings and CVEs whose severity is >= threshold.
// A CISA-KEV CVE always counts as critical: it is being exploited right now.
// When onlyIDs is non-nil, only those node ids are considered (new since the
// previous scan).
func evaluateGate(target string, d graph.Delta, threshold string, onlyIDs map[string]bool) []gateHit {
	min := severityRank[strings.ToLower(threshold)]
	if min == 0 {
		return nil
	}
	var hits []gateHit
	for _, n := range d.Nodes {
		if n.Type != graph.NodeFinding && n.Type != graph.NodeCVE {
			continue
		}
		if onlyIDs != nil && !onlyIDs[n.ID] {
			continue
		}
		sev, _ := n.Props["severity"].(string)
		sev = strings.ToLower(sev)
		kev, _ := n.Props["known_exploited"].(bool)
		rank := severityRank[sev]
		if kev {
			rank = severityRank["critical"]
		}
		if rank >= min {
			hits = append(hits, gateHit{Target: target, Severity: sev, Label: n.Label, KEV: kev})
		}
	}
	return hits
}

// outPath derives a per-target report path. With one target the path is used
// as is; with several, "{target}" in the path is replaced, or the target is
// inserted before the extension (report.sarif → report_example.com.sarif).
func outPath(path, target string, multi bool) string {
	if path == "" || !multi {
		return strings.ReplaceAll(path, "{target}", target)
	}
	if strings.Contains(path, "{target}") {
		return strings.ReplaceAll(path, "{target}", target)
	}
	ext := filepath.Ext(path)
	return strings.TrimSuffix(path, ext) + "_" + target + ext
}

func describeHit(h gateHit) string {
	kev := ""
	if h.KEV {
		kev = " [CISA KEV]"
	}
	return fmt.Sprintf("%s: [%s] %s%s", h.Target, h.Severity, h.Label, kev)
}

// Package report renders a scan graph into shareable JSON and HTML reports.
package report

import (
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"osint-forge/internal/graph"
	"osint-forge/internal/risk"
)

// isWebURL reports whether u is an http(s) URL — the only kind a report links.
func isWebURL(u string) bool {
	l := strings.ToLower(strings.TrimSpace(u))
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// JSON returns the graph snapshot as indented JSON.
func JSON(d graph.Delta) ([]byte, error) {
	return json.MarshalIndent(d, "", "  ")
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5, "unknown": 5, "none": 5}

func sevColor(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "#dc2626"
	case "high":
		return "#f97316"
	case "medium":
		return "#eab308"
	case "low":
		return "#84cc16"
	case "info":
		return "#38bdf8"
	}
	return "#64748b"
}

// HTML renders a standalone, styled HTML report.
func HTML(d graph.Delta, target string) string {
	byType := map[graph.NodeType][]*graph.Node{}
	for _, n := range d.Nodes {
		byType[n.Type] = append(byType[n.Type], n)
	}

	var b strings.Builder
	fmt.Fprintf(&b, `<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Отчёт osint-forge — %s</title><style>
:root{color-scheme:dark}
body{margin:0;background:#0b1120;color:#e2e8f0;font-family:Inter,system-ui,sans-serif;font-size:14px;line-height:1.5}
.wrap{max-width:1000px;margin:0 auto;padding:32px 20px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 12px;border-bottom:1px solid #1e293b;padding-bottom:6px}
.sub{color:#64748b;margin-bottom:24px}
.cards{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0}
.card{background:#111a2e;border:1px solid #1e293b;border-radius:10px;padding:14px 18px;min-width:110px}
.card .n{font-size:26px;font-weight:700}.card .l{color:#64748b;font-size:12px;text-transform:uppercase}
table{width:100%%;border-collapse:collapse;margin:8px 0}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #1e293b;vertical-align:top}
th{color:#64748b;font-weight:500;font-size:12px;text-transform:uppercase}
.sev{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700;color:#0b1120}
.pill{font-family:ui-monospace,monospace;font-size:12px}
.muted{color:#64748b}a{color:#38bdf8}
.exec{background:#111a2e;border:1px solid #1e293b;border-radius:10px;padding:16px 20px;margin:16px 0}
.exec .verdict{font-size:18px;font-weight:700;margin-bottom:6px}
.exec ul{margin:8px 0 0;padding-left:20px}
@media print{
 :root{color-scheme:light}
 body{background:#fff;color:#0f172a;font-size:11pt}
 .card,.exec{background:#f8fafc;border-color:#cbd5e1}
 th,td{border-color:#e2e8f0}h2{border-color:#cbd5e1;break-after:avoid}
 tr{break-inside:avoid}a{color:#0369a1}
 @page{margin:14mm}
}
</style></head><body><div class="wrap">`, html.EscapeString(target))

	fmt.Fprintf(&b, `<h1>🕸️ Отчёт osint-forge</h1><div class="sub">Цель: <b>%s</b> · %s</div>`,
		html.EscapeString(target), time.Now().Format("2006-01-02 15:04"))

	ranked := risk.Rank(d)
	writeExecutiveSummary(&b, d, ranked)

	// Summary cards.
	b.WriteString(`<div class="cards">`)
	for _, t := range []graph.NodeType{graph.NodeSubdomain, graph.NodeIP, graph.NodePort, graph.NodeService, graph.NodeCVE, graph.NodeFinding, graph.NodeURL} {
		fmt.Fprintf(&b, `<div class="card"><div class="n">%d</div><div class="l">%s</div></div>`, len(byType[t]), typeNameRU(t))
	}
	b.WriteString(`</div>`)

	// Priorities: the riskiest hosts first.
	writeRiskTable(&b, ranked)

	// Findings (sorted by severity).
	writeSeverityTable(&b, "Находки безопасности", byType[graph.NodeFinding], func(n *graph.Node) (string, string, string) {
		sev, _ := n.Props["severity"].(string)
		desc, _ := n.Props["description"].(string)
		return sev, n.Label, desc
	})

	// CVEs.
	writeCVETable(&b, byType[graph.NodeCVE])

	// Pentester notes / tags (from the UI).
	if noted := notedNodes(d); len(noted) > 0 {
		b.WriteString(`<h2>Заметки пентестера</h2><table><tr><th>Элемент</th><th>Теги</th><th>Заметка</th></tr>`)
		for _, n := range noted {
			tags, _ := n.Props["pentester_tags"].(string)
			note, _ := n.Props["pentester_note"].(string)
			fmt.Fprintf(&b, `<tr><td><span class="muted">%s</span><br>%s</td><td>%s</td><td style="white-space:pre-wrap">%s</td></tr>`,
				html.EscapeString(string(n.Type)), html.EscapeString(n.Label), html.EscapeString(tags), html.EscapeString(note))
		}
		b.WriteString(`</table>`)
	}

	// Hosts & subdomains.
	writeListTable(&b, "Поддомены", byType[graph.NodeSubdomain])
	writeListTable(&b, "IP-адреса", byType[graph.NodeIP])

	// Services / ports.
	if svcs := byType[graph.NodeService]; len(svcs) > 0 {
		b.WriteString(`<h2>Сервисы</h2><table><tr><th>Сервис</th><th>Продукт</th><th>Версия</th></tr>`)
		for _, n := range svcs {
			prod, _ := n.Props["product"].(string)
			ver, _ := n.Props["version"].(string)
			fmt.Fprintf(&b, `<tr><td>%s</td><td>%s</td><td class="pill">%s</td></tr>`,
				html.EscapeString(n.Label), html.EscapeString(prod), html.EscapeString(ver))
		}
		b.WriteString(`</table>`)
	}

	// URLs.
	if urls := byType[graph.NodeURL]; len(urls) > 0 {
		b.WriteString(`<h2>URL / эндпоинты</h2><table><tr><th>URL</th><th>Статус</th></tr>`)
		sort.Slice(urls, func(i, j int) bool { return urls[i].ID < urls[j].ID })
		for _, n := range urls {
			u := strings.TrimPrefix(n.ID, "url:")
			status := ""
			if s, ok := n.Props["status"]; ok && s != nil {
				status = html.EscapeString(fmt.Sprint(s))
			}
			cell := html.EscapeString(u)
			if isWebURL(u) {
				cell = fmt.Sprintf(`<a href="%s" rel="noopener noreferrer">%s</a>`, html.EscapeString(u), cell)
			}
			fmt.Fprintf(&b, `<tr><td>%s</td><td class="pill">%s</td></tr>`, cell, status)
		}
		b.WriteString(`</table>`)
	}

	b.WriteString(`<p class="muted" style="margin-top:40px">Создано osint-forge. Только для авторизованного тестирования.</p></div></body></html>`)
	return b.String()
}

// writeExecutiveSummary is the one-screen overview for a non-technical reader:
// overall verdict, counts by severity, and what to do first.
func writeExecutiveSummary(b *strings.Builder, d graph.Delta, ranked []risk.HostRisk) {
	counts := map[string]int{}
	kev := 0
	for _, n := range d.Nodes {
		if n.Type != graph.NodeFinding && n.Type != graph.NodeCVE {
			continue
		}
		sev, _ := n.Props["severity"].(string)
		counts[strings.ToLower(sev)]++
		if k, _ := n.Props["known_exploited"].(bool); k {
			kev++
		}
	}
	verdict, color := "Серьёзных проблем не обнаружено", "#22c55e"
	switch {
	case counts["critical"] > 0 || kev > 0:
		verdict, color = "Критический уровень риска — нужны срочные действия", sevColor("critical")
	case counts["high"] > 0:
		verdict, color = "Высокий уровень риска", sevColor("high")
	case counts["medium"] > 0:
		verdict, color = "Средний уровень риска", sevColor("medium")
	case counts["low"] > 0:
		verdict, color = "Низкий уровень риска", sevColor("low")
	}
	fmt.Fprintf(b, `<h2>Краткое резюме</h2><div class="exec"><div class="verdict" style="color:%s">%s</div>`, color, verdict)
	fmt.Fprintf(b, `<div>Критических: <b>%d</b> · высоких: <b>%d</b> · средних: <b>%d</b> · низких: <b>%d</b>`,
		counts["critical"], counts["high"], counts["medium"], counts["low"])
	if kev > 0 {
		fmt.Fprintf(b, ` · <b style="color:%s">активно эксплуатируемых CVE (CISA KEV): %d</b>`, sevColor("critical"), kev)
	}
	b.WriteString(`</div>`)
	if len(ranked) > 0 {
		b.WriteString(`<div style="margin-top:10px">В первую очередь:</div><ul>`)
		for i, h := range ranked {
			if i == 3 {
				break
			}
			top := ""
			if len(h.Issues) > 0 {
				top = " — " + html.EscapeString(h.Issues[0].Label)
			}
			fmt.Fprintf(b, `<li><b>%s</b> (риск %d)%s</li>`, html.EscapeString(h.Host), h.Score, top)
		}
		b.WriteString(`</ul>`)
	}
	b.WriteString(`</div>`)
}

// writeRiskTable renders the top of the host ranking ("fix these first").
func writeRiskTable(b *strings.Builder, ranked []risk.HostRisk) {
	if len(ranked) == 0 {
		return
	}
	if len(ranked) > 10 {
		ranked = ranked[:10]
	}
	b.WriteString(`<h2>Приоритеты: самые рискованные хосты</h2><table><tr><th>Риск</th><th>Хост</th><th>Крит/выс/сред/низ</th><th>KEV</th><th>Главные проблемы</th></tr>`)
	for _, h := range ranked {
		var top []string
		for i, is := range h.Issues {
			if i == 3 {
				break
			}
			top = append(top, html.EscapeString(is.Label))
		}
		fmt.Fprintf(b, `<tr><td><span class="sev" style="background:%s">%d</span></td><td>%s</td><td class="pill">%d / %d / %d / %d</td><td>%s</td><td>%s</td></tr>`,
			sevColor(h.Level), h.Score, html.EscapeString(h.Host), h.Critical, h.High, h.Medium, h.Low,
			map[bool]string{true: fmt.Sprintf("⚠️ %d", h.KEV), false: ""}[h.KEV > 0], strings.Join(top, "<br>"))
	}
	b.WriteString(`</table>`)
}

func writeSeverityTable(b *strings.Builder, title string, nodes []*graph.Node, get func(*graph.Node) (sev, name, desc string)) {
	if len(nodes) == 0 {
		return
	}
	sort.Slice(nodes, func(i, j int) bool {
		si, _, _ := get(nodes[i])
		sj, _, _ := get(nodes[j])
		return sevRank[strings.ToLower(si)] < sevRank[strings.ToLower(sj)]
	})
	fmt.Fprintf(b, `<h2>%s (%d)</h2><table><tr><th>Серьёзность</th><th>Название</th><th>Описание</th></tr>`, title, len(nodes))
	for _, n := range nodes {
		sev, name, desc := get(n)
		fmt.Fprintf(b, `<tr><td><span class="sev" style="background:%s">%s</span></td><td>%s</td><td class="muted">%s</td></tr>`,
			sevColor(sev), html.EscapeString(sevNameRU(sev)), html.EscapeString(name), html.EscapeString(desc))
	}
	b.WriteString(`</table>`)
}

func writeCVETable(b *strings.Builder, nodes []*graph.Node) {
	if len(nodes) == 0 {
		return
	}
	sort.Slice(nodes, func(i, j int) bool {
		si, _ := nodes[i].Props["severity"].(string)
		sj, _ := nodes[j].Props["severity"].(string)
		return sevRank[strings.ToLower(si)] < sevRank[strings.ToLower(sj)]
	})
	fmt.Fprintf(b, `<h2>Уязвимости CVE (%d)</h2><table><tr><th>CVE</th><th>Серьёзность</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Описание</th></tr>`, len(nodes))
	for _, n := range nodes {
		sev, _ := n.Props["severity"].(string)
		summary, _ := n.Props["summary"].(string)
		if len(summary) > 160 {
			summary = summary[:160] + "…"
		}
		score := html.EscapeString(scoreString(n.Props))
		epss := ""
		if e, ok := n.Props["epss"].(float64); ok {
			epss = fmt.Sprintf("%.1f%%", e*100)
		}
		kev := ""
		if ke, _ := n.Props["known_exploited"].(bool); ke {
			kev = "⚠️"
		}
		url, _ := n.Props["url"].(string)
		idCell := html.EscapeString(n.Label)
		if isWebURL(url) {
			idCell = fmt.Sprintf(`<a href="%s" class="pill" rel="noopener noreferrer">%s</a>`, html.EscapeString(url), idCell)
		}
		fmt.Fprintf(b, `<tr><td>%s</td><td><span class="sev" style="background:%s">%s</span></td><td class="pill">%s</td><td class="pill">%s</td><td>%s</td><td class="muted">%s</td></tr>`,
			idCell, sevColor(sev), html.EscapeString(sevNameRU(sev)),
			score, epss, kev, html.EscapeString(summary))
	}
	b.WriteString(`</table>`)
}

func writeListTable(b *strings.Builder, title string, nodes []*graph.Node) {
	if len(nodes) == 0 {
		return
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Label < nodes[j].Label })
	fmt.Fprintf(b, `<h2>%s (%d)</h2><table>`, title, len(nodes))
	for _, n := range nodes {
		fmt.Fprintf(b, `<tr><td class="pill">%s</td></tr>`, html.EscapeString(n.Label))
	}
	b.WriteString(`</table>`)
}

// notedNodes returns nodes the pentester tagged or annotated, vulnerable first.
func notedNodes(d graph.Delta) []*graph.Node {
	var out []*graph.Node
	for _, n := range d.Nodes {
		if _, ok := n.Props["pentester_tags"]; ok {
			out = append(out, n)
		} else if _, ok := n.Props["pentester_note"]; ok {
			out = append(out, n)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		ti, _ := out[i].Props["pentester_tags"].(string)
		tj, _ := out[j].Props["pentester_tags"].(string)
		vi, vj := strings.Contains(ti, "Уязвимо"), strings.Contains(tj, "Уязвимо")
		if vi != vj {
			return vi
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// typeNameRU is the Russian display name of a node type (report summary).
func typeNameRU(t graph.NodeType) string {
	switch t {
	case graph.NodeSubdomain:
		return "Поддомены"
	case graph.NodeIP:
		return "IP-адреса"
	case graph.NodePort:
		return "Порты"
	case graph.NodeService:
		return "Сервисы"
	case graph.NodeCVE:
		return "CVE"
	case graph.NodeFinding:
		return "Находки"
	case graph.NodeURL:
		return "URL"
	}
	return string(t)
}

// sevNameRU is the Russian display name of a severity (HTML/Markdown reports).
func sevNameRU(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "КРИТИЧЕСКАЯ"
	case "high":
		return "ВЫСОКАЯ"
	case "medium":
		return "СРЕДНЯЯ"
	case "low":
		return "НИЗКАЯ"
	case "info":
		return "ИНФО"
	case "", "none", "unknown":
		return "—"
	}
	return strings.ToUpper(sev)
}

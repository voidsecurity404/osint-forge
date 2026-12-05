// Command reconcli runs an osint-forge scan headlessly and prints the resulting
// graph. It shares the exact same pipeline and sources as the GUI, so it doubles
// as an end-to-end test harness and the seed of the Phase 5 CLI / DevOps mode.
//
// Usage:
//
//	reconcli [flags] <ip-or-domain> [more targets…]
//	reconcli [flags] -targets targets.txt
//	reconcli [flags] -scope scope.txt          (targets + exclusions from a scope file)
//
// Without -active only passive OSINT runs (dns, whois, crt.sh, reverse-ip).
// With -active it also runs nmap/port-scan and HTTP probing — only use it
// against targets you are authorized to scan.
//
// CI / DevOps: -fail-on high makes the exit code 1 when a finding or CVE of
// that severity (or a CISA-KEV CVE) is found; with -new-only only findings
// that are new since the previous run count. Exit codes: 0 ok, 1 gate
// failed, 2 usage error, 3 scan incomplete while a gate was requested.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"osint-forge/internal/config"
	"osint-forge/internal/core"
	"osint-forge/internal/cve"
	"osint-forge/internal/graph"
	"osint-forge/internal/history"
	"osint-forge/internal/project"
	"osint-forge/internal/report"
	"osint-forge/internal/risk"
	"osint-forge/internal/sources"
)

// stubEmitter prints live events to stderr.
type stubEmitter struct{ quiet bool }

func (e stubEmitter) EmitDelta(d graph.Delta) {
	if e.quiet {
		return
	}
	for _, n := range d.Nodes {
		fmt.Fprintf(os.Stderr, "  + [%s] %s\n", n.Type, n.Label)
	}
}
func (e stubEmitter) EmitLog(l core.LogLine) {
	fmt.Fprintf(os.Stderr, "  · %-12s %s\n", l.Source, l.Message)
}
func (e stubEmitter) EmitProgress(p core.Progress) {
	fmt.Fprintf(os.Stderr, "== %s (%d/%d) узлов=%d связей=%d\n", p.Phase, p.Done, p.Total, p.Nodes, p.Edges)
}

func main() {
	active := flag.Bool("active", false, "также выполнить активное сканирование (nmap/http) — только для разрешённых целей")
	quiet := flag.Bool("quiet", false, "не выводить каждый найденный узел")
	obsidian := flag.String("obsidian", "", "экспортировать результат как хранилище Obsidian в эту папку")
	timeout := flag.Duration("timeout", 0, "лимит времени на одну цель (например, 30m); 0 = из настроек")
	noScope := flag.Bool("no-scope", false, "отключить защиту области сканирования (ОПАСНО)")
	jsonOut := flag.String("json", "", "записать JSON-отчёт по этому пути ({target} — имя цели)")
	mdOut := flag.String("md", "", "записать Markdown-отчёт по этому пути")
	csvOut := flag.String("csv", "", "записать CSV с находками/CVE по этому пути")
	sarifOut := flag.String("sarif", "", "записать отчёт SARIF 2.1.0 по этому пути")
	htmlOut := flag.String("html", "", "записать HTML-отчёт по этому пути")
	doDiff := flag.Bool("diff", false, "сохранить сканирование и показать изменения с прошлого запуска")
	targetsFile := flag.String("targets", "", "файл со списком целей (по одной в строке)")
	scopeFile := flag.String("scope", "", "файл scope: домены, CIDR, «!исключения», раздел «out of scope:», CSV HackerOne")
	failOn := flag.String("fail-on", "", "CI: код выхода 1, если найдена находка/CVE этой серьёзности или выше (low|medium|high|critical)")
	newOnly := flag.Bool("new-only", false, "CI: для -fail-on учитывать только новое с прошлого запуска (включает сохранение истории)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "использование: reconcli [флаги] <ip-или-домен> [ещё цели…]   (флаги указываются ДО целей)")
		fmt.Fprintln(os.Stderr, "             reconcli [флаги] -targets targets.txt | -scope scope.txt")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *failOn != "" && severityRank[strings.ToLower(*failOn)] == 0 {
		fmt.Fprintf(os.Stderr, "reconcli: -fail-on %q: ожидается low, medium, high или critical\n", *failOn)
		os.Exit(2)
	}
	for _, a := range flag.Args() {
		if strings.HasPrefix(a, "-") {
			fmt.Fprintf(os.Stderr, "reconcli: %q указан после цели — флаги нужно писать ДО цели\n", a)
			flag.Usage()
			os.Exit(2)
		}
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err, "(используются настройки по умолчанию)")
	}

	// Targets: arguments, -targets file, and (when nothing else) the scope file.
	raw := append([]string{}, flag.Args()...)
	if *targetsFile != "" {
		b, err := os.ReadFile(*targetsFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "reconcli:", err)
			os.Exit(2)
		}
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(strings.SplitN(l, "#", 2)[0]); l != "" {
				raw = append(raw, l)
			}
		}
	}
	extraScope := append([]string{}, cfg.ExtraScope...)
	if *scopeFile != "" {
		b, err := os.ReadFile(*scopeFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "reconcli:", err)
			os.Exit(2)
		}
		imp := project.ParseScope(string(b))
		extraScope = append(extraScope, imp.Scope...)
		if len(raw) == 0 {
			raw = imp.Targets
		}
		if len(imp.Skipped) > 0 {
			fmt.Fprintf(os.Stderr, "scope: пропущено (не сетевые активы): %s\n", strings.Join(imp.Skipped, ", "))
		}
	}
	var targets []core.Target
	seen := map[string]bool{}
	for _, r := range raw {
		t := core.ParseTarget(r)
		if !t.Valid {
			fmt.Fprintf(os.Stderr, "неверная цель %q: укажите корректный IP-адрес или домен (например, 1.1.1.1 или example.com)\n", r)
			os.Exit(2)
		}
		if l := labelOf(t); !seen[l] {
			seen[l] = true
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	multi := len(targets) > 1

	var store *cve.Store
	if p, err := cve.DefaultPath(); err == nil {
		if st, err := cve.Open(p); err == nil {
			defer st.Close()
			store = st
		}
	}

	// Ctrl+C stops the scan gracefully: the partial result is still printed
	// and the reports are still written.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	budget := *timeout
	if budget == 0 && cfg.ScanTimeoutMin > 0 {
		budget = time.Duration(cfg.ScanTimeoutMin) * time.Minute
	}

	var hits []gateHit
	allComplete := true
	for i, t := range targets {
		if ctx.Err() != nil {
			allComplete = false
			break
		}
		label := labelOf(t)
		if multi {
			fmt.Printf("\n##### [%d/%d] %s #####\n", i+1, len(targets), label)
		}
		g := graph.New()
		pipe := core.NewPipeline(stubEmitter{quiet: *quiet}, g, sources.Build(cfg, *active, store)...)
		pipe.SetScope(core.NewScope(t, cfg.ScopeStrict && !*noScope, extraScope))
		tctx, cancel := ctx, context.CancelFunc(func() {})
		if budget > 0 {
			tctx, cancel = context.WithTimeout(ctx, budget)
		}
		pipe.Run(tctx, t)
		complete := tctx.Err() == nil
		cancel()
		if !complete {
			allComplete = false
			fmt.Fprintln(os.Stderr, "⚠ сканирование не завершилось полностью (остановлено или истёк лимит времени) — результат неполный")
		}
		snap := g.Snapshot()
		printSummary(label, snap)

		if *obsidian != "" {
			dir := *obsidian
			if multi {
				dir = filepath.Join(dir, label)
			}
			n, err := g.ExportVault(dir)
			if err != nil {
				fmt.Fprintln(os.Stderr, "экспорт Obsidian:", err)
			} else {
				fmt.Printf("Хранилище Obsidian: %d заметок → %s\n", n, dir)
			}
		}
		writeReports(snap, label, multi, *jsonOut, *mdOut, *csvOut, *sarifOut, *htmlOut)

		// History / diff (diff first: Save may replace an identical last scan).
		var newIDs map[string]bool
		if *doDiff || *newOnly {
			diff, derr := history.DiffAgainstPrevious(label, snap)
			if complete {
				if _, serr := history.Save(label, snap); serr != nil {
					fmt.Fprintln(os.Stderr, "сохранение истории:", serr)
				}
			} else {
				fmt.Fprintln(os.Stderr, "diff: неполное сканирование не сохранено")
			}
			switch {
			case derr != nil:
				fmt.Fprintln(os.Stderr, "diff:", derr)
			case !diff.HasPrevious:
				if *doDiff {
					fmt.Println("\n=== DIFF === (первое сканирование — сравнивать не с чем)")
				}
			default:
				if *doDiff {
					fmt.Printf("\n=== DIFF относительно %s ===\n", diff.Previous.Format("2006-01-02 15:04"))
					fmt.Printf("  +%d новых, -%d исчезло\n", len(diff.Added), len(diff.Removed))
					for _, n := range diff.Added {
						fmt.Printf("  + [%s] %s\n", n.Type, n.Label)
					}
					for _, n := range diff.Removed {
						fmt.Printf("  - [%s] %s\n", n.Type, n.Label)
					}
				}
				if *newOnly {
					newIDs = map[string]bool{}
					for _, n := range diff.Added {
						newIDs[n.ID] = true
					}
				}
			}
		}
		if *failOn != "" {
			hits = append(hits, evaluateGate(label, snap, *failOn, newIDs)...)
		}
	}

	if *failOn == "" {
		return
	}
	scopeNote := ""
	if *newOnly {
		scopeNote = " (только новое)"
	}
	if len(hits) > 0 {
		fmt.Fprintf(os.Stderr, "\n✖ CI-проверка не пройдена: %d находок с серьёзностью ≥ %s%s\n", len(hits), *failOn, scopeNote)
		for _, h := range hits {
			fmt.Fprintln(os.Stderr, "  "+describeHit(h))
		}
		os.Exit(1)
	}
	if !allComplete {
		fmt.Fprintln(os.Stderr, "\n⚠ CI-проверка не выполнена: сканирование неполное")
		os.Exit(3)
	}
	fmt.Fprintf(os.Stderr, "\n✔ CI-проверка пройдена: находок с серьёзностью ≥ %s%s нет\n", *failOn, scopeNote)
}

func labelOf(t core.Target) string {
	if t.Domain != "" {
		return t.Domain
	}
	return t.IP
}

// printSummary prints node counts by type and the riskiest hosts.
func printSummary(label string, snap graph.Delta) {
	byType := map[graph.NodeType]int{}
	for _, n := range snap.Nodes {
		byType[n.Type]++
	}
	fmt.Printf("\n=== РЕЗУЛЬТАТ для %s ===\n", label)
	var types []string
	for t := range byType {
		types = append(types, string(t))
	}
	sort.Strings(types)
	for _, t := range types {
		fmt.Printf("%-12s %d\n", t, byType[graph.NodeType(t)])
	}
	fmt.Printf("ИТОГО        %d узлов, %d связей\n", len(snap.Nodes), len(snap.Edges))
	if ranked := risk.Rank(snap); len(ranked) > 0 {
		fmt.Println("\n--- Приоритеты (риск 0–100) ---")
		for i, h := range ranked {
			if i == 5 {
				break
			}
			fmt.Printf("%3d  %-9s %s\n", h.Score, h.Level, h.Host)
		}
	}
}

func writeReports(snap graph.Delta, label string, multi bool, jsonOut, mdOut, csvOut, sarifOut, htmlOut string) {
	write := func(path string, data []byte, err error, kind string) {
		path = outPath(path, label, multi)
		if path == "" {
			return
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, kind+" экспорт:", err)
			return
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, kind+" запись:", err)
			return
		}
		fmt.Printf("%s → %s\n", kind, path)
	}
	if jsonOut != "" {
		data, err := report.JSON(snap)
		write(jsonOut, data, err, "JSON")
	}
	if mdOut != "" {
		write(mdOut, []byte(report.Markdown(snap, label)), nil, "Markdown")
	}
	if csvOut != "" {
		data, err := report.CSV(snap)
		write(csvOut, data, err, "CSV")
	}
	if sarifOut != "" {
		data, err := report.SARIF(snap, label)
		write(sarifOut, data, err, "SARIF")
	}
	if htmlOut != "" {
		write(htmlOut, []byte(report.HTML(snap, label)), nil, "HTML")
	}
}

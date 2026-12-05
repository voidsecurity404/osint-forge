package main

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"osint-forge/internal/config"
	"osint-forge/internal/core"
	"osint-forge/internal/cve"
	"osint-forge/internal/graph"
)

// gateSource blocks each scan until released, recording the targets it saw
// and the scope it was given.
type gateSource struct {
	mu      *sync.Mutex
	seen    *[]string
	release chan struct{}
}

func (gateSource) Name() string                { return "gate" }
func (gateSource) Stage() core.Stage           { return core.StageDiscovery }
func (gateSource) Applicable(core.Target) bool { return true }
func (g gateSource) Run(ctx context.Context, c *core.Collector) error {
	host := c.Target.Domain
	g.mu.Lock()
	*g.seen = append(*g.seen, host)
	g.mu.Unlock()
	c.Node(graph.NodeSubdomain, "x."+host, "x", nil)
	select {
	case <-g.release:
	case <-ctx.Done():
	}
	return nil
}

func queueApp(t *testing.T) (*App, gateSource) {
	t.Helper()
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	g := gateSource{mu: &sync.Mutex{}, seen: &[]string{}, release: make(chan struct{})}
	a := &App{cfg: config.Default(), g: graph.New(), hub: NewHub(), ctx: context.Background()}
	a.cfg.ScanTimeoutMin = 0
	a.buildSources = func(config.Config, bool, *cve.Store) []core.Source { return []core.Source{g} }
	a.OnScanDone(func(ScanResult) { a.startNext() })
	return a, g
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestQueueRunsTargetsInOrder(t *testing.T) {
	a, g := queueApp(t)
	err := a.Enqueue([]ScanRequest{{Target: "a.com"}, {Target: "not valid!"}, {Target: "b.com"}, {Target: "c.com"}})
	if err != nil {
		t.Fatal(err)
	}
	st := a.Queue()
	if !st.Running || st.Target != "a.com" || !slices.Equal(st.Pending, []string{"not valid!", "b.com", "c.com"}) {
		t.Fatalf("status = %+v", st)
	}
	for i := 0; i < 3; i++ {
		g.release <- struct{}{}
	}
	waitFor(t, "queue drained", func() bool { q := a.Queue(); return !q.Running && len(q.Pending) == 0 })
	g.mu.Lock()
	defer g.mu.Unlock()
	if !slices.Equal(*g.seen, []string{"a.com", "b.com", "c.com"}) {
		t.Fatalf("scanned %v (invalid target must be skipped)", *g.seen)
	}
}

func TestCancelClearsQueue(t *testing.T) {
	a, g := queueApp(t)
	_ = a.Enqueue([]ScanRequest{{Target: "a.com"}, {Target: "b.com"}})
	waitFor(t, "first scan running", func() bool { g.mu.Lock(); defer g.mu.Unlock(); return len(*g.seen) == 1 })
	a.CancelScan()
	waitFor(t, "stopped", func() bool { return !a.Queue().Running })
	g.mu.Lock()
	defer g.mu.Unlock()
	if !slices.Equal(*g.seen, []string{"a.com"}) || len(a.Queue().Pending) != 0 {
		t.Fatalf("seen=%v pending=%v", *g.seen, a.Queue().Pending)
	}
}

func TestProjectScopeReachesPipeline(t *testing.T) {
	a, g := queueApp(t)
	var got core.Scope
	a.buildSources = func(config.Config, bool, *cve.Store) []core.Source {
		return []core.Source{scopeProbe{&got}, g}
	}
	_ = a.Enqueue([]ScanRequest{{Target: "acme.com", ExtraScope: []string{"!vpn.acme.com", "10.0.0.0/8"}, Project: "Acme"}})
	if a.Queue().Project != "Acme" {
		t.Errorf("project not reported: %+v", a.Queue())
	}
	g.release <- struct{}{}
	waitFor(t, "done", func() bool { return !a.Queue().Running })
	if got.Allows("vpn.acme.com") || !got.Allows("www.acme.com") || !got.Allows("10.1.1.1") {
		t.Fatal("per-scan project scope was not applied")
	}
}

type scopeProbe struct{ out *core.Scope }

func (scopeProbe) Name() string                { return "scope-probe" }
func (scopeProbe) Stage() core.Stage           { return core.StageDiscovery }
func (scopeProbe) Applicable(core.Target) bool { return true }
func (p scopeProbe) Run(_ context.Context, c *core.Collector) error {
	*p.out = c.Scope()
	return nil
}

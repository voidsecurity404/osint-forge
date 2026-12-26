package mcpscan

import (
	"context"
	"sync"
	"testing"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/cve"
	"attackcanvas/internal/graph"
)

// probe counts how many stub sources run at once, to prove serial execution.
type probe struct {
	mu       sync.Mutex
	cur, max int
}

func (p *probe) enter() {
	p.mu.Lock()
	p.cur++
	if p.cur > p.max {
		p.max = p.cur
	}
	p.mu.Unlock()
}
func (p *probe) leave() { p.mu.Lock(); p.cur--; p.mu.Unlock() }
func (p *probe) peak() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.max
}

// stubSource is an instant core.Source; with release set it blocks until the
// channel is closed (or ctx is cancelled), and with finding set it emits one.
type stubSource struct {
	name    string
	finding bool
	pr      *probe
	release chan struct{}

	mu     sync.Mutex
	gotCtx context.Context // the ctx Run was called with (for wiring assertions)
}

func (s *stubSource) Name() string                { return s.name }
func (s *stubSource) Stage() core.Stage           { return core.StageDiscovery }
func (s *stubSource) Applicable(core.Target) bool { return true }
func (s *stubSource) Run(ctx context.Context, c *core.Collector) error {
	s.mu.Lock()
	s.gotCtx = ctx
	s.mu.Unlock()
	if s.pr != nil {
		s.pr.enter()
		defer s.pr.leave()
	}
	if s.release != nil {
		select {
		case <-s.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if s.finding {
		c.Finding("high", "stub-1", "Stub finding", "", "")
		c.Flush()
	}
	return nil
}

func buildStub(s ...*stubSource) BuildFunc {
	return func(_ config.Config, _ bool, _ *cve.Store) []core.Source {
		out := make([]core.Source, len(s))
		for i := range s {
			out[i] = s[i]
		}
		return out
	}
}

func waitStatus(t *testing.T, r *Registry, id string, want Status) State {
	t.Helper()
	for i := 0; i < 200; i++ {
		if st, ok := r.Status(id); ok && st.Status == want {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	st, _ := r.Status(id)
	t.Fatalf("scan %s did not reach %q (last %q)", id, want, st.Status)
	return State{}
}

func TestStartReturnsIDAndReachesDone(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	r := New(config.Default(), nil, buildStub(&stubSource{name: "s", finding: true}))
	defer r.Close()

	id, err := r.Start("example.com", "standard", false, nil)
	if err != nil || id == "" {
		t.Fatalf("Start = %q, %v", id, err)
	}
	waitStatus(t, r, id, Done)

	snap, ok := r.Snapshot(id)
	if !ok {
		t.Fatal("Snapshot not found")
	}
	var findings int
	for _, n := range snap.Nodes {
		if n.Type == graph.NodeFinding {
			findings++
		}
	}
	if findings == 0 {
		t.Fatal("expected the stub finding in the snapshot")
	}
}

func TestInvalidTargetRejected(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	r := New(config.Default(), nil, buildStub(&stubSource{name: "s"}))
	defer r.Close()
	if id, err := r.Start("", "", false, nil); err == nil || id != "" {
		t.Fatalf("empty target: id=%q err=%v, want error", id, err)
	}
}

func TestScansRunSerially(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	pr := &probe{}
	release := make(chan struct{})
	r := New(config.Default(), nil, buildStub(&stubSource{name: "s", pr: pr, release: release}))
	defer r.Close()

	id1, _ := r.Start("a.com", "", false, nil)
	id2, _ := r.Start("b.com", "", false, nil)
	// Give the worker time to pick up the first and block in the stub.
	time.Sleep(100 * time.Millisecond)
	close(release)
	waitStatus(t, r, id1, Done)
	waitStatus(t, r, id2, Done)
	if peak := pr.peak(); peak != 1 {
		t.Fatalf("max concurrent scans = %d, want 1 (serial)", peak)
	}
}

func TestUnknownIDReturnsFalse(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	r := New(config.Default(), nil, buildStub(&stubSource{name: "s"}))
	defer r.Close()
	if _, ok := r.Status("nope"); ok {
		t.Error("Status(nope) ok=true")
	}
	if _, ok := r.Snapshot("nope"); ok {
		t.Error("Snapshot(nope) ok=true")
	}
	if _, ok := r.Cancel("nope"); ok {
		t.Error("Cancel(nope) ok=true")
	}
}

func TestCloseCancelsRunningScan(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	release := make(chan struct{})
	defer close(release)
	r := New(config.Default(), nil, buildStub(&stubSource{name: "s", release: release}))

	id, _ := r.Start("a.com", "", false, nil)
	waitStatus(t, r, id, Running)

	done := make(chan struct{})
	go func() { r.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return: it must cancel the in-flight scan")
	}
	if st, _ := r.Status(id); st.Status != Cancelled {
		t.Fatalf("status after Close = %q, want cancelled", st.Status)
	}
}

func TestCancelStopsScan(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	release := make(chan struct{})
	defer close(release)
	r := New(config.Default(), nil, buildStub(&stubSource{name: "s", release: release}))
	defer r.Close()

	id, _ := r.Start("a.com", "", false, nil)
	waitStatus(t, r, id, Running)
	if st, ok := r.Cancel(id); !ok || st.Status != Cancelled {
		t.Fatalf("Cancel = %+v, ok=%v", st, ok)
	}
	waitStatus(t, r, id, Cancelled)
}

package core

import (
	"context"
	"sync"
	"testing"
	"time"

	"attackcanvas/internal/graph"
)

type progressRecorder struct {
	mu  sync.Mutex
	all []Progress
	got chan Progress
}

func (r *progressRecorder) EmitDelta(graph.Delta) {}
func (r *progressRecorder) EmitLog(LogLine)       {}
func (r *progressRecorder) EmitProgress(p Progress) {
	r.mu.Lock()
	r.all = append(r.all, p)
	r.mu.Unlock()
	r.got <- p
}

type waitSource struct {
	name string
	wait chan struct{}
}

func (s waitSource) Name() string           { return s.name }
func (s waitSource) Stage() Stage           { return StageDiscovery }
func (s waitSource) Applicable(Target) bool { return true }
func (s waitSource) Run(ctx context.Context, _ *Collector) error {
	if s.wait != nil {
		<-s.wait
	}
	return nil
}

// subProgressSource reports its own internal progress mid-run, the way a long
// source (fuzz) should so the bar does not look frozen while it works.
type subProgressSource struct{ name string }

func (s subProgressSource) Name() string           { return s.name }
func (s subProgressSource) Stage() Stage           { return StageDiscovery }
func (s subProgressSource) Applicable(Target) bool { return true }
func (s subProgressSource) Run(_ context.Context, c *Collector) error {
	c.Progress(3, 10)
	return nil
}

// A source that reports sub-progress must produce a Progress update carrying
// that fraction, tagged with the running source, without disturbing the overall
// Done/Total source count.
func TestSubProgressReachesEmitter(t *testing.T) {
	rec := &progressRecorder{got: make(chan Progress, 64)}
	p := NewPipeline(rec, graph.New(), subProgressSource{"fuzz"})
	p.Run(context.Background(), Target{Domain: "example.com"})

	rec.mu.Lock()
	defer rec.mu.Unlock()
	var found bool
	for _, pr := range rec.all {
		if pr.Running == "fuzz" && pr.SubDone == 3 && pr.SubTotal == 10 {
			if pr.Total != 1 {
				t.Fatalf("sub-progress disturbed source count: Done=%d Total=%d", pr.Done, pr.Total)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("no sub-progress update (SubDone=3 SubTotal=10 running=fuzz); got %+v", rec.all)
	}
}

// One slow source used to keep the whole stage at 0%.
func TestProgressMovesWithEverySource(t *testing.T) {
	slow := make(chan struct{})
	rec := &progressRecorder{got: make(chan Progress, 64)}
	p := NewPipeline(rec, graph.New(), waitSource{"slow", slow}, waitSource{"a", nil}, waitSource{"b", nil})
	finished := make(chan struct{})
	go func() { p.Run(context.Background(), Target{Domain: "example.com"}); close(finished) }()

	deadline := time.After(5 * time.Second)
	for seen := false; !seen; {
		select {
		case pr := <-rec.got:
			seen = pr.Done == 2 && pr.Running == "slow"
		case <-deadline:
			t.Fatal("progress did not move while one source was still running")
		}
	}
	close(slow)
	<-finished
	last := 0
	for _, pr := range rec.all {
		if pr.Done < last {
			t.Errorf("progress went back from %d to %d", last, pr.Done)
		}
		last = pr.Done
	}
	if end := rec.all[len(rec.all)-1]; !end.Finished || end.Done != 3 {
		t.Errorf("last update: %+v", end)
	}
}

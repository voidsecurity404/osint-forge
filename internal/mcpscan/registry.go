// Package mcpscan runs AttackCanvas scans for the MCP server. It wraps the same
// sources.Build → core.Pipeline the GUI and reconcli use, tracks each scan by a
// short id, and runs scans one at a time (the per-host throttle and the shared
// HTTP transport are process-global, so concurrent scans would race). Callers
// start a scan, then poll status and read the snapshot — the async model the
// MCP tools expose.
package mcpscan

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"attackcanvas/internal/config"
	"attackcanvas/internal/core"
	"attackcanvas/internal/cve"
	"attackcanvas/internal/demo"
	"attackcanvas/internal/graph"
	"attackcanvas/internal/history"
	"attackcanvas/internal/scan"
	"attackcanvas/internal/sources"
)

// Status is the lifecycle of a scan.
type Status string

const (
	Queued    Status = "queued"
	Running   Status = "running"
	Done      Status = "done"
	Errored   Status = "error"
	Cancelled Status = "cancelled"
)

// State is the public snapshot of a scan's progress (no graph).
type State struct {
	ID        string        `json:"id"`
	Target    string        `json:"target"`
	Active    bool          `json:"active"`
	Status    Status        `json:"status"`
	Err       string        `json:"error,omitempty"`
	Progress  core.Progress `json:"progress"`
	StartedAt time.Time     `json:"started_at"`
}

// BuildFunc assembles the sources for a scan. Defaults to sources.Build; tests
// inject stubs.
type BuildFunc func(cfg config.Config, active bool, store *cve.Store) []core.Source

type record struct {
	state      State
	graph      *graph.Graph
	cancel     context.CancelFunc
	cfg        config.Config
	target     core.Target
	active     bool
	extraScope []string
}

// Registry owns every scan and the single worker that runs them serially.
type Registry struct {
	baseCfg config.Config // each scan starts from this (profile applied per scan)
	store   *cve.Store
	build   BuildFunc

	mu      sync.Mutex
	records map[string]*record
	queue   chan string
	closed  chan struct{}
	wg      sync.WaitGroup
}

// New creates a registry and starts its worker. A nil build uses sources.Build.
func New(cfg config.Config, store *cve.Store, build BuildFunc) *Registry {
	if build == nil {
		build = sources.Build
	}
	r := &Registry{
		store:   store,
		build:   build,
		records: map[string]*record{},
		queue:   make(chan string, 256),
		closed:  make(chan struct{}),
	}
	r.baseCfg = cfg
	r.wg.Add(1)
	go r.worker()
	return r
}

// Close stops the worker and cancels every queued or running scan, so a
// shutdown (the MCP client disconnecting, or SIGTERM) does not block for the
// length of an in-flight scan. A cancelled scan's partial result is still
// saved to history by run().
func (r *Registry) Close() {
	select {
	case <-r.closed:
	default:
		close(r.closed)
	}
	r.mu.Lock()
	for _, rec := range r.records {
		if rec.cancel != nil {
			rec.cancel()
		}
		if rec.state.Status == Queued || rec.state.Status == Running {
			rec.state.Status = Cancelled
		}
	}
	r.mu.Unlock()
	r.wg.Wait()
}

func newID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func labelOf(t core.Target) string {
	if t.Domain != "" {
		return t.Domain
	}
	return t.IP
}

// Start validates the target, queues a scan, and returns its id at once.
func (r *Registry) Start(target, profile string, active bool, extraScope []string) (string, error) {
	t := core.ParseTarget(target)
	if labelOf(t) == demo.Target {
		return "", errors.New("the demo target cannot be scanned")
	}
	if !t.Valid {
		return "", errors.New("invalid target: provide a valid IP address or domain (e.g. 1.1.1.1 or example.com)")
	}
	cfg, err := r.baseCfg.WithProfile(profile)
	if err != nil {
		return "", err
	}
	id := newID()
	rec := &record{
		state:      State{ID: id, Target: labelOf(t), Active: active, Status: Queued},
		graph:      graph.New(),
		cfg:        cfg,
		target:     t,
		active:     active,
		extraScope: extraScope,
	}
	r.mu.Lock()
	r.records[id] = rec
	r.mu.Unlock()
	r.queue <- id
	return id, nil
}

func (r *Registry) worker() {
	defer r.wg.Done()
	for {
		select {
		case <-r.closed:
			return
		case id := <-r.queue:
			r.run(id)
		}
	}
}

func (r *Registry) run(id string) {
	r.mu.Lock()
	rec, ok := r.records[id]
	if !ok || rec.state.Status == Cancelled {
		r.mu.Unlock()
		return
	}
	cfg, t, g := rec.cfg, rec.target, rec.graph
	ctx, cancel := context.WithCancel(context.Background())
	if cfg.ScanTimeoutMin > 0 {
		var ct context.CancelFunc
		ctx, ct = context.WithTimeout(ctx, time.Duration(cfg.ScanTimeoutMin)*time.Minute)
		parent := cancel
		cancel = func() { ct(); parent() }
	}
	rec.cancel = cancel
	rec.state.Status = Running
	rec.state.StartedAt = time.Now()
	started := rec.state.StartedAt
	active, extra := rec.active, rec.extraScope
	r.mu.Unlock()

	// Origin-IP overrides (CDN/WAF bypass): send target traffic straight to the
	// origin while keeping Host/SNI, so an authorized MCP-driven scan reaches
	// the real app, mirroring the GUI.
	ctx = scan.WithOrigin(ctx, cfg.OriginIPs)

	em := &emitter{reg: r, id: id}
	pipe := core.NewPipeline(em, g, r.build(cfg, active, r.store)...)
	scope := append(append([]string{}, cfg.ExtraScope...), extra...)
	pipe.SetScope(core.NewScope(t, cfg.ScopeStrict, scope))
	pipe.Run(ctx, t)

	complete := ctx.Err() == nil
	cancel()

	snap := g.Snapshot()
	snap.ScannedAt = started.UnixMilli()
	label := labelOf(t)
	// Diff first (Save may replace an identical last scan), then persist. A
	// partial scan is marked so it never becomes a later comparison's baseline.
	_, _ = history.DiffAgainstPrevious(label, snap)
	snap.Partial = !complete
	_, _ = history.Save(label, snap)

	r.mu.Lock()
	defer r.mu.Unlock()
	if rec.state.Status == Cancelled {
		return // a cancel won the race; leave it cancelled
	}
	if complete {
		rec.state.Status = Done
	} else {
		rec.state.Status = Cancelled
	}
}

// Status returns a scan's state.
func (r *Registry) Status(id string) (State, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[id]
	if !ok {
		return State{}, false
	}
	return rec.state, true
}

// Snapshot returns the current graph of a scan (partial while running).
func (r *Registry) Snapshot(id string) (graph.Delta, bool) {
	r.mu.Lock()
	rec, ok := r.records[id]
	r.mu.Unlock()
	if !ok {
		return graph.Delta{}, false
	}
	return rec.graph.Snapshot(), true
}

// Cancel stops a queued or running scan.
func (r *Registry) Cancel(id string) (State, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[id]
	if !ok {
		return State{}, false
	}
	if rec.cancel != nil {
		rec.cancel()
	}
	if rec.state.Status == Queued || rec.state.Status == Running {
		rec.state.Status = Cancelled
	}
	return rec.state, true
}

// List returns every scan's state, newest first by start time.
func (r *Registry) List() []State {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]State, 0, len(r.records))
	for _, rec := range r.records {
		out = append(out, rec.state)
	}
	return out
}

// emitter feeds progress for one scan into its record.
type emitter struct {
	reg *Registry
	id  string
}

func (e *emitter) EmitDelta(graph.Delta) {}
func (e *emitter) EmitLog(core.LogLine)  {}
func (e *emitter) EmitProgress(p core.Progress) {
	e.reg.mu.Lock()
	if rec, ok := e.reg.records[e.id]; ok {
		rec.state.Progress = p
	}
	e.reg.mu.Unlock()
}

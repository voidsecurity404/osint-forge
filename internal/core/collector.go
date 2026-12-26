package core

import (
	"net"
	"strings"
	"sync"

	"attackcanvas/internal/graph"
)

// LogLevel classifies pipeline log lines surfaced in the UI.
type LogLevel string

const (
	LogInfo  LogLevel = "info"
	LogWarn  LogLevel = "warn"
	LogError LogLevel = "error"
)

// LogLine is a single human-readable progress message from a source.
type LogLine struct {
	Source  string   `json:"source"`
	Level   LogLevel `json:"level"`
	Message string   `json:"message"`
}

// Emitter receives live updates from a running scan. The App implementation
// forwards these to the frontend over Wails events.
type Emitter interface {
	EmitDelta(graph.Delta)
	EmitLog(LogLine)
}

// Collector is handed to every Source. It adds entities to the shared graph,
// buffers what is new, and flushes batches to the Emitter so the UI fills live.
type Collector struct {
	Target Target

	g     *graph.Graph
	em    Emitter
	name  string // current source name, for log attribution
	scope Scope  // active-probing allowlist

	// resolved holds the IPs that in-scope names resolved to during this scan.
	// Shared (by pointer) between every source's collector.
	resolved *resolvedSet

	// auth carries a session cookie obtained by the login step, shared (by
	// pointer) with every source's collector so later stages scan authenticated.
	auth *authState

	mu      sync.Mutex
	pending graph.Delta

	nNodes, nEdges int // new nodes/edges this collector created (timing stats)

	// onProgress, set by the pipeline per source, re-emits the scan's progress
	// with this source's internal fraction. nil for collectors the pipeline did
	// not wire (e.g. the base collector or test collectors).
	onProgress func(done, total int)
}

// SetProgress wires a sub-progress reporter for this source's collector. The
// pipeline sets it; a source then calls Progress to advance the bar mid-run.
func (c *Collector) SetProgress(fn func(done, total int)) { c.onProgress = fn }

// Progress reports the running source's internal progress (e.g. fuzz words
// probed out of total). It is safe to call concurrently and from a collector
// with no reporter wired (then it does nothing).
func (c *Collector) Progress(done, total int) {
	if c.onProgress != nil {
		c.onProgress(done, total)
	}
}

// resolvedSet remembers what in-scope names resolved to. Local addresses are
// kept apart: "localhost.example.com → 127.0.0.1" or "router.example.com →
// 192.168.1.1" point at the user's own computer and network, not the target's.
type resolvedSet struct {
	mu         sync.Mutex
	ips        map[string]bool
	localIPs   map[string]bool
	localHosts map[string]bool
	// internal: the target itself lives on a local address, so the user scans
	// an internal network and its other local addresses belong to the target.
	internal bool
}

func newResolvedSet() *resolvedSet {
	return &resolvedSet{ips: map[string]bool{}, localIPs: map[string]bool{}, localHosts: map[string]bool{}}
}

func (s *resolvedSet) hasIP(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ips[ip] || s.internal && s.localIPs[ip]
}

// refuses reports whether a name leads to a local address that is not the target's.
func (s *resolvedSet) refuses(host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.internal && s.localHosts[host]
}

// IsLocalIP reports whether an address only means something on this computer or
// its network: loopback, private, link-local (cloud metadata), unspecified.
func IsLocalIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast()
}

// normIP returns the canonical form of an IP literal (brackets stripped), or "".
func normIP(s string) string {
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(s), "[]"))
	if ip == nil {
		return ""
	}
	return ip.String()
}

// added reports how many new nodes and edges this collector created.
func (c *Collector) added() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nNodes, c.nEdges
}

// NewCollector creates a collector bound to a graph and emitter.
func NewCollector(t Target, g *graph.Graph, em Emitter) *Collector {
	return &Collector{Target: t, g: g, em: em, resolved: newResolvedSet(), auth: &authState{}}
}

// SetScope sets the active-probing allowlist.
func (c *Collector) SetScope(s Scope) { c.scope = s }

// Scope returns the scope this scan enforces.
func (c *Collector) Scope() Scope { return c.scope }

// InScope reports whether an active source may probe the given host. Active
// sources MUST gate every outbound probe on this so intrusive traffic never
// reaches hosts the user is not authorized to test.
//
// An IP is in scope when the static scope allows it (target IP, extra CIDR) or
// when an in-scope name resolved to it during this scan (MarkResolved).
func (c *Collector) InScope(host string) bool {
	if c.scope.Strict() && c.scope.Excluded(host) {
		return false
	}
	if c.scope.Allows(host) {
		return c.resolved == nil || !c.resolved.refuses(graph.HostKey(host))
	}
	if ip := normIP(host); ip != "" && c.resolved != nil {
		return c.resolved.hasIP(ip)
	}
	return false
}

// MarkResolved records that host currently resolves (live DNS) to ip. When the
// host is in scope, the IP becomes in scope for active probing too. Historical
// data (passive DNS) must NOT be recorded here: an IP a name pointed to years
// ago may belong to someone else today.
func (c *Collector) MarkResolved(host, ip string) {
	if c.resolved == nil || !c.scope.Allows(host) {
		return
	}
	n := normIP(ip)
	if n == "" {
		return
	}
	host = graph.HostKey(host)
	local := IsLocalIP(net.ParseIP(n)) && !c.scope.Allows(n)
	r := c.resolved
	r.mu.Lock()
	news := false
	switch {
	case !local:
		r.ips[n] = true
	case host == c.Target.Domain:
		r.internal, r.localIPs[n] = true, true
	default:
		news = !r.localHosts[host]
		r.localIPs[n], r.localHosts[host] = true, true
	}
	r.mu.Unlock()
	if news {
		c.Log(LogInfo, host+" → "+n+": локальный адрес, активно не сканируется (если это сеть цели, добавьте адрес в область)")
	}
}

// forSource returns a shallow copy tagged with a source name for logging.
func (c *Collector) forSource(name string) *Collector {
	return &Collector{Target: c.Target, g: c.g, em: c.em, name: name, scope: c.scope, resolved: c.resolved, auth: c.auth}
}

// authState is the session cookie the login step obtained, shared across every
// source's collector so later stages can scan an authenticated area.
type authState struct {
	mu     sync.Mutex
	cookie string
}

// SetAuthCookie records a session Cookie header value for the rest of the scan.
func (c *Collector) SetAuthCookie(cookie string) {
	if c.auth == nil {
		return
	}
	c.auth.mu.Lock()
	c.auth.cookie = cookie
	c.auth.mu.Unlock()
}

// AuthCookie returns the session Cookie header value, or "" if login is not in use.
func (c *Collector) AuthCookie() string {
	if c.auth == nil {
		return ""
	}
	c.auth.mu.Lock()
	defer c.auth.mu.Unlock()
	return c.auth.cookie
}

// Node adds or merges a node and buffers it for the UI. It returns the id so
// callers can wire edges to it.
//
// The node is buffered both when newly created AND when props are merged into an
// existing node, so enrichment added by a later source (e.g. EPSS scores on a
// CVE, WHOIS country on the root) actually reaches the frontend. Merging without
// re-emitting was a bug: the UI only ever saw the first source's props.
func (c *Collector) Node(t graph.NodeType, key, label string, props map[string]any) string {
	key = strings.TrimSpace(key)
	if t == graph.NodeSubdomain || t == graph.NodeDomain {
		if strings.EqualFold(strings.TrimSuffix(label, "."), strings.TrimSuffix(key, ".")) {
			label = graph.HostKey(key)
		}
		key = graph.HostKey(key)
	}
	if key == "" {
		return "" // e.g. a null MX "." — never create a nameless "subdomain:" node
	}
	if strings.TrimSpace(label) == "" {
		label = key
	}
	id := graph.NodeID(t, key)
	// A host name reported as a "subdomain" may already exist as the root
	// "domain" node (or vice versa): reuse that node instead of creating a
	// duplicate of the same host under a second type.
	if t == graph.NodeSubdomain || t == graph.NodeDomain {
		if existing, ok := c.g.Resolve(id); ok {
			id = existing
		}
	}
	if t == graph.NodeSubdomain && c.foreign(key) {
		p := make(map[string]any, len(props)+1) // never write into the caller's map
		for k, v := range props {
			p[k] = v
		}
		p["external"] = true
		props = p
	}
	merged, isNew := c.g.AddNode(&graph.Node{ID: id, Type: t, Label: label, Props: props})
	if isNew || len(props) > 0 {
		c.mu.Lock()
		c.pending.Nodes = append(c.pending.Nodes, merged)
		if isNew {
			c.nNodes++
		}
		c.mu.Unlock()
	}
	return id
}

// foreign reports whether host lies outside the domains of a domain target. An
// IP target has no domain of its own to compare with, so nothing is foreign.
func (c *Collector) foreign(host string) bool {
	if c.Target.Domain == "" {
		return false
	}
	s := c.scope
	if len(s.domains) == 0 { // no scope installed (tests, tools)
		s = NewScope(c.Target, true, nil)
	}
	return !s.OwnName(host)
}

// Edge links two existing node ids and buffers it if newly created. Host ids of
// the wrong type are resolved to the node that really exists; an edge whose
// endpoint does not exist at all is silently dropped.
func (c *Collector) Edge(source, target, label string) {
	if source == "" || target == "" {
		return
	}
	source, okS := c.g.Resolve(source)
	target, okT := c.g.Resolve(target)
	if !okS || !okT {
		return
	}
	e, isNew := c.g.AddEdge(source, target, label)
	if isNew {
		c.mu.Lock()
		c.pending.Edges = append(c.pending.Edges, e)
		c.nEdges++
		c.mu.Unlock()
	}
}

// rootID is the node id of the scan target.
func (c *Collector) rootID() string {
	if c.Target.IsIP {
		return graph.NodeID(graph.NodeIP, c.Target.IP)
	}
	if c.Target.Domain != "" {
		return graph.NodeID(graph.NodeDomain, c.Target.Domain)
	}
	return ""
}

// HostID returns the id of the existing node for a host name or IP, whichever
// type it was stored as (domain, subdomain or ip). Falls back to a subdomain id.
func (c *Collector) HostID(host string) string {
	id, _ := c.g.Resolve(graph.NodeID(graph.NodeSubdomain, host))
	return id
}

// Find returns the id of the node of a host name or IP, if there is one.
func (c *Collector) Find(host string) (string, bool) {
	return c.g.Resolve(graph.NodeID(graph.NodeSubdomain, host))
}

// Flush sends everything buffered since the last flush to the UI.
//
// Every source has its own collector and buffer, so an edge buffered here may
// point at a node that a DIFFERENT source created and has not flushed yet. To
// guarantee the UI never receives an edge before its endpoints, the endpoint
// nodes are attached to the same delta (the UI merges duplicates idempotently).
func (c *Collector) Flush() {
	c.mu.Lock()
	d := c.pending
	c.pending = graph.Delta{}
	c.mu.Unlock()
	if len(d.Edges) > 0 {
		have := make(map[string]bool, len(d.Nodes))
		for _, n := range d.Nodes {
			have[n.ID] = true
		}
		var extra []*graph.Node
		for _, e := range d.Edges {
			for _, id := range [2]string{e.Source, e.Target} {
				if have[id] {
					continue
				}
				have[id] = true
				if n, ok := c.g.Copy(id); ok {
					extra = append(extra, n)
				}
			}
		}
		d.Nodes = append(extra, d.Nodes...)
	}
	if !d.Empty() && c.em != nil {
		c.em.EmitDelta(d)
	}
}

// ListByType exposes discovered node keys of a type to active sources (e.g. the
// set of IPs for a port scan).
func (c *Collector) ListByType(t graph.NodeType) []string { return c.g.ListByType(t) }

// Finding records a security issue / misconfiguration as a node, linked to the
// affected target. severity is one of: critical, high, medium, low, info.
func (c *Collector) Finding(severity, key, title, description, targetID string) {
	id := c.Node(graph.NodeFinding, key, title, map[string]any{
		"severity":    severity,
		"description": description,
		"source":      c.name,
	})
	if id == "" {
		return
	}
	// Link to the affected target; if that node can't be found (e.g. a URL id
	// built from a tool's output that never became a node), fall back to the
	// scan root so the finding is never an orphan floating in the graph.
	if t, ok := c.g.Resolve(targetID); targetID != "" && ok {
		c.Edge(t, id, "finding")
	} else if root := c.rootID(); root != "" {
		c.Edge(root, id, "finding")
	}
}

// Evidence attaches proof to a finding recorded with the same key: what was
// requested and what came back. Callers must mask secrets first — evidence is
// stored in the history and printed in reports.
func (c *Collector) Evidence(key, text string) {
	if text = strings.TrimSpace(text); text == "" {
		return
	}
	if _, ok := c.g.Copy(graph.NodeID(graph.NodeFinding, key)); !ok {
		return // no such finding: never create a nameless one
	}
	c.Node(graph.NodeFinding, key, "", map[string]any{"evidence": text})
}

// GetNode returns a SNAPSHOT COPY of a discovered node for reading its props
// (used by the CVE engine, liveBaseURLs, the TLS source…). It must be a copy:
// other sources of the same stage merge props into the live node concurrently,
// and reading the shared map during that write is a fatal, unrecoverable
// "concurrent map read and map write".
func (c *Collector) GetNode(t graph.NodeType, key string) (*graph.Node, bool) {
	return c.g.Copy(graph.NodeID(t, key))
}

// Logf emits a formatted progress line attributed to the current source.
func (c *Collector) Log(level LogLevel, msg string) {
	if c.em != nil {
		c.em.EmitLog(LogLine{Source: c.name, Level: level, Message: msg})
	}
}

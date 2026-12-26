package mcpscan

import (
	"testing"

	"attackcanvas/internal/config"
	"attackcanvas/internal/scan"
)

// TestRunWiresOriginIPs proves an MCP-driven scan carries the configured
// origin-IP overrides on the context its sources run with, so the CDN/WAF
// origin bypass works through the MCP server exactly as it does in the GUI.
func TestRunWiresOriginIPs(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	src := &stubSource{name: "capture"}
	cfg := config.Default()
	cfg.OriginIPs = map[string]string{"example.com": "127.0.0.1"}

	r := New(cfg, nil, buildStub(src))
	defer r.Close()

	id, err := r.Start("example.com", "standard", false, nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitStatus(t, r, id, Done)

	src.mu.Lock()
	ctx := src.gotCtx
	src.mu.Unlock()
	if ctx == nil {
		t.Fatal("source was never run")
	}
	got := scan.OriginFromContext(ctx)
	if got["example.com"] != "127.0.0.1" {
		t.Fatalf("origin map on scan context = %v, want example.com->127.0.0.1", got)
	}
}

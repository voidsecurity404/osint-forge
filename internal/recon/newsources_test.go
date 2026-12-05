package recon

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"osint-forge/internal/config"
	"osint-forge/internal/core"
	"osint-forge/internal/graph"
)

func newTestCollector(domain string) *core.Collector {
	c := core.NewCollector(core.ParseTarget(domain), graph.New(), nil)
	c.Node(graph.NodeDomain, domain, domain, nil)
	return c
}

func TestPermutations(t *testing.T) {
	known := []string{"api.example.com", "web2.example.com", "www.example.com", "mail.other.org"}
	got := Permutations("example.com", known)
	for _, want := range []string{
		"api-dev.example.com", "dev-api.example.com", "dev.api.example.com", "api2.example.com",
		"web1.example.com", "web3.example.com", "web2-staging.example.com",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, h := range got {
		if slices.Contains(known, h) {
			t.Errorf("known host regenerated: %s", h)
		}
		if strings.HasPrefix(h, "www") || strings.Contains(h, "other.org") {
			t.Errorf("unexpected candidate %s", h)
		}
		if !strings.HasSuffix(h, ".example.com") {
			t.Errorf("candidate outside domain: %s", h)
		}
	}
}

func TestPermutationsCapKeepsEverySeed(t *testing.T) {
	var known []string
	for _, p := range []string{"aaa", "mmm", "zzz"} {
		known = append(known, p+".example.com")
	}
	got := Permutations("example.com", known)
	// The cheapest rule (numbers) runs over every seed before any word rule.
	for _, want := range []string{"aaa1.example.com", "mmm1.example.com", "zzz1.example.com"} {
		if !slices.Contains(got, want) {
			t.Errorf("seed lost: %s", want)
		}
	}
}

func TestPermutationSourceFiltersWildcard(t *testing.T) {
	c := newTestCollector("example.com")
	c.Node(graph.NodeSubdomain, "api.example.com", "api.example.com", nil)
	s := PermutationSource{
		Cfg: config.Config{SubdomainPermutations: true, MaxConcurrent: 4},
		Lookup: func(_ context.Context, host string, _ int) []string {
			switch {
			case host == "api-dev.example.com":
				return []string{"10.0.0.7"}
			case strings.HasPrefix(host, "zzz"): // wildcard probe
				return []string{"10.9.9.9"}
			case host == "api2.example.com":
				return []string{"10.9.9.9"} // only the wildcard IP → noise
			}
			return nil
		},
	}
	if err := s.Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	subs := c.ListByType(graph.NodeSubdomain)
	if !slices.Contains(subs, "api-dev.example.com") {
		t.Errorf("live permutation not added: %v", subs)
	}
	if slices.Contains(subs, "api2.example.com") {
		t.Error("wildcard-only answer must be dropped")
	}
}

func TestVTSubdomainsPaginates(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("x-apikey") != "k" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Query().Get("cursor") == "" {
			w.Write([]byte(`{"data":[{"id":"a.example.com"},{"id":"evil.com"}],"meta":{"cursor":"c2"}}`))
			return
		}
		w.Write([]byte(`{"data":[{"id":"b.example.com."}],"meta":{}}`))
	}))
	defer srv.Close()

	c := newTestCollector("example.com")
	s := VTSubdomainsSource{Cfg: config.Config{VirusTotalKey: "k"}, Base: srv.URL}
	if !s.Applicable(c.Target) {
		t.Fatal("should apply with a key")
	}
	if err := s.Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	subs := c.ListByType(graph.NodeSubdomain)
	slices.Sort(subs)
	if !slices.Equal(subs, []string{"a.example.com", "b.example.com"}) || calls != 2 {
		t.Fatalf("subs=%v calls=%d", subs, calls)
	}
	if (VTSubdomainsSource{}).Applicable(c.Target) {
		t.Error("no key → skipped")
	}
}

func TestURLScanSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "domain%3Aexample.com") {
			t.Errorf("query = %s", r.URL.RawQuery)
		}
		w.Write([]byte(`{"results":[
		  {"page":{"domain":"shop.example.com","url":"https://shop.example.com/cart?id=5"},"task":{"url":"https://shop.example.com/"}},
		  {"page":{"domain":"cdn.other.net","url":"https://cdn.other.net/x.js"},"task":{"url":"https://example.com/"}},
		  {"page":{"domain":"example.com","url":"https://example.com/"},"task":{"url":"javascript:alert(1)"}}
		]}`))
	}))
	defer srv.Close()

	c := newTestCollector("example.com")
	if err := (URLScanSource{Cfg: config.Config{}, Base: srv.URL}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if subs := c.ListByType(graph.NodeSubdomain); !slices.Equal(subs, []string{"shop.example.com"}) {
		t.Errorf("subdomains = %v", subs)
	}
	if urls := c.ListByType(graph.NodeURL); !slices.Equal(urls, []string{"https://shop.example.com/cart?id=5"}) {
		t.Errorf("urls = %v", urls)
	}
}

func TestURLScan429IsWarning(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) }))
	defer srv.Close()
	if err := (URLScanSource{Base: srv.URL}).Run(context.Background(), newTestCollector("example.com")); err != nil {
		t.Fatalf("429 must not fail the source: %v", err)
	}
}

func TestOTXWithoutKeyIsSkippedNotFailed(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	defer srv.Close()
	c := core.NewCollector(core.ParseTarget("example.com"), graph.New(), nil)
	if err := (OTXSource{Endpoint: srv.URL}).Run(context.Background(), c); err != nil {
		t.Fatalf("a missing key is not an error: %v", err)
	}
	if called {
		t.Error("no request may be sent without a key (OTX answers 403)")
	}
}

func TestOTXSendsKeyAndParses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-OTX-API-KEY") != "k123" {
			w.WriteHeader(403)
			return
		}
		w.Write([]byte(`{"passive_dns":[{"hostname":"mail.example.com","address":"192.0.2.10"},{"hostname":"evil.org","address":"192.0.2.11"}]}`))
	}))
	defer srv.Close()
	c := core.NewCollector(core.ParseTarget("example.com"), graph.New(), nil)
	c.Node(graph.NodeDomain, "example.com", "example.com", nil)
	if err := (OTXSource{Cfg: config.Config{OTXKey: "k123"}, Endpoint: srv.URL}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if subs := c.ListByType(graph.NodeSubdomain); len(subs) != 1 || subs[0] != "mail.example.com" {
		t.Errorf("subdomains = %v (other domains must be ignored)", subs)
	}
	err := (OTXSource{Cfg: config.Config{OTXKey: "wrong"}, Endpoint: srv.URL}).Run(context.Background(), core.NewCollector(core.ParseTarget("example.com"), graph.New(), nil))
	if err == nil || !strings.Contains(err.Error(), "ключ") {
		t.Errorf("a rejected key must say so, got %v", err)
	}
	if strings.Contains(fmt.Sprint(err), "k123") || strings.Contains(fmt.Sprint(err), "wrong") {
		t.Error("the key must never appear in an error")
	}
}

func TestCrtShFallsBackToCertSpotter(t *testing.T) {
	crt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }))
	defer crt.Close()
	spot := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/issuances" || r.URL.Query().Get("domain") != "example.com" {
			t.Errorf("unexpected CertSpotter request %s", r.URL)
		}
		w.Write([]byte(`[{"dns_names":["*.example.com","example.com","api.example.com"]},{"dns_names":["dev.example.com","other.org"]}]`))
	}))
	defer spot.Close()
	c := newTestCollector("example.com")
	s := CrtShSource{Endpoint: crt.URL + "/", FallbackEndpoint: spot.URL, Pauses: []time.Duration{time.Millisecond}}
	if err := s.Run(context.Background(), c); err != nil {
		t.Fatalf("fallback should have saved the source: %v", err)
	}
	if got := c.ListByType(graph.NodeSubdomain); !slices.Equal(got, []string{"api.example.com", "dev.example.com"}) {
		t.Errorf("subdomains = %v", got)
	}
}

func TestCrtShBothDownIsAnError(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer down.Close()
	s := CrtShSource{Endpoint: down.URL + "/", FallbackEndpoint: down.URL, Pauses: []time.Duration{time.Millisecond}}
	err := s.Run(context.Background(), newTestCollector("example.com"))
	if err == nil || !strings.Contains(err.Error(), "CertSpotter") {
		t.Errorf("both sources down must be reported, got %v", err)
	}
}

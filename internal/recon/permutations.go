package recon

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"osint-forge/internal/config"
	"osint-forge/internal/core"
	"osint-forge/internal/graph"
)

// PermutationSource generates variations of the subdomains already found
// (api.example.com → api-dev, dev-api, api2, staging.api…) and keeps only the
// ones that actually resolve. Organisations name hosts after patterns; the
// wordlist brute-force cannot know "payments-v2-staging", but a permutation of
// a discovered "payments" can. Runs after discovery, alongside dns-resolve.
//
// DNS queries go to public resolvers, as with the brute-force; wildcard
// answers are filtered out the same way.
type PermutationSource struct {
	Cfg config.Config
	// Lookup is a test hook (nil = fastLookupA over public resolvers).
	Lookup func(ctx context.Context, host string, idx int) []string
}

func (PermutationSource) Name() string      { return "permutations" }
func (PermutationSource) Stage() core.Stage { return core.StageResolve }
func (s PermutationSource) Applicable(t core.Target) bool {
	return t.Domain != "" && s.Cfg.SubdomainPermutations
}

// permWords is ordered by how common the pattern is in real naming.
var permWords = []string{
	"dev", "staging", "test", "stage", "prod", "qa", "uat", "beta", "api", "admin",
	"internal", "old", "new", "v2", "v1", "demo", "sandbox", "preprod", "stg", "int",
	"development", "legacy", "backup", "app", "portal", "mgmt", "corp", "vpn",
}

const (
	permMaxBases      = 150  // subdomains used as seeds
	permMaxCandidates = 6000 // DNS queries per scan
)

var digitsRe = regexp.MustCompile(`\d+`)

// Permutations returns candidate host names derived from the known subdomains
// of domain, excluding names already known. Deterministic and bounded.
func Permutations(domain string, known []string) []string {
	have := map[string]bool{}
	var prefixes []string
	for _, h := range known {
		h = strings.ToLower(h)
		have[h] = true
		if !strings.HasSuffix(h, "."+domain) {
			continue
		}
		prefixes = append(prefixes, strings.TrimSuffix(h, "."+domain))
	}
	sort.Strings(prefixes)
	if len(prefixes) > permMaxBases {
		prefixes = prefixes[:permMaxBases]
	}

	seen := map[string]bool{}
	var out []string
	add := func(prefix string) {
		prefix = strings.Trim(prefix, ".-")
		if prefix == "" || strings.Contains(prefix, "..") || strings.Contains(prefix, "--") {
			return
		}
		for _, l := range strings.Split(prefix, ".") {
			if len(l) == 0 || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
				return
			}
		}
		h := prefix + "." + domain
		if !have[h] && !seen[h] && len(h) <= 253 && len(out) < permMaxCandidates {
			seen[h] = true
			out = append(out, h)
		}
	}

	type seed struct{ p, first, rest string }
	var seeds []seed
	for _, p := range prefixes {
		labels := strings.Split(p, ".")
		if labels[0] == "*" || labels[0] == "www" {
			continue
		}
		seeds = append(seeds, seed{p, labels[0], strings.Join(labels[1:], ".")})
	}
	join := func(sd seed, l string) string {
		if sd.rest == "" {
			return l
		}
		return l + "." + sd.rest
	}

	// Rules run in order of likelihood, each over ALL seeds, so the candidate
	// cap cuts the least likely variations — never whole subdomains.
	// 1. Number variations: api2 → api1, api3; api → api1, api2.
	for _, sd := range seeds {
		if loc := digitsRe.FindStringIndex(sd.first); loc != nil {
			n, _ := strconv.Atoi(sd.first[loc[0]:loc[1]])
			for _, d := range []int{n - 1, n + 1, n + 2} {
				if d >= 0 {
					add(join(sd, sd.first[:loc[0]]+strconv.Itoa(d)+sd.first[loc[1]:]))
				}
			}
		} else {
			for _, d := range []string{"1", "2", "-1", "-2", "3", "01", "02"} {
				add(join(sd, sd.first+d))
			}
		}
	}
	// 2. Environment words, most common first.
	for _, w := range permWords {
		for _, sd := range seeds {
			if w == sd.first {
				continue
			}
			add(join(sd, sd.first+"-"+w)) // api-dev
			add(join(sd, w+"-"+sd.first)) // dev-api
			add(w + "." + sd.p)           // dev.api
			add(join(sd, sd.first+w))     // apidev
		}
	}
	return out
}

func (s PermutationSource) Run(ctx context.Context, c *core.Collector) error {
	lookup := s.Lookup
	if lookup == nil {
		lookup = fastLookupA
	}
	domain := c.Target.Domain
	domID := graph.NodeID(graph.NodeDomain, domain)
	cands := Permutations(domain, c.ListByType(graph.NodeSubdomain))
	if len(cands) == 0 {
		c.Log(core.LogInfo, "перестановки: нет подходящих поддоменов-образцов (нужны найденные имена вроде api.*, dev.*) — пропущено")
		return nil
	}

	// Wildcard IPs at the domain and at each seed's parent zone are noise.
	wildcard := map[string]bool{}
	for i := 0; i < len(dnsResolvers); i++ {
		for _, ip := range lookup(ctx, randSub()+"."+domain, i) {
			wildcard[ip] = true
		}
	}

	conc := s.Cfg.MaxConcurrent * 8
	if conc < 100 {
		conc = 100
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	var found, idx int64
	for _, host := range cands {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()
			ips := lookup(ctx, host, int(atomic.AddInt64(&idx, 1)))
			real := false
			for _, ip := range ips {
				if !wildcard[ip] {
					real = true
				}
			}
			if !real {
				return
			}
			subID := c.Node(graph.NodeSubdomain, host, host, map[string]any{"via": "permutation"})
			c.Edge(domID, subID, "subdomain")
			for _, ip := range ips {
				ipID := c.Node(graph.NodeIP, ip, ip, nil)
				c.Edge(subID, ipID, "resolves_to")
				c.MarkResolved(host, ip)
			}
			atomic.AddInt64(&found, 1)
			c.Flush()
		}(host)
	}
	wg.Wait()
	c.Log(core.LogInfo, fmt.Sprintf("permutations: найдено живых %d из %d вариантов", found, len(cands)))
	return nil
}

package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"osint-forge/internal/config"
	"osint-forge/internal/core"
	"osint-forge/internal/graph"
)

// BucketSource looks for cloud storage buckets (AWS S3, Google Cloud Storage,
// Azure Blob) belonging to the target and reports their state:
//
//   - REFERENCED buckets — names found in the target's own JavaScript or as a
//     CNAME target of one of its hosts (bucket nodes created by js-analyze /
//     DNS). Ownership is certain. A referenced bucket that does NOT exist is a
//     bucket takeover: anyone can register that name and serve content the
//     target's pages load.
//   - GUESSED buckets — permutations of the organisation name (example-dev,
//     example-backup…). Ownership is NOT verified: a public bucket with a
//     matching name may belong to someone else, so it is reported at a lower
//     severity with an explicit caveat.
//
// Requests go only to the cloud providers' public endpoints, never to the
// target, but listing a bucket is still an active check, so this source runs
// only with consent.
type BucketSource struct {
	Cfg config.Config
	// Test hooks: provider endpoints and the DNS lookup (nil = real ones).
	S3Base, GCSBase string
	AzureURL        func(account, container string) string
	LookupHost      func(ctx context.Context, host string) ([]string, error)
}

func (BucketSource) Name() string      { return "buckets" }
func (BucketSource) Stage() core.Stage { return core.StagePost }

// Applicable for every target: an IP target's pages can reference buckets too
// (JS, CNAMEs). Only the name guessing needs a domain.
func (s BucketSource) Applicable(t core.Target) bool {
	return s.Cfg.BucketChecks
}

// Bucket states.
const (
	bucketMissing = "missing" // does not exist
	bucketPrivate = "private" // exists, listing denied
	bucketPublic  = "public"  // exists, anonymous listing allowed
)

// bucketRef is one bucket to check.
type bucketRef struct {
	Provider string // s3 | gcs | azure
	Name     string // bucket / storage account (azure)
	Ref      string // where it was referenced ("" = guessed)
	FromID   string // node that referenced it (edge source)
}

func (b bucketRef) key() string { return b.Provider + ":" + b.Name }

var providerName = map[string]string{"s3": "AWS S3", "gcs": "Google Cloud Storage", "azure": "Azure Blob"}

// --- extracting bucket references from text / host names -------------------

var bucketRefRes = []struct {
	provider string
	re       *regexp.Regexp
}{
	// virtual-hosted S3: name.s3.amazonaws.com, name.s3.us-east-1.amazonaws.com, name.s3-website-…
	{"s3", regexp.MustCompile(`(?i)\b([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com`)},
	// path-style S3: s3.amazonaws.com/name, s3.eu-west-1.amazonaws.com/name
	// (the host must START with "s3", not be name.s3.amazonaws.com/path).
	{"s3", regexp.MustCompile(`(?i)(?:^|[^a-z0-9.\-])s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])`)},
	{"gcs", regexp.MustCompile(`(?i)(?:^|[^a-z0-9.\-])storage\.(?:googleapis|cloud\.google)\.com/([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])`)},
	{"gcs", regexp.MustCompile(`(?i)\b([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])\.storage\.googleapis\.com`)},
	{"gcs", regexp.MustCompile(`(?i)\bgs://([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])`)},
	{"azure", regexp.MustCompile(`(?i)\b([a-z0-9]{3,24})\.blob\.core\.windows\.net`)},
	{"s3", regexp.MustCompile(`(?i)\bs3://([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])`)},
}

// FindBucketRefs extracts provider:name references from free text (JS source,
// HTML, a CNAME target). Generic API hosts (s3.amazonaws.com itself) are
// filtered out.
func FindBucketRefs(text string) []bucketRef {
	seen := map[string]bool{}
	var out []bucketRef
	for _, br := range bucketRefRes {
		for _, m := range br.re.FindAllStringSubmatch(text, -1) {
			name := strings.ToLower(m[1])
			if name == "s3" || name == "www" || strings.HasPrefix(name, "s3-") || strings.HasPrefix(name, "s3.") {
				continue
			}
			r := bucketRef{Provider: br.provider, Name: name}
			if !seen[r.key()] {
				seen[r.key()] = true
				out = append(out, r)
			}
		}
	}
	return out
}

// RecordBucketRefs adds bucket nodes for every reference found in text and
// links them to the node that referenced them. Used by js-analyze; the bucket
// source checks these nodes later (Post stage).
func RecordBucketRefs(c *core.Collector, text, fromID, where string) int {
	refs := FindBucketRefs(text)
	for _, r := range refs {
		id := c.Node(graph.NodeBucket, r.key(), r.Name+" ("+providerName[r.Provider]+")", map[string]any{
			"provider": r.Provider, "name": r.Name, "referenced_in": where, "owner_verified": true,
		})
		c.Edge(fromID, id, "references")
	}
	return len(refs)
}

// --- guessing names ---------------------------------------------------------

var bucketWords = []string{
	"dev", "development", "staging", "stage", "test", "qa", "prod", "production",
	"backup", "backups", "bak", "data", "db", "logs", "assets", "static", "media",
	"images", "img", "files", "uploads", "public", "private", "cdn", "web", "www",
	"internal", "archive", "docs", "reports", "export",
}

// orgBase returns the organisation label of a domain: "shop.example.co.uk" → "example".
func orgBase(domain string) (base, apex string) {
	apex, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(domain))
	if err != nil {
		apex = strings.ToLower(domain)
	}
	base = apex
	if i := strings.IndexByte(apex, '.'); i > 0 {
		base = apex[:i]
	}
	return base, apex
}

// GuessBucketNames returns candidate S3/GCS bucket names and Azure storage
// account names for a domain.
func GuessBucketNames(domain string) (s3gcs, azure []string) {
	base, apex := orgBase(domain)
	set := map[string]bool{}
	add := func(n string) {
		if l := len(n); l >= 3 && l <= 63 {
			set[n] = true
		}
	}
	add(base)
	add(apex)
	add("www." + apex)
	add(strings.ReplaceAll(apex, ".", "-"))
	for _, w := range bucketWords {
		add(base + "-" + w)
		add(base + w)
		add(w + "-" + base)
		add(base + "." + w)
	}
	for n := range set {
		s3gcs = append(s3gcs, n)
	}
	sort.Strings(s3gcs)

	alnum := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	az := map[string]bool{}
	for _, n := range append([]string{base}, func() []string {
		var l []string
		for _, w := range []string{"dev", "prod", "staging", "backup", "data", "files", "assets", "static", "media", "storage"} {
			l = append(l, base+w)
		}
		return l
	}()...) {
		if a := alnum(n); len(a) >= 3 && len(a) <= 24 {
			az[a] = true
		}
	}
	for n := range az {
		azure = append(azure, n)
	}
	sort.Strings(azure)
	return s3gcs, azure
}

// azureContainers are common container names tried on an existing account
// (Azure has no anonymous way to list the containers themselves).
var azureContainers = []string{"public", "files", "assets", "images", "media", "static", "uploads", "backup", "data", "$web"}

// --- checking ---------------------------------------------------------------

var bucketClient = &http.Client{
	Timeout: 12 * time.Second,
	// Never follow redirects: S3's 301 to the bucket's region is itself the answer.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (s BucketSource) get(ctx context.Context, url string) (int, http.Header, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, ""
	}
	req.Header.Set("User-Agent", s.Cfg.HTTPUserAgent)
	resp, err := bucketClient.Do(req)
	if err != nil {
		return 0, nil, ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, resp.Header, string(b)
}

// bucketResult is the outcome of checking one bucket.
type bucketResult struct {
	bucketRef
	State  string
	URL    string // URL that showed the state (listing URL for public)
	Region string
	Sample []string // a few object keys from a public listing
}

var xmlKeyRe = regexp.MustCompile(`<(?:Key|Name)>([^<]{1,200})</(?:Key|Name)>`)

func sampleKeys(body string) []string {
	var keys []string
	for _, m := range xmlKeyRe.FindAllStringSubmatch(body, 6) {
		keys = append(keys, m[1])
	}
	return keys
}

// classifyListing maps an S3/GCS-style XML response to a bucket state.
// ok=false means the answer was inconclusive (network error, 5xx…).
func classifyListing(code int, body string) (state string, ok bool) {
	switch {
	case code == 200 && strings.Contains(body, "<ListBucketResult"):
		return bucketPublic, true
	case code == 404 || strings.Contains(body, "NoSuchBucket"):
		return bucketMissing, true
	case code == 403 || code == 401 || code == 301 || code == 307 ||
		strings.Contains(body, "AccessDenied") || strings.Contains(body, "AllAccessDisabled"):
		return bucketPrivate, true
	case code == 400 && strings.Contains(body, "InvalidBucketName"):
		return bucketMissing, true
	}
	return "", false
}

func (s BucketSource) checkS3(ctx context.Context, b bucketRef) (bucketResult, bool) {
	base := s.S3Base
	if base == "" {
		base = "https://s3.amazonaws.com"
	}
	u := base + "/" + b.Name + "/"
	code, hdr, body := s.get(ctx, u)
	if code == 0 {
		return bucketResult{}, false
	}
	r := bucketResult{bucketRef: b, URL: u}
	r.Region = hdr.Get("X-Amz-Bucket-Region")
	// Bucket lives in another region: S3 answers 301 with the region; ask there.
	if (code == 301 || code == 307) && r.Region != "" && s.S3Base == "" {
		u = "https://s3." + r.Region + ".amazonaws.com/" + b.Name + "/"
		if c2, _, b2 := s.get(ctx, u); c2 != 0 {
			code, body, r.URL = c2, b2, u
		}
	}
	state, ok := classifyListing(code, body)
	if !ok {
		return bucketResult{}, false
	}
	r.State = state
	if state == bucketPublic {
		r.Sample = sampleKeys(body)
	}
	return r, true
}

func (s BucketSource) checkGCS(ctx context.Context, b bucketRef) (bucketResult, bool) {
	base := s.GCSBase
	if base == "" {
		base = "https://storage.googleapis.com"
	}
	u := base + "/" + b.Name + "/"
	code, _, body := s.get(ctx, u)
	state, ok := classifyListing(code, body)
	if code == 0 || !ok {
		return bucketResult{}, false
	}
	r := bucketResult{bucketRef: b, URL: u, State: state}
	if state == bucketPublic {
		r.Sample = sampleKeys(body)
	}
	return r, true
}

func (s BucketSource) checkAzure(ctx context.Context, b bucketRef) (bucketResult, bool) {
	lookup := s.LookupHost
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	host := b.Name + ".blob.core.windows.net"
	if _, err := lookup(ctx, host); err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return bucketResult{bucketRef: b, State: bucketMissing, URL: "https://" + host}, true
		}
		return bucketResult{}, false
	}
	urlFor := s.AzureURL
	if urlFor == nil {
		urlFor = func(acct, cont string) string {
			return "https://" + acct + ".blob.core.windows.net/" + cont + "?restype=container&comp=list"
		}
	}
	r := bucketResult{bucketRef: b, State: bucketPrivate, URL: "https://" + host}
	for _, cont := range azureContainers {
		if ctx.Err() != nil {
			break
		}
		u := urlFor(b.Name, cont)
		code, _, body := s.get(ctx, u)
		if code == 200 && strings.Contains(body, "<EnumerationResults") {
			r.State, r.URL, r.Sample = bucketPublic, u, sampleKeys(body)
			break
		}
	}
	return r, true
}

func (s BucketSource) check(ctx context.Context, b bucketRef) (bucketResult, bool) {
	switch b.Provider {
	case "s3":
		return s.checkS3(ctx, b)
	case "gcs":
		return s.checkGCS(ctx, b)
	case "azure":
		return s.checkAzure(ctx, b)
	}
	return bucketResult{}, false
}

// --- run --------------------------------------------------------------------

func (s BucketSource) Run(ctx context.Context, c *core.Collector) error {
	rootID := graph.NodeID(graph.NodeDomain, c.Target.Domain)
	if c.Target.Domain == "" {
		rootID = graph.NodeID(graph.NodeIP, c.Target.IP)
	}

	// 1. Referenced buckets: bucket nodes created by js-analyze, plus CNAME
	//    targets that are bucket hosts.
	refs := map[string]bucketRef{}
	for _, key := range c.ListByType(graph.NodeBucket) {
		n, ok := c.GetNode(graph.NodeBucket, key)
		if !ok {
			continue
		}
		prov, _ := n.Props["provider"].(string)
		name, _ := n.Props["name"].(string)
		where, _ := n.Props["referenced_in"].(string)
		if prov != "" && name != "" {
			refs[key] = bucketRef{Provider: prov, Name: name, Ref: where, FromID: n.ID}
		}
	}
	for _, host := range c.ListByType(graph.NodeSubdomain) {
		for _, r := range FindBucketRefs(host) {
			if _, ok := refs[r.key()]; !ok {
				r.Ref, r.FromID = "DNS: "+host, c.HostID(host)
				refs[r.key()] = r
			}
		}
	}

	// 2. Guessed names (skipping ones already referenced).
	var todo []bucketRef
	for _, r := range refs {
		todo = append(todo, r)
	}
	var s3gcs, azure []string
	if c.Target.Domain != "" { // guessing needs an organisation name
		s3gcs, azure = GuessBucketNames(c.Target.Domain)
	}
	if len(todo) == 0 && len(s3gcs) == 0 && len(azure) == 0 {
		c.Log(core.LogInfo, "buckets: ссылок на бакеты нет, а для IP-цели имена не подбираются")
		return nil
	}
	for _, n := range s3gcs {
		for _, p := range []string{"s3", "gcs"} {
			r := bucketRef{Provider: p, Name: n, FromID: rootID}
			if _, ok := refs[r.key()]; !ok {
				todo = append(todo, r)
			}
		}
	}
	for _, n := range azure {
		r := bucketRef{Provider: "azure", Name: n, FromID: rootID}
		if _, ok := refs[r.key()]; !ok {
			todo = append(todo, r)
		}
	}
	c.Log(core.LogInfo, fmt.Sprintf("buckets: найдено ссылок %d, проверяется имён %d", len(refs), len(todo)))

	conc := s.Cfg.MaxConcurrent
	if conc <= 0 || conc > 16 {
		conc = 16
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var results []bucketResult
	for _, b := range todo {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(b bucketRef) {
			defer wg.Done()
			defer func() { <-sem }()
			if r, ok := s.check(ctx, b); ok {
				mu.Lock()
				results = append(results, r)
				mu.Unlock()
			}
		}(b)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool { return results[i].key() < results[j].key() })
	nPublic, nTakeover, nFound := 0, 0, 0
	for _, r := range results {
		referenced := r.Ref != ""
		if r.State == bucketMissing && !referenced {
			continue // a guessed name that does not exist: nothing to report
		}
		nFound++
		props := map[string]any{
			"provider": r.Provider, "name": r.Name, "state": r.State,
			"url": r.URL, "owner_verified": referenced, "source": "buckets",
		}
		if r.Region != "" {
			props["region"] = r.Region
		}
		if referenced {
			props["referenced_in"] = r.Ref
		}
		if len(r.Sample) > 0 {
			props["sample_objects"] = r.Sample
		}
		label := r.Name + " (" + providerName[r.Provider] + ", " + stateRU[r.State] + ")"
		id := c.Node(graph.NodeBucket, r.key(), label, props)
		if r.FromID != "" {
			c.Edge(r.FromID, id, map[bool]string{true: "references", false: "bucket_guess"}[referenced])
		}

		switch {
		case r.State == bucketMissing && referenced:
			nTakeover++
			c.Finding("high", "bucket-takeover:"+r.key(),
				"Захват бакета: "+r.Name+" ("+providerName[r.Provider]+")",
				"Цель ссылается на бакет «"+r.Name+"» ("+r.Ref+"), но такого бакета не существует. "+
					"Любой может создать бакет с этим именем и подменить загружаемые с него файлы (JS, изображения) — "+
					"это ведёт к XSS/дефейсу. Создайте бакет на своём аккаунте или удалите ссылку.", id)
		case r.State == bucketPublic:
			nPublic++
			sev, note := "high", ""
			if !referenced {
				sev = "medium"
				note = " Внимание: имя подобрано перебором — принадлежность цели НЕ подтверждена, проверьте содержимое перед отчётом."
			}
			sample := ""
			if len(r.Sample) > 0 {
				sample = " Примеры объектов: " + strings.Join(r.Sample, ", ") + "."
			}
			c.Finding(sev, "bucket-public:"+r.key(),
				"Публичный бакет: "+r.Name+" ("+providerName[r.Provider]+")",
				"Анонимный листинг бакета разрешён: "+r.URL+"."+sample+note+
					" Закройте публичный доступ (Block Public Access / uniform bucket-level access / private container).", id)
		}
	}
	c.Log(core.LogInfo, fmt.Sprintf("buckets: в отчёте %d (существующих %d), публичных %d, возможных захватов %d", nFound, nFound-nTakeover, nPublic, nTakeover))
	c.Flush()
	return nil
}

var stateRU = map[string]string{bucketMissing: "не существует", bucketPrivate: "закрыт", bucketPublic: "ПУБЛИЧНЫЙ"}

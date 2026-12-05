package scan

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"osint-forge/internal/config"
	"osint-forge/internal/core"
	"osint-forge/internal/graph"
)

func TestFindBucketRefs(t *testing.T) {
	js := `
	  var a = "https://acme-assets.s3.amazonaws.com/app.js";
	  var b = "https://s3.eu-west-1.amazonaws.com/acme-backup/db.sql";
	  var c = "https://storage.googleapis.com/acme-media/logo.png";
	  var d = "https://acmefiles.blob.core.windows.net/public/x.pdf";
	  var e = "gs://acme-logs"; var f = "s3://acme-data/";
	  var g = "https://acme-www.s3-website-us-east-1.amazonaws.com/";
	  var noise = "https://s3.amazonaws.com/";`
	var got []string
	for _, r := range FindBucketRefs(js) {
		got = append(got, r.key())
	}
	for _, want := range []string{
		"s3:acme-assets", "s3:acme-backup", "gcs:acme-media", "azure:acmefiles",
		"gcs:acme-logs", "s3:acme-data", "s3:acme-www",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	for _, k := range got {
		if k == "s3:s3" || strings.HasPrefix(k, "s3:s3") {
			t.Errorf("generic S3 host taken as a bucket: %s", k)
		}
	}
}

func TestGuessBucketNames(t *testing.T) {
	s3, az := GuessBucketNames("shop.example.co.uk")
	for _, want := range []string{"example", "example.co.uk", "example-dev", "example-backup", "dev-example", "example-co-uk"} {
		if !slices.Contains(s3, want) {
			t.Errorf("s3/gcs guesses lack %q", want)
		}
	}
	if !slices.Contains(az, "exampledev") || !slices.Contains(az, "example") {
		t.Errorf("azure guesses = %v", az)
	}
	for _, n := range az {
		if len(n) < 3 || len(n) > 24 || strings.ContainsAny(n, "-.") {
			t.Errorf("invalid azure account name %q", n)
		}
	}
}

func TestClassifyListing(t *testing.T) {
	cases := []struct {
		code int
		body string
		want string
	}{
		{200, `<ListBucketResult><Contents><Key>a.txt</Key></Contents></ListBucketResult>`, bucketPublic},
		{404, `<Error><Code>NoSuchBucket</Code></Error>`, bucketMissing},
		{403, `<Error><Code>AccessDenied</Code></Error>`, bucketPrivate},
		{301, ``, bucketPrivate},
	}
	for _, c := range cases {
		if got, ok := classifyListing(c.code, c.body); !ok || got != c.want {
			t.Errorf("%d: got %q,%v want %q", c.code, got, ok, c.want)
		}
	}
	if _, ok := classifyListing(503, "Slow Down"); ok {
		t.Error("5xx must be inconclusive")
	}
}

// fakeCloud serves S3, GCS and Azure-style answers:
//   - acme-assets: referenced in JS, does NOT exist → takeover
//   - acme-backup: guessed, public listing → medium (ownership unverified)
//   - acme-dev:    guessed, private
//   - azure "acmefiles": exists, container "public" is listable
func fakeCloud(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case strings.HasPrefix(p, "/s3/acme-backup/"):
			w.Write([]byte(`<ListBucketResult><Name>acme-backup</Name><Contents><Key>db-2024.sql.gz</Key></Contents></ListBucketResult>`))
		case strings.HasPrefix(p, "/s3/acme-dev/"):
			w.WriteHeader(403)
			w.Write([]byte(`<Error><Code>AccessDenied</Code></Error>`))
		case strings.HasPrefix(p, "/azure/acmefiles/public"):
			w.Write([]byte(`<EnumerationResults><Blobs><Blob><Name>contract.pdf</Name></Blob></Blobs></EnumerationResults>`))
		case strings.HasPrefix(p, "/azure/"):
			w.WriteHeader(404)
		default:
			w.WriteHeader(404)
			w.Write([]byte(`<Error><Code>NoSuchBucket</Code></Error>`))
		}
	}))
}

func TestBucketSourceRun(t *testing.T) {
	srv := fakeCloud(t)
	defer srv.Close()

	tgt := core.ParseTarget("acme.com")
	c := core.NewCollector(tgt, graph.New(), nil)
	root := c.Node(graph.NodeDomain, "acme.com", "acme.com", nil)
	js := c.Node(graph.NodeURL, "https://acme.com/app.js", "/app.js", nil)
	c.Edge(root, js, "script")
	if n := RecordBucketRefs(c, `src="https://acme-assets.s3.amazonaws.com/lib.js"`, js, "JS: https://acme.com/app.js"); n != 1 {
		t.Fatalf("RecordBucketRefs = %d", n)
	}

	s := BucketSource{
		Cfg:     config.Config{BucketChecks: true, HTTPUserAgent: "test"},
		S3Base:  srv.URL + "/s3",
		GCSBase: srv.URL + "/gcs",
		AzureURL: func(acct, cont string) string {
			return srv.URL + "/azure/" + acct + "/" + cont
		},
		LookupHost: func(_ context.Context, host string) ([]string, error) {
			if host == "acmefiles.blob.core.windows.net" {
				return []string{"20.1.2.3"}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		},
	}
	if !s.Applicable(tgt) {
		t.Fatal("source should apply to a domain target")
	}
	if err := s.Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}

	state := func(key string) string {
		n, ok := c.GetNode(graph.NodeBucket, key)
		if !ok {
			return ""
		}
		v, _ := n.Props["state"].(string)
		return v
	}
	if got := state("s3:acme-assets"); got != bucketMissing {
		t.Errorf("referenced missing bucket state = %q", got)
	}
	if got := state("s3:acme-backup"); got != bucketPublic {
		t.Errorf("public bucket state = %q", got)
	}
	if got := state("s3:acme-dev"); got != bucketPrivate {
		t.Errorf("private bucket state = %q", got)
	}
	// guessed buckets that do not exist leave no trace
	if _, ok := c.GetNode(graph.NodeBucket, "gcs:acme-staging"); ok {
		t.Error("non-existent guessed bucket must not be added")
	}

	sev := func(key string) string {
		n, ok := c.GetNode(graph.NodeFinding, key)
		if !ok {
			return ""
		}
		v, _ := n.Props["severity"].(string)
		return v
	}
	if got := sev("bucket-takeover:s3:acme-assets"); got != "high" {
		t.Errorf("takeover finding severity = %q", got)
	}
	if got := sev("bucket-public:s3:acme-backup"); got != "medium" {
		t.Errorf("guessed public bucket must be medium (unverified owner), got %q", got)
	}
	if got := sev("bucket-public:azure:acmefiles"); got != "medium" {
		t.Errorf("azure public container finding = %q", got)
	}
	n, _ := c.GetNode(graph.NodeFinding, "bucket-public:s3:acme-backup")
	if d, _ := n.Props["description"].(string); !strings.Contains(d, "db-2024.sql.gz") || !strings.Contains(d, "НЕ подтверждена") {
		t.Errorf("description lacks sample/caveat: %q", d)
	}
}

func TestBucketSourceDisabled(t *testing.T) {
	if (BucketSource{Cfg: config.Config{BucketChecks: false}}).Applicable(core.ParseTarget("acme.com")) {
		t.Error("disabled in settings must not run")
	}
}

// An IP target's pages can reference buckets too: those are checked (a missing
// one is a takeover), but no names are guessed — an IP has no organisation name.
func TestBucketSourceIPTargetChecksReferencesOnly(t *testing.T) {
	srv := fakeCloud(t)
	defer srv.Close()

	tgt := core.ParseTarget("10.9.8.7")
	c := core.NewCollector(tgt, graph.New(), nil)
	root := c.Node(graph.NodeIP, "10.9.8.7", "10.9.8.7", nil)
	js := c.Node(graph.NodeURL, "http://10.9.8.7/app.js", "/app.js", nil)
	c.Edge(root, js, "script")
	RecordBucketRefs(c, `"https://acme-assets.s3.amazonaws.com/x.png"`, js, "JS: http://10.9.8.7/app.js")

	var asked []string
	var mu sync.Mutex
	s := BucketSource{
		Cfg:     config.Config{BucketChecks: true, HTTPUserAgent: "test"},
		S3Base:  srv.URL + "/s3",
		GCSBase: srv.URL + "/gcs",
		LookupHost: func(_ context.Context, host string) ([]string, error) {
			mu.Lock()
			asked = append(asked, host)
			mu.Unlock()
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		},
	}
	if !s.Applicable(tgt) {
		t.Fatal("referenced buckets of an IP target must be checked")
	}
	if err := s.Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.GetNode(graph.NodeFinding, "bucket-takeover:s3:acme-assets"); !ok {
		t.Error("missing referenced bucket on an IP target must be reported as a takeover")
	}
	if len(asked) != 0 {
		t.Errorf("no Azure names may be guessed for an IP target, looked up %v", asked)
	}
	if n := len(c.ListByType(graph.NodeBucket)); n != 1 {
		t.Errorf("only the referenced bucket expected, got %d bucket nodes", n)
	}
}

func TestBucketSourceIPTargetWithoutRefsIsQuiet(t *testing.T) {
	c := core.NewCollector(core.ParseTarget("10.9.8.7"), graph.New(), nil)
	s := BucketSource{Cfg: config.Config{BucketChecks: true}, S3Base: "http://127.0.0.1:1", GCSBase: "http://127.0.0.1:1"}
	if err := s.Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if n := len(c.ListByType(graph.NodeBucket)); n != 0 {
		t.Errorf("nothing to check, got %d bucket nodes", n)
	}
}

func TestFindBucketRefsIgnoresObjectPath(t *testing.T) {
	refs := FindBucketRefs(`https://acme-assets.s3.amazonaws.com/lib.js https://acme-media.storage.googleapis.com/img/a.png`)
	var got []string
	for _, r := range refs {
		got = append(got, r.key())
	}
	slices.Sort(got)
	if want := []string{"gcs:acme-media", "s3:acme-assets"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v (object paths must not become buckets)", got, want)
	}
}

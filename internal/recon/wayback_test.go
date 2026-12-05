package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"osint-forge/internal/core"
	"osint-forge/internal/graph"
)

func TestPlausibleArchivedURL(t *testing.T) {
	good := []string{
		"https://example.com/about",
		"http://example.com/api/v1/users?id=5",
		"https://example.com/path/to/page.html?a=1&b=2",
	}
	for _, g := range good {
		if !plausibleArchivedURL(g) {
			t.Errorf("%q should be plausible", g)
		}
	}
	bad := []string{
		"",
		"ftp://example.com/x",
		`http://example.com/%22%20onclick=%22alert(1)%22`,
		`https://example.com/!$%27()*+./:;=?%40_~=&%2C-=`,
		"http://example.com/%22%20-F%20%22file=@/etc/passwd",
		"not a url",
	}
	for _, b := range bad {
		if plausibleArchivedURL(b) {
			t.Errorf("%q should be filtered", b)
		}
	}
}

// Real junk seen in the archive for example.com / iana.org.
func TestPlausibleArchivedURLRejectsScrapedJunk(t *testing.T) {
	for _, b := range []string{
		"https://example.com/!exclamation-point&lt;/a&gt;", // HTML entities
		"http://www.iana.org/%C2%A0",                       // non-breaking space
		"https://www.iana.org/%C2%A0%C2%A0",
		"http://example.com:80/!!!!!!!!", // "#!" fragments
		"https://www.iana.org/!161",
		"http://example.com/.*?query=value",
		"http://example.com/.,//:;?!",
		"http://example.com//?531kas/page-url",
		"https://example.com/?&amp;iframeLoad=true&amp;firstName=",
		"http://example.com/?search=x&quot=&gt=&lt=",
		"http://example.com/%2523",                                         // double-encoded
		"http://example.com/%E2%80%99email%E2%80%98bare-email@example.com", // curly quotes
		"http://www.example.com/%E2%96%A0Development",                      // ■ symbol
		"https://example.com/!$",
		"http://iana.org/$",
		"http://www.example.com/!@",
	} {
		if plausibleArchivedURL(b) {
			t.Errorf("%q should be filtered", b)
		}
	}
	for _, g := range []string{
		"https://www.iana.org/%C3%9Cberblick", // Überblick: a real localized path
		"https://example.com/~user/",
		"https://example.com/.well-known/security.txt",
		"https://example.com/.env",
		"https://example.com/search?q=a+b",
	} {
		if !plausibleArchivedURL(g) {
			t.Errorf("%q should be kept", g)
		}
	}
}

func TestNormalizeArchivedURL(t *testing.T) {
	cases := map[string]string{
		"http://example.com:80/":          "http://example.com/",
		"HTTPS://WWW.Example.com:443/a#x": "https://www.example.com/a",
		"http://example.com:8080/x":       "http://example.com:8080/x",
		"http://example.com":              "http://example.com/",
	}
	for in, want := range cases {
		got, ok := normalizeArchivedURL(in, "example.com")
		if !ok || got != want {
			t.Errorf("normalize(%q) = %q,%v; want %q", in, got, ok, want)
		}
	}
	if _, ok := normalizeArchivedURL("http://evil-example.com/", "example.com"); ok {
		t.Error("a look-alike domain is not the target")
	}
}

func TestPickArchivedRanksAndDedupes(t *testing.T) {
	raw := []string{
		"http://example.com:80/",
		"http://example.com/", // same URL as above
		"http://example.com/!",
		"http://example.com/about",
		"http://example.com/logo.png",
		"http://example.com/backup.sql",
		"http://example.com/api/v1/users?id=1",
		"http://example.com/search?q=1",
		"http://example.com/search?q=2",
		"http://example.com/search?q=3", // third variant of one path: dropped
	}
	got := pickArchived(raw, "example.com", 10)
	if len(got) == 0 || got[0] != "http://example.com/api/v1/users?id=1" && got[0] != "http://example.com/backup.sql" {
		t.Fatalf("most useful URLs must come first, got %v", got)
	}
	count := map[string]int{}
	for _, u := range got {
		count[u]++
		if u == "http://example.com/!" {
			t.Error("junk kept")
		}
	}
	if count["http://example.com/"] != 1 {
		t.Errorf("http://example.com:80/ and http://example.com/ are one URL: %v", got)
	}
	search := 0
	for _, u := range got {
		if len(u) > 26 && u[:26] == "http://example.com/search?" {
			search++
		}
	}
	if search != waybackPerPath {
		t.Errorf("one path may use at most %d slots, got %d", waybackPerPath, search)
	}
	if got[len(got)-1] != "http://example.com/logo.png" {
		t.Errorf("static assets must rank last, got %v", got)
	}
	if n := len(pickArchived(raw, "example.com", 3)); n != 3 {
		t.Errorf("limit not applied: %d", n)
	}
}

func TestWaybackSourceRunUsesRanking(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("limit") == "" || len(r.URL.Query()["filter"]) == 0 {
			t.Errorf("CDX query lacks limit/filter: %s", r.URL.RawQuery)
		}
		if len(r.URL.Query()["filter"]) == 3 { // the "interesting endpoints" query
			w.Write([]byte(`[["original"],["http://example.com/login.php?next=/"]]`))
			return
		}
		w.Write([]byte(`[["original"],["http://example.com:80/!"],["http://example.com/login.php?next=/"],["http://example.com:80/"]]`))
	}))
	defer srv.Close()
	c := core.NewCollector(core.ParseTarget("example.com"), graph.New(), nil)
	c.Node(graph.NodeDomain, "example.com", "example.com", nil)
	if err := (WaybackSource{Endpoint: srv.URL}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	urls := c.ListByType(graph.NodeURL)
	if len(urls) != 2 || urls[0] != "http://example.com/" || urls[1] != "http://example.com/login.php?next=/" {
		t.Errorf("unexpected archived URLs: %v", urls)
	}
}

func TestWaybackOneQueryFailingIsNotFatal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()["filter"]) == 3 {
			w.WriteHeader(504) // the heavy filtered query timed out
			return
		}
		w.Write([]byte(`[["original"],["http://example.com/about"]]`))
	}))
	defer srv.Close()
	c := core.NewCollector(core.ParseTarget("example.com"), graph.New(), nil)
	c.Node(graph.NodeDomain, "example.com", "example.com", nil)
	if err := (WaybackSource{Endpoint: srv.URL}).Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if urls := c.ListByType(graph.NodeURL); len(urls) != 1 {
		t.Errorf("the general query result must still be used: %v", urls)
	}
}

func TestPickArchivedSpreadsAcrossDirectories(t *testing.T) {
	var raw []string
	for _, f := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		raw = append(raw, "http://example.com/wp-admin/"+f+".php")
	}
	raw = append(raw, "http://example.com/api/users.json")
	got := pickArchived(raw, "example.com", 60)
	n := 0
	for _, u := range got {
		if strings.Contains(u, "/wp-admin/") {
			n++
		}
	}
	if n != waybackPerDir || !slices.Contains(got, "http://example.com/api/users.json") {
		t.Errorf("one directory may hold at most %d slots: %v", waybackPerDir, got)
	}
}

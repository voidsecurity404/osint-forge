package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
)

func TestReplayThroughProxy(t *testing.T) {
	var mu sync.Mutex
	var got []string
	// A forward proxy sees absolute-form request URIs.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.URL.String())
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer proxy.Close()
	pu, _ := url.Parse(proxy.URL)

	urls := []string{"http://in.example.com/a", "http://in.example.com/b?x=1", "http://out.other.org/c"}
	res := ReplayThroughProxy(context.Background(), pu, "ua", urls, func(h string) bool { return h == "in.example.com" }, 2)
	if res.Sent != 2 || res.Failed != 0 {
		t.Fatalf("res = %+v", res)
	}
	for _, u := range got {
		if u == "http://out.other.org/c" {
			t.Fatal("out-of-scope URL was sent to the proxy")
		}
	}
}

func TestParseProxy(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:8080", "socks5://127.0.0.1:9050"} {
		if _, err := ParseProxy(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "127.0.0.1:8080", "ftp://x:1"} {
		if _, err := ParseProxy(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

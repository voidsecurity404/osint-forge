package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
}

func do(h http.Handler, method, target, host string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestGuardBlocksDNSRebinding(t *testing.T) {
	h := guard(okHandler(), accessOpts{})
	// The rebinding attack: Origin and Host agree, but name a foreign host.
	rec := do(h, "GET", "/api/config", "evil.com:8081", map[string]string{"Origin": "http://evil.com:8081"})
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("rebinding request: got %d, want 421", rec.Code)
	}
	for _, host := range []string{"localhost:8081", "127.0.0.1:8081", "[::1]:8081", "LOCALHOST"} {
		if rec := do(h, "GET", "/api/config", host, nil); rec.Code != 200 {
			t.Fatalf("loopback host %q: got %d", host, rec.Code)
		}
	}
}

func TestGuardAllowHost(t *testing.T) {
	h := guard(okHandler(), accessOpts{AllowHosts: map[string]bool{"recon.lan": true}})
	if rec := do(h, "GET", "/", "recon.lan:8081", nil); rec.Code != 200 {
		t.Fatalf("allowed host: got %d", rec.Code)
	}
}

func TestGuardCrossSite(t *testing.T) {
	h := guard(okHandler(), accessOpts{})
	if rec := do(h, "POST", "/api/scan", "localhost:8081", map[string]string{"Origin": "http://evil.com"}); rec.Code != 403 {
		t.Fatalf("foreign origin: got %d", rec.Code)
	}
	if rec := do(h, "POST", "/api/scan", "localhost:8081", map[string]string{"Sec-Fetch-Site": "cross-site"}); rec.Code != 403 {
		t.Fatalf("cross-site fetch: got %d", rec.Code)
	}
}

func TestGuardToken(t *testing.T) {
	const tok = "s3cr3t-token"
	h := guard(okHandler(), accessOpts{Token: tok, AnyHost: true})

	if rec := do(h, "GET", "/api/status", "10.0.0.5:8081", nil); rec.Code != 401 {
		t.Fatalf("no token: got %d", rec.Code)
	}
	if rec := do(h, "GET", "/?token=wrong", "10.0.0.5:8081", nil); rec.Code != 401 {
		t.Fatalf("wrong token: got %d", rec.Code)
	}
	// Login link sets the cookie and redirects to the same URL without the token.
	rec := do(h, "GET", "/?token="+tok+"&x=1", "10.0.0.5:8081", nil)
	if rec.Code != http.StatusSeeOther || strings.Contains(rec.Header().Get("Location"), "token") {
		t.Fatalf("login link: code %d location %q", rec.Code, rec.Header().Get("Location"))
	}
	ck := rec.Result().Cookies()
	if len(ck) != 1 || ck[0].Value != tok || !ck[0].HttpOnly {
		t.Fatalf("cookie not set correctly: %+v", ck)
	}
	if rec := do(h, "GET", "/api/status", "10.0.0.5:8081", map[string]string{"Cookie": tokenCookie + "=" + tok}); rec.Code != 200 {
		t.Fatalf("cookie auth: got %d", rec.Code)
	}
	if rec := do(h, "GET", "/api/status", "10.0.0.5:8081", map[string]string{"Authorization": "Bearer " + tok}); rec.Code != 200 {
		t.Fatalf("bearer auth: got %d", rec.Code)
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8081": true, "localhost:8081": true, "[::1]:8081": true,
		"0.0.0.0:8081": false, ":8081": false, "192.168.1.5:8081": false,
	} {
		if got := isLoopbackAddr(addr); got != want {
			t.Errorf("%s: got %v want %v", addr, got, want)
		}
	}
}

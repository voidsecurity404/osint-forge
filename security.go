package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// accessOpts controls who may reach the server.
//
//   - Host allowlist: the Host header must name this machine (localhost,
//     127.0.0.1, ::1) or a host explicitly allowed with -allow-host. This is
//     what actually stops DNS rebinding: a page on evil.com that re-resolves
//     to 127.0.0.1 still sends "Host: evil.com", so it is rejected even though
//     its Origin matches its Host.
//   - Token: when set (always when listening on a non-loopback address), every
//     request must carry it — cookie, "Authorization: Bearer", or a one-time
//     ?token= in the URL, which is swapped for an HttpOnly cookie.
type accessOpts struct {
	Token      string
	AllowHosts map[string]bool // lower-case host names (no port); nil = loopback only
	AnyHost    bool            // skip the Host check (token-protected network mode)
}

const tokenCookie = "osint_forge_token"

// loopbackHosts are always acceptable Host header values.
var loopbackHosts = map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}

// isLoopbackAddr reports whether a listen address only accepts local clients.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// newToken returns a random 128-bit hex access token.
func newToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (o accessOpts) hostAllowed(hostport string) bool {
	if o.AnyHost {
		return true
	}
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	return loopbackHosts[host] || o.AllowHosts[host]
}

func (o accessOpts) tokenOK(r *http.Request) bool {
	if o.Token == "" {
		return true
	}
	eq := func(s string) bool { return subtle.ConstantTimeCompare([]byte(s), []byte(o.Token)) == 1 }
	if c, err := r.Cookie(tokenCookie); err == nil && eq(c.Value) {
		return true
	}
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") && eq(strings.TrimPrefix(a, "Bearer ")) {
		return true
	}
	return false
}

// guard is the outermost middleware: Host allowlist, access token, then the
// cross-site (CSRF) checks on the API.
func guard(next http.Handler, o accessOpts) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")

		if !o.hostAllowed(r.Host) {
			http.Error(w, "недопустимый заголовок Host (защита от DNS rebinding)", http.StatusMisdirectedRequest)
			return
		}

		// One-time ?token= login link: set the cookie and strip the token from
		// the URL so it does not linger in history or the address bar.
		if o.Token != "" {
			if t := r.URL.Query().Get("token"); t != "" {
				if subtle.ConstantTimeCompare([]byte(t), []byte(o.Token)) != 1 {
					http.Error(w, "неверный токен доступа", http.StatusUnauthorized)
					return
				}
				http.SetCookie(w, &http.Cookie{
					Name: tokenCookie, Value: o.Token, Path: "/",
					HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil,
				})
				u := *r.URL
				q := u.Query()
				q.Del("token")
				u.RawQuery = q.Encode()
				http.Redirect(w, r, u.RequestURI(), http.StatusSeeOther)
				return
			}
			if !o.tokenOK(r) {
				http.Error(w, "требуется токен доступа: откройте ссылку с ?token=… из консоли сервера", http.StatusUnauthorized)
				return
			}
		}

		if strings.HasPrefix(r.URL.Path, "/api/") {
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || u.Host != r.Host {
					http.Error(w, "кросс-доменный запрос заблокирован", http.StatusForbidden)
					return
				}
			}
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
				http.Error(w, "межсайтовый запрос заблокирован", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

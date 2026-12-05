package project

import (
	"encoding/csv"
	"net"
	"net/url"
	"strings"
)

var appIDPrefix = map[string]bool{"com": true, "org": true, "net": true, "io": true, "co": true, "me": true, "de": true, "ru": true, "uz": true, "uk": true, "fr": true, "br": true, "in": true}

// Imported is the result of parsing a scope definition.
type Imported struct {
	Targets []string `json:"targets"` // what to scan
	Scope   []string `json:"scope"`   // extra scope incl. "!exclusions"
	Skipped []string `json:"skipped"` // entries that are not web/network assets (apps, source code…)
}

// ParseScope understands two formats:
//
//   - HackerOne "scope CSV" export (header with identifier, asset_type,
//     eligible_for_submission). Assets not eligible for submission become
//     exclusions; non-network assets (mobile apps, source code) are skipped.
//   - Plain text, one entry per line (commas/spaces also separate). Lines may
//     be domains, "*.wildcards", URLs, IPs or CIDRs. A leading "!" or "-"
//     marks an out-of-scope entry; "#" starts a comment. A line "out of
//     scope:" switches every following entry to an exclusion (handy when
//     pasting a programme page).
func ParseScope(text string) Imported {
	if looksLikeH1CSV(text) {
		if imp, ok := parseH1CSV(text); ok {
			return imp
		}
	}
	var imp Imported
	exclude := false
	for _, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		low := strings.ToLower(strings.TrimSpace(line))
		switch strings.TrimSuffix(low, ":") {
		case "out of scope", "out-of-scope", "out scope", "excluded", "exclusions", "вне scope", "вне области":
			exclude = true
			continue
		case "in scope", "in-scope", "scope", "в scope", "в области":
			exclude = false
			continue
		}
		toks := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == ';' })
		// A line without a single network asset ("mobile app: com.acme.android")
		// is skipped as ONE entry, not word by word.
		anyAsset := false
		for _, tok := range toks {
			if normalizeEntry(strings.TrimLeft(tok, "!-")) != "" {
				anyAsset = true
				break
			}
		}
		if !anyAsset {
			if l := strings.TrimSpace(line); l != "" {
				imp.Skipped = append(imp.Skipped, l)
			}
			continue
		}
		for _, tok := range toks {
			neg := exclude
			if strings.HasPrefix(tok, "!") || strings.HasPrefix(tok, "-") {
				neg = true
				tok = tok[1:]
			}
			imp.add(tok, neg)
		}
	}
	imp.dedupe()
	return imp
}

// add classifies one entry.
func (imp *Imported) add(raw string, exclude bool) {
	e := normalizeEntry(raw)
	if e == "" {
		if strings.TrimSpace(raw) != "" {
			imp.Skipped = append(imp.Skipped, strings.TrimSpace(raw))
		}
		return
	}
	if exclude {
		imp.Scope = append(imp.Scope, "!"+e)
		return
	}
	if _, _, err := net.ParseCIDR(e); err == nil {
		imp.Scope = append(imp.Scope, e) // a network: in scope, too big to be one target
		return
	}
	if strings.HasPrefix(e, "*.") {
		base := e[2:]
		imp.Scope = append(imp.Scope, base)
		imp.Targets = append(imp.Targets, base) // scan the apex; discovery finds the rest
		return
	}
	imp.Scope = append(imp.Scope, e)
	imp.Targets = append(imp.Targets, e)
}

// normalizeEntry turns a URL / host / wildcard / IP / CIDR into a bare,
// lower-case scope entry, or "" when it is not a network asset.
func normalizeEntry(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.Trim(s, `"'<>()[]`)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return ""
		}
		s = u.Hostname()
	} else if i := strings.IndexAny(s, "/"); i > 0 {
		if _, _, err := net.ParseCIDR(s); err == nil {
			return s
		}
		s = s[:i] // example.com/path → example.com
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(s, ".")
	if net.ParseIP(s) != nil {
		return s
	}
	wild := strings.HasPrefix(s, "*.")
	host := strings.TrimPrefix(s, "*.")
	if strings.Contains(host, "*") || !strings.Contains(host, ".") {
		return "" // "*.example.*", app ids, plain words
	}
	for _, l := range strings.Split(host, ".") {
		if l == "" || len(l) > 63 {
			return ""
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return ""
			}
		}
	}
	// Reverse-DNS app ids (com.example.android, org.acme.ios) parse like host
	// names, and many of their last labels are real gTLDs (.android, .app), so
	// they are recognised by a TLD-like FIRST label instead. They are reported
	// in Skipped, so a real host misread this way is visible to the user.
	if labels := strings.Split(host, "."); len(labels) >= 3 && appIDPrefix[labels[0]] {
		return ""
	}
	if wild {
		return "*." + host
	}
	return host
}

func (imp *Imported) dedupe() {
	uniq := func(in []string) []string {
		seen := map[string]bool{}
		var out []string
		for _, s := range in {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
		return out
	}
	imp.Targets, imp.Scope, imp.Skipped = uniq(imp.Targets), uniq(imp.Scope), uniq(imp.Skipped)
	// A target that is explicitly excluded must not be scanned.
	ex := map[string]bool{}
	for _, s := range imp.Scope {
		if strings.HasPrefix(s, "!") {
			ex[s[1:]] = true
		}
	}
	var ts []string
	for _, t := range imp.Targets {
		if !ex[t] {
			ts = append(ts, t)
		}
	}
	imp.Targets = ts
}

func looksLikeH1CSV(text string) bool {
	first := strings.ToLower(strings.SplitN(text, "\n", 2)[0])
	return strings.Contains(first, "identifier") && strings.Contains(first, "asset_type")
}

func parseH1CSV(text string) (Imported, bool) {
	r := csv.NewReader(strings.NewReader(text))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil || len(rows) < 1 {
		return Imported{}, false
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	idI, okID := col["identifier"]
	typI, okT := col["asset_type"]
	if !okID || !okT {
		return Imported{}, false
	}
	eligI, hasElig := col["eligible_for_submission"]
	var imp Imported
	for _, row := range rows[1:] {
		if idI >= len(row) || typI >= len(row) {
			continue
		}
		id, typ := row[idI], strings.ToUpper(strings.TrimSpace(row[typI]))
		exclude := hasElig && eligI < len(row) && strings.EqualFold(strings.TrimSpace(row[eligI]), "false")
		switch typ {
		case "URL", "WILDCARD", "DOMAIN", "CIDR", "IP_ADDRESS", "IP":
			for _, part := range strings.Split(id, ",") {
				imp.add(part, exclude)
			}
		default:
			imp.Skipped = append(imp.Skipped, id+" ("+typ+")")
		}
	}
	imp.dedupe()
	return imp, true
}

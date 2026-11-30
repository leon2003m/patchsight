package web

import (
	"net/http"
	"regexp"
)

// A phone gets the short page size (25) by default; the selector still offers more
// and an explicit per= wins. The server cannot see the viewport on the first
// request and the CSP allows no inline script, so it uses what every request
// carries: the Sec-CH-UA-Mobile client hint (Chromium) and the User-Agent (the
// other browsers). A tablet or a narrow desktop window keeps the desktop default.
const (
	// phoneParam is a reserved query key the server sets itself for such a request
	// (parseList reads it). It never appears in a link.
	phoneParam = "_ph"
	// phonePageSize is the default page size of a list on a phone.
	phonePageSize = 25
)

var phoneUA = regexp.MustCompile(`(?i)\b(iphone|ipod|android.+mobile|windows phone|mobile safari)\b|\bMobi\b`)

// isPhone reports whether the request comes from a phone.
func isPhone(r *http.Request) bool {
	switch r.Header.Get("Sec-CH-UA-Mobile") {
	case "?1":
		return true
	case "?0":
		return false
	}
	return phoneUA.MatchString(r.Header.Get("User-Agent"))
}

// markPhoneRequest adds the reserved key to the query of a phone request that gives
// no page size, so that every list on the page falls back to the short default.
// The key is set by the server only: one from the client is removed first.
func markPhoneRequest(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	had := q.Has(phoneParam)
	q.Del(phoneParam)
	if isPhone(r) && q.Get("per") == "" {
		q.Set(phoneParam, "1")
		w.Header().Add("Vary", "Sec-CH-UA-Mobile")
		w.Header().Add("Vary", "User-Agent")
	} else if !had {
		return
	}
	r.URL.RawQuery = q.Encode()
}

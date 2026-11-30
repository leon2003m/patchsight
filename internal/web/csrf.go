package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"regexp"
)

const sessionCookie = "pw_session"

var sessionIDRe = regexp.MustCompile(`^[a-f0-9]{32}$`)

// Session carries the identity and the CSRF token of the current request.
type Session struct {
	Identity
	CSRF string
}

// newKey returns n random bytes; it panics only if the OS RNG is broken.
func newKey(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return b
}

// session returns the session for this request. The CSRF token is
// HMAC(serverKey, sessionID | user): bound to the browser session cookie and
// to the user. If the cookie is missing, a new one is set (SameSite=Strict).
func (s *Server) session(w http.ResponseWriter, r *http.Request, id Identity) Session {
	sid := ""
	if c, err := r.Cookie(sessionCookie); err == nil && sessionIDRe.MatchString(c.Value) {
		sid = c.Value
	} else {
		sid = hex.EncodeToString(newKey(16))
		// Secure defaults to true in config; only a plain-http lab turns it off.
		http.SetCookie(w, &http.Cookie{ // #nosec G124 -- Secure is config-driven, default true
			Name: sessionCookie, Value: sid, Path: "/",
			HttpOnly: true, Secure: s.cookieSecure, SameSite: http.SameSiteStrictMode,
		})
	}
	return Session{Identity: id, CSRF: s.csrfToken(sid, id.Name)}
}

func (s *Server) csrfToken(sid, user string) string {
	m := hmac.New(sha256.New, s.csrfKey)
	m.Write([]byte(sid))
	m.Write([]byte{0})
	m.Write([]byte(user))
	return hex.EncodeToString(m.Sum(nil))
}

// csrfOK compares the submitted token with the expected one in constant time.
func csrfOK(submitted, expected string) bool {
	return hmac.Equal([]byte(submitted), []byte(expected))
}

// originOK checks Origin (or, if absent, Referer) of a state-changing request.
// With public_url configured the origin must equal it; otherwise its host
// must equal the request's Host. A request with neither header is refused.
func (s *Server) originOK(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" {
		return s.sameOrigin(o, r)
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return false
		}
		return s.sameOrigin(u.Scheme+"://"+u.Host, r)
	}
	return false
}

func (s *Server) sameOrigin(origin string, r *http.Request) bool {
	if s.publicOrigin != "" {
		return origin == s.publicOrigin
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return u.Host == r.Host
}

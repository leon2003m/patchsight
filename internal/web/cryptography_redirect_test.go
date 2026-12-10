package web

import "testing"

// The old /crypto* paths answer with a permanent redirect to /cryptography*, query string kept.
func TestOldCryptoPathsRedirect(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	for old, want := range map[string]string{
		"/crypto":                              "/cryptography",
		"/crypto?verdict=HIGH&e_sort=host":     "/cryptography?verdict=HIGH&e_sort=host",
		"/crypto/libraries?q=openssl":          "/cryptography/libraries?q=openssl",
		"/crypto/library?kind=os&name=libssl3": "/cryptography/library?kind=os&name=libssl3",
		"/crypto/endpoints/7":                  "/cryptography/endpoints/7",
	} {
		w := do(e, "GET", old, viewer, nil)
		if w.Code != 301 {
			t.Errorf("GET %s: status %d, want 301", old, w.Code)
			continue
		}
		if got := w.Header().Get("Location"); got != want {
			t.Errorf("GET %s: Location %q, want %q", old, got, want)
		}
	}
	if w := do(e, "GET", "/crypto", nil, nil); w.Code == 301 {
		t.Error("/crypto redirects without authentication")
	}
}

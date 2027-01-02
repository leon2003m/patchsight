package feedhttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRedirectPolicy(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer other.Close()
	hops := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, other.URL+"/x", http.StatusFound)
		case "/loop":
			hops++
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/near":
			http.Redirect(w, r, "/done", http.StatusFound)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()
	for _, c := range []struct {
		name            string
		allowHTTP, same bool
		path            string
		wantErr         string
	}{
		{"http redirect refused", false, false, "/near", "non-https"},
		{"http redirect allowed", true, false, "/near", ""},
		{"other host allowed without sameHost", true, false, "/away", ""},
		{"other host refused with sameHost", true, true, "/away", "another host"},
		{"same host with sameHost", true, true, "/near", ""},
		{"loop stops", true, false, "/loop", "too many redirects"},
	} {
		hops = 0
		resp, err := Client(5*time.Second, c.allowHTTP, c.same).Get(srv.URL + c.path)
		if resp != nil {
			resp.Body.Close()
		}
		if c.wantErr == "" && err != nil || c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.wantErr)
		}
		if c.path == "/loop" && hops != MaxRedirects+1 {
			t.Errorf("%s: %d requests, want %d", c.name, hops, MaxRedirects+1)
		}
	}
}

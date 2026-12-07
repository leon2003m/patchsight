// Package feedhttp builds the HTTP client of the feed downloaders (exploit, vendor, asset feeds).
package feedhttp

import (
	"errors"
	"net/http"
	"time"
)

// MaxRedirects is how many redirects a feed download follows.
const MaxRedirects = 3

// Client returns a client with the given timeout for feed downloads. It follows at most
// MaxRedirects redirects, never to a non-https URL (unless allowHTTP, for lab and tests) and, when
// sameHost is set, never to another host.
func Client(timeout time.Duration, allowHTTP, sameHost bool) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > MaxRedirects {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" && !allowHTTP {
			return errors.New("redirect to a non-https URL")
		}
		if sameHost && req.URL.Host != via[0].URL.Host {
			return errors.New("redirect to another host")
		}
		return nil
	}}
}

package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

// Old links into the host page (#containers, #lang, ...) move to the right tab: the
// real nav.js runs in a real browser against the real handler.
func TestHostOldAnchorsInBrowser(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("short, or under the race detector")
	}
	browser := headlessBrowser(t)
	e := bigHostEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range admin { // the reverse proxy's identity headers
			r.Header[k] = v
		}
		e.h.ServeHTTP(w, r)
	}))
	defer srv.Close()
	tabRE := regexp.MustCompile(`class="on" aria-current="page">([A-Za-z&; ]+?)(?: <span|</a>)`)
	chipRE := regexp.MustCompile(`<a href="[^"]*" class="on" aria-current="true">([A-Za-z ]+?) <b>`)
	dir := t.TempDir()
	for _, c := range []struct{ hash, tab, chip string }{
		{"containers", "Containers", ""}, {"facts", "Facts &amp; assessments", ""}, {"assessed", "Facts &amp; assessments", ""},
		{"packages", "Software", "All"}, {"lang", "Software", "Language"}, {"upgradable", "Software", "Upgradable"}, {"out-of-distro", "Software", "Outside distribution"},
		{"files", "Software", "Unmanaged"}, {"not-covered", "Software", "All"}, {"ai-hints", "Vulnerabilities", ""},
		{"kernels", "Overview", ""}, {"approve", "Overview", ""}, {"no-such-anchor", "Overview", ""},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		out, err := exec.CommandContext(ctx, browser, "--headless", "--no-sandbox", "--disable-gpu", "--user-data-dir="+filepath.Join(dir, "profile"),
			"--virtual-time-budget=4000", "--dump-dom", srv.URL+"/hosts/big#"+c.hash).Output()
		cancel()
		if err != nil {
			t.Fatalf("#%s: browser: %v", c.hash, err)
		}
		m := tabRE.FindStringSubmatch(string(out))
		if m == nil || m[1] != c.tab {
			t.Errorf("#%s: tab %v, want %q", c.hash, m, c.tab)
		}
		if c.chip != "" {
			if cm := chipRE.FindStringSubmatch(string(out)); cm == nil || cm[1] != c.chip {
				t.Errorf("#%s: origin chip %v, want %q", c.hash, cm, c.chip)
			}
		}
	}
}

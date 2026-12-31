package advisory

import (
	"context"
	"os"
	"testing"

	"patchsight/internal/secret"
	"patchsight/internal/store"
)

// TestIntegrationGLPI reads the real published advisories of glpi-project/glpi
// from api.github.com (anonymous) and matches them against 10.0.11. Skipped
// unless PW_ITEST_GITHUB=1 (it needs the network and uses the anonymous rate limit).
func TestIntegrationGLPI(t *testing.T) {
	if os.Getenv("PW_ITEST_GITHUB") != "1" {
		t.Skip("PW_ITEST_GITHUB=1 not set")
	}
	advs, err := NewClient(secret.Secret{}).Fetch(context.Background(), "glpi-project/glpi")
	if err != nil {
		t.Fatal(err)
	}
	fs, rs := MatchApp(store.AppInstance{Host: "h", Name: "glpi/glpi", Version: "10.0.11", Path: "/p"}, advs)
	t.Logf("advisories=%d matched=%d needs_review=%d", len(advs), len(fs), len(rs))
	for _, r := range rs {
		t.Logf("review: %s %s", r.GHSA, r.Reason)
	}
	if len(advs) == 0 {
		t.Fatal("no advisories")
	}
}

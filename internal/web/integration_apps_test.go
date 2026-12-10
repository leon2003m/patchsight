package web

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// TestIntegrationAppsNotCovered renders the host page for the real lang item a
// lab host delivered (<dir>/lang.item): the detected applications are listed
// under "not covered", a bundled library is not. Skipped unless
// PW_ITEST_COMPOSER_DIR is set (lab/scripts/verify-apps.sh prepares it).
func TestIntegrationAppsNotCovered(t *testing.T) {
	t.Parallel()
	dir := os.Getenv("PW_ITEST_COMPOSER_DIR")
	if dir == "" {
		t.Skip("PW_ITEST_COMPOSER_DIR not set (see lab/scripts/verify-apps.sh)")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "lang.item")) // #nosec G304 -- lab test input
	if err != nil {
		t.Fatal(err)
	}
	lang, err := inventory.ParseLang(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	lang.GeneratedAt = time.Now()
	e := setup(t, false)
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", Lang: &lang}}); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts/web1", viewer, nil).Body.String()
	_, rest, ok := strings.Cut(body, "<h3>PHP applications</h3>")
	if !ok {
		t.Fatal("no PHP applications section")
	}
	sect, _, _ := strings.Cut(rest, `<h2 id="lang">`)
	for _, want := range []string{"glpi/glpi", "dolibarr/dolibarr", "no confirmed advisory source"} {
		if !strings.Contains(sect, want) {
			t.Errorf("not-covered section lacks %q", want)
		}
	}
	if strings.Contains(sect, "twig/twig") {
		t.Error("library twig/twig listed as not covered")
	}
	t.Logf("HOST PAGE: glpi/glpi and dolibarr/dolibarr listed as not covered, twig/twig not")
}

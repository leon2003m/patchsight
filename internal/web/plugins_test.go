package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// The host page lists the plugins of web applications inside the PHP applications section,
// each one as not scanned, never as clean.
func TestHostPagePluginsNotScanned(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	lang := &inventory.LangScan{GeneratedAt: time.Now(), Plugins: []inventory.AppPlugin{
		{App: "wordpress", Kind: "plugin", Slug: "akismet", Version: "5.3.1", Path: "/var/www/wp/wp-content/plugins/akismet/akismet.php", Count: 1},
		{App: "drupal", Kind: "module", Slug: "mine", Version: inventory.VersionUnknown, Path: "/var/www/d/modules/custom/mine/mine.info.yml", Count: 1},
	}}
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", Lang: lang}}); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts/web1/software", viewer, nil).Body.String()
	_, rest, ok := strings.Cut(body, `id="apps"`)
	if !ok {
		t.Fatalf("no applications section on the page:\n%s", body)
	}
	sect, _, _ := strings.Cut(rest, "</details>")
	for _, want := range []string{"Plugins, themes and modules", "akismet", "5.3.1", "wordpress", "/wp-content/plugins/akismet/akismet.php", "mine", "no usable version", "Not scanned"} {
		if !strings.Contains(sect, want) {
			t.Errorf("section lacks %q", want)
		}
	}
	if strings.Contains(sect, "Covered") {
		t.Error("a plugin must never show as covered")
	}
	// the same plugins are rows of the software list, not scanned
	if !strings.Contains(body, "Plugin of wordpress") || !strings.Contains(body, "Not scanned") {
		t.Error("software list lacks the plugin rows as not scanned")
	}
}

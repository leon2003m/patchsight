package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func pluginLang() *inventory.LangScan {
	return &inventory.LangScan{GeneratedAt: time.Now(), Plugins: []inventory.AppPlugin{
		{App: "wordpress", Kind: "plugin", Slug: "akismet", Version: "5.3.1", Path: "/var/www/wp/wp-content/plugins/akismet/akismet.php", Count: 1},
		{App: "wordpress", Kind: "theme", Slug: "twentytwenty", Version: "2.1", Path: "/var/www/wp/wp-content/themes/twentytwenty/style.css", Count: 1},
		{App: "drupal", Kind: "module", Slug: "mine", Version: inventory.VersionUnknown, Path: "/var/www/d/modules/custom/mine/mine.info.yml", Count: 1},
	}}
}

// An unmatched plugin is never covered: not in the plugin view, not in the software list.
func TestPluginsNeverCovered(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "web", ZabbixID: "1", Lang: pluginLang()},
		{Name: "nolang", ZabbixID: "2"}, // lang item not delivered: state unknown
	}); err != nil {
		t.Fatal(err)
	}
	pv, err := s.HostPluginsScoped(ctx, AllScope, "web")
	if err != nil || len(pv) != 3 {
		t.Fatalf("got %+v, %v", pv, err)
	}
	for _, p := range pv {
		if p.Covered || p.Reason == "" {
			t.Errorf("a plugin without an advisory source must be not covered, with a reason: %+v", p)
		}
	}
	if pv[0].Slug != "mine" || pv[0].Reason == "no advisory source for plugins" { // drupal first; unknown version says so
		t.Errorf("unknown version reason: %+v", pv[0])
	}
	if pv, err := s.HostPluginsScoped(ctx, AllScope, "nolang"); err != nil || len(pv) != 0 {
		t.Errorf("unknown lang state lists nothing: %+v, %v", pv, err)
	}

	pg, err := s.HostSoftwarePageScoped(ctx, AllScope, "web", HostSoftwareFilter{Origin: OriginPHP}, 0, 50)
	if err != nil || len(pg.Rows) != 3 {
		t.Fatalf("software rows: %+v, %v", pg.Rows, err)
	}
	for _, r := range pg.Rows {
		if r.Kind != "plugin" || r.Scanned || r.Coverage() != CoverNotScanned {
			t.Errorf("plugin row must be not scanned: %+v", r)
		}
	}
	// The plugin list is not a language-package list: no finding source, no SBOM input.
	if lp, ok, err := s.HostLangPackages(ctx, "web"); err != nil || !ok || len(lp) != 0 {
		t.Errorf("plugins must not be lang packages: %+v %v %v", lp, ok, err)
	}
}

// The plugin rows go with the host snapshot: a later snapshot without them clears them.
func TestPluginsReplacedWithSnapshot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "web", ZabbixID: "1", Lang: pluginLang()}}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "web", ZabbixID: "1", Lang: &inventory.LangScan{GeneratedAt: time.Now()}}}); err != nil {
		t.Fatal(err)
	}
	if pv, err := s.HostPluginsScoped(ctx, AllScope, "web"); err != nil || len(pv) != 0 {
		t.Fatalf("got %+v, %v", pv, err)
	}
}

package advisory

import (
	"context"
	"slices"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

type recordingFetcher struct {
	repos []string
	advs  []store.Advisory
}

func (f *recordingFetcher) Fetch(_ context.Context, repo string) ([]store.Advisory, error) {
	f.repos = append(f.repos, repo)
	return f.advs, nil
}

// The name of a git checkout is no composer application name: a checkout neither gives an unconfirmed application of the
// same name a mapping nor follows the configured mapping of one. A private origin is not asked about.
func TestLoopGitNamesStayApartFromComposer(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	app := appHost("1.0.0") // glpi/glpi, configured to glpi-project/glpi
	other := appHost("")
	other.Name, other.ZabbixID = "web2", "2"
	other.Lang.Packages = []inventory.LangPackage{{Ecosystem: "composer", Name: "acme/shop", Version: "1.0.0",
		Path: "/var/www/shop/vendor/composer/installed.php", Count: 1}}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{app, other}); err != nil {
		t.Fatal(err)
	}
	co := func(path, remote string) inventory.GitCheckout {
		return inventory.GitCheckout{Path: path, Remote: remote, Head: "0123456789abcdef", Describe: "v1.2.3", CommitDate: "2026-11-01"}
	}
	if err := e.st.RecordGitCheckouts(ctx, "web1", []inventory.GitCheckout{co("/opt/shop", "https://github.com/acme/shop"),
		co("/opt/glpi", "https://github.com/glpi/glpi"), co("/opt/secret", "ssh://github.com/acme/secret")}, *e.clock); err != nil {
		t.Fatal(err)
	}
	f := &recordingFetcher{advs: []store.Advisory{{GHSA: "GHSA-aaaa-bbbb-cccc", CVE: "CVE-2026-9", Summary: "t", Severity: "HIGH",
		URL: "https://github.com/acme/shop/security/advisories/GHSA-aaaa-bbbb-cccc", Vulns: []store.AdvisoryVuln{{Range: "< 1.3.0", Patched: "1.3.0"}}}}}
	e.l.Fetcher = f
	e.l.Once(ctx)
	if want := []string{"glpi-project/glpi", "acme/shop", "glpi/glpi"}; !slices.Equal(f.repos, want) {
		t.Errorf("fetched %v, want %v (configured first, no private repository)", f.repos, want)
	}
	if _, n, err := e.st.ListFindings(ctx, "web2", "", 100); err != nil || n != 0 {
		t.Errorf("unconfirmed application matched through a checkout name: %d %v", n, err)
	}
	ms, err := e.st.SoftwareModulesScoped(ctx, store.AllScope, "web1")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.Source == store.ModSourceGit && m.Identity == "glpi/glpi" && m.Open != 1 {
			t.Errorf("checkout glpi/glpi follows its own repository: %+v", m)
		}
	}
}

package vuln

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// TestIntegrationComposer runs the real scanner end to end with the real trivy
// on the items a lab host delivers (<dir>/lang.item, host.dpkg, host.os): the
// GLPI release tarball installed on the host must be detected as the composer
// application glpi/glpi with its version and its bundled libraries must
// be matched against the GitHub advisories in the Trivy DB (ecosystem composer,
// with path), as must a seeded application root; an application without a
// usable version is never matched; nothing produces a fix proposal. Skipped unless PW_ITEST_COMPOSER_DIR is set
// (lab/scripts/verify-apps.sh prepares it).
func TestIntegrationComposer(t *testing.T) {
	dir := os.Getenv("PW_ITEST_COMPOSER_DIR")
	if dir == "" {
		t.Skip("PW_ITEST_COMPOSER_DIR not set (see lab/scripts/verify-apps.sh)")
	}
	wantVer := os.Getenv("PW_ITEST_GLPI_VERSION")
	if wantVer == "" {
		t.Fatal("PW_ITEST_GLPI_VERSION not set")
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		must(t, err)
		return string(b)
	}
	dpkg, err := inventory.ParseDpkg(read("host.dpkg"))
	must(t, err)
	osInfo, err := inventory.ParseOS(read("host.os"))
	must(t, err)
	lang, err := inventory.ParseLang(read("lang.item"))
	must(t, err)

	root := false
	for _, p := range lang.Packages {
		if p.Ecosystem == inventory.EcoComposer && p.Name == "glpi/glpi" && p.Version == wantVer {
			root = true
		}
	}
	if !root {
		t.Fatalf("GLPI root package glpi/glpi %s not detected: %+v", wantVer, lang.Packages)
	}

	tr := &Trivy{Binary: filepath.Join(dir, "trivy"), CacheDir: filepath.Join(dir, "cache"), Timeout: 3 * time.Minute}
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	must(t, err)
	defer st.Close()
	ctx := context.Background()
	must(t, st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "lab", ZabbixID: "1", OS: osInfo, Packages: dpkg.Items, Lang: &lang}}))
	sc := &Scanner{Engine: tr, Store: st, Interval: time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	sc.Once(ctx)

	fs, _, err := st.ListFindings(ctx, "lab", "", 100000)
	must(t, err)
	found := map[string]int{}
	example := map[string]string{}
	for _, f := range fs {
		if f.Ecosystem != store.EcoComposer {
			continue
		}
		if f.Path == "" {
			t.Errorf("composer finding without path: %+v", f)
		}
		k := f.Pkg + "@" + f.Installed
		found[k]++
		if example[k] == "" {
			example[k] = f.VulnID
		}
	}
	// Bundled library of the GLPI tarball (Packagist package with GHSA advisories) and the
	// seeded application root dolibarr/dolibarr (lab/targets/Dockerfile).
	for _, want := range []string{"twig/twig@3.7.0", "dolibarr/dolibarr@18.0.0"} {
		if found[want] == 0 {
			t.Errorf("no advisory finding for %s", want)
		}
		t.Logf("COMPOSER FINDINGS %s: %d (example %s)", want, found[want], example[want])
	}
	// GLPI itself is not a Packagist package: GitHub's global advisory DB (and so Trivy's) has no
	// entry for glpi/glpi. Logged, not asserted.
	t.Logf("COMPOSER FINDINGS glpi/glpi@%s: %d (no advisory source for the application itself)", wantVer, found["glpi/glpi@"+wantVer])
	for k := range found {
		if strings.HasPrefix(k, "acme/intranet@") {
			t.Errorf("application without a version was matched: %s", k)
		}
	}
	hs, err := st.ListHosts(ctx)
	must(t, err)
	if len(hs) != 1 || hs[0].Apps != 3 || hs[0].NotCovered() < 3 {
		t.Errorf("all three applications (glpi, dolibarr, acme/intranet) must count as not covered, with or without findings: %+v", hs)
	}
	t.Logf("NOT COVERED: %d application(s), findings or not", hs[0].Apps)
	ps, err := st.ListProposals(ctx, 100)
	must(t, err)
	t.Logf("proposals: %d", len(ps))
	for _, p := range ps {
		for _, tg := range p.Targets {
			if strings.Contains(tg.Pkg, "/") {
				t.Errorf("composer package in a proposal: %+v", tg)
			}
		}
	}
}

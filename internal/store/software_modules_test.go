package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

const advPath = "/opt/AdGuardHome/AdGuardHome"

// modSnap is a host snapshot with a lang list and the unmanaged lists a real host delivers: the top-level folder of a program
// (files) and the running program (procs).
func modSnap(name, tenant string, lang []inventory.LangPackage, files, procs []string) HostSnapshot {
	return HostSnapshot{Name: name, ZabbixID: name, TenantID: tenant, PackagesAt: time.Now(), Origin: &inventory.Origins{Known: true},
		Files: &inventory.Result[string]{Items: files}, Procs: &inventory.Result[string]{Items: procs}, ContainersKnown: true,
		Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: lang}}
}

func modLang() []inventory.LangPackage {
	return []inventory.LangPackage{
		{Ecosystem: "golang", Name: "github.com/AdguardTeam/AdGuardHome", Version: "v0.107.52", Path: advPath, Count: 1, Main: true},
		{Ecosystem: "golang", Name: "golang.org/x/net", Version: "v0.30.0", Path: advPath, Count: 1},
		{Ecosystem: "golang", Name: "stdlib", Version: "1.27.4", Path: advPath, Count: 1},
		{Ecosystem: "golang", Name: "github.com/patchmon/agent", Version: "v1.2.3", Path: "/usr/local/bin/patchmon-agent", Count: 1, Main: true},
		{Ecosystem: "golang", Name: "example.com/rev", Version: "v0.0.0-20240506070809-0123456789ab", Path: "/opt/rev/rev", Count: 1, Main: true},
		{Ecosystem: "golang", Name: "example.com/nover", Version: "unknown", Path: "/opt/nover/nover", Count: 1, Main: true},
		{Ecosystem: "composer", Name: "acme/shop", Version: "2.0.1", Path: "/var/www/shop/vendor/composer/installed.php", Count: 1},
		{Ecosystem: "composer", Name: "twig/twig", Version: "3.7.0", Path: "/var/www/shop/vendor/composer/installed.json", Count: 1},
	}
}

func setFeedOK(t *testing.T, s *Store, key string) {
	t.Helper()
	if _, err := s.db.Exec(`INSERT OR REPLACE INTO feed_state(name,last_try,last_ok,ok,error) VALUES(?1, ?2, ?2, 1,'')`, FeedPrefixNVD+key, time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
}

func moduleBy(t *testing.T, ms []SoftwareModule, path string) SoftwareModule {
	t.Helper()
	for _, m := range ms {
		if m.Path == path {
			return m
		}
	}
	t.Fatalf("no module at %s in %+v", path, ms)
	return SoftwareModule{}
}

// A Go program is a software module with identity, version, purl and a CPE from the shipped list. It is covered only when
// the NVD data of its CPE was fetched; a program without a CPE, with a build revision or without a version is detected, not covered.
func TestSoftwareModulesCoverage(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("srv", "", modLang(), nil, nil)}); err != nil {
		t.Fatal(err)
	}
	ms, err := s.SoftwareModulesScoped(ctx, AllScope, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 5 {
		t.Fatalf("5 modules (4 Go programs and 1 PHP application), got %d: %+v", len(ms), ms)
	}
	adg := moduleBy(t, ms, advPath)
	if adg.Source != ModSourceGoMain || adg.Identity != "github.com/AdguardTeam/AdGuardHome" || adg.Version != "v0.107.52" ||
		adg.PURL != "pkg:golang/github.com/AdguardTeam/AdGuardHome@v0.107.52" || adg.CPEVendor != "adguard" || adg.CPEProduct != "adguardhome" ||
		adg.Product() != "AdGuard Home" || !strings.Contains(adg.Evidence, advPath) {
		t.Errorf("AdGuard Home: %+v", adg)
	}
	if adg.AssetID != ModuleAssetID("", "adguard", "adguardhome", "v0.107.52") || adg.AssetID != "swmod:/a:adguard:adguardhome@0.107.52" {
		t.Errorf("asset id in SQL and Go differ: %q", adg.AssetID)
	}
	if adg.Coverage != ModNotCovered || !strings.Contains(adg.Reason, "not fetched yet") {
		t.Errorf("not covered before the NVD data exists: %+v", adg)
	}
	setFeedOK(t, s, "a:adguard:adguardhome")
	matchAll(t, s)
	ms, _ = s.SoftwareModulesScoped(ctx, AllScope, "srv")
	if adg = moduleBy(t, ms, advPath); adg.Coverage != ModCovered || !strings.Contains(adg.Reason, "binary at "+advPath) {
		t.Errorf("covered once the feed was fetched: %+v", adg)
	}
	// a fetched feed does not cover a module that has no CPE, a build revision or no version
	for path, want := range map[string]string{
		"/usr/local/bin/patchmon-agent": "no vulnerability feed is known",
		"/opt/rev/rev":                  "build revision",
		"/opt/nover/nover":              "no version could be read",
	} {
		m := moduleBy(t, ms, path)
		if m.Coverage != ModNotCovered || !strings.Contains(m.Reason, want) || m.CPEVendor != "" || m.AssetID != "" || (path != "/usr/local/bin/patchmon-agent" && m.PURL != "") {
			t.Errorf("%s: %+v", path, m)
		}
	}
	php := moduleBy(t, ms, "/var/www/shop/vendor/composer/installed.php")
	if php.Source != ModSourceComposer || php.Coverage != ModNotCovered || php.PURL != "pkg:composer/acme/shop@2.0.1" || php.Identity != "acme/shop" {
		t.Errorf("PHP application: %+v", php)
	}
	// dependencies and libraries are no modules
	for _, m := range ms {
		if m.Identity == "golang.org/x/net" || m.Identity == "twig/twig" || m.Identity == "stdlib" {
			t.Errorf("a dependency is listed as module: %+v", m)
		}
	}
	// the host count of applications that are not covered follows the same coverage
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 1 {
		t.Fatal(hs, err)
	}
	if hs[0].Apps != 4 { // patchmon, rev, nover and the PHP application; AdGuard Home is covered
		t.Errorf("apps not covered = %d, want 4", hs[0].Apps)
	}
	// the single module page needs the host in scope
	if d, ok, err := s.SoftwareModuleScoped(ctx, AllScope, "srv", advPath, ""); err != nil || !ok || d.Identity != adg.Identity {
		t.Errorf("detail: %+v %v %v", d, ok, err)
	}
	if _, ok, err := s.SoftwareModuleScoped(ctx, TenantScope("x"), "srv", advPath, ""); err != nil || ok {
		t.Errorf("a host outside the scope has no module: %v %v", ok, err)
	}
	if _, ok, _ := s.SoftwareModuleScoped(ctx, AllScope, "srv", "/nope", ""); ok {
		t.Error("no such path")
	}
}

// A host whose lang list is unknown has no modules: unknown is never "none".
func TestSoftwareModulesLangUnknown(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	h := modSnap("srv", "", modLang(), nil, nil)
	h.Lang = nil
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	if ms, err := s.SoftwareModulesScoped(ctx, AllScope, ""); err != nil || len(ms) != 0 {
		t.Errorf("%+v %v", ms, err)
	}
}

// The mirror assets: one for each tenant, CPE and version; none for a program without a CPE; removed with the program.
func TestSyncModuleAssets(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		modSnap("a1", "t1", modLang(), nil, nil),
		modSnap("a2", "t1", modLang(), nil, nil),
		modSnap("b1", "t2", modLang(), nil, nil),
	}); err != nil {
		t.Fatal(err)
	}
	ids := func() []string {
		got, err := queryAll(ctx, s.db, `SELECT id FROM assets WHERE kind='swmodule' ORDER BY id`, func(r *sql.Rows, v *string) error { return r.Scan(v) })
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for i := 0; i < 2; i++ { // the second run changes nothing
		if err := s.SyncModuleAssets(ctx); err != nil {
			t.Fatal(err)
		}
		if got := ids(); strings.Join(got, ",") != "swmod:t1/a:adguard:adguardhome@0.107.52,swmod:t2/a:adguard:adguardhome@0.107.52" {
			t.Fatalf("round %d: %v", i, got)
		}
	}
	var name, ver, part string
	if err := s.db.QueryRow(`SELECT name, version, cpe_part FROM assets WHERE id='swmod:t1/a:adguard:adguardhome@0.107.52'`).Scan(&name, &ver, &part); err != nil ||
		ver != "0.107.52" || part != "a" || name != "adguard:adguardhome program" {
		t.Errorf("asset: %q %q %q %v", name, ver, part, err)
	}
	// findings of the asset show as open findings of the modules of that tenant only
	if _, err := s.db.Exec(`INSERT INTO asset_findings(asset_id,vuln_id,source,state,severity,kev,reason,first_seen,last_seen) VALUES
('swmod:t1/a:adguard:adguardhome@0.107.52','CVE-2099-1','nvd','affected','HIGH',0,'range','2026-12-19','2026-12-19'),
('swmod:t1/a:adguard:adguardhome@0.107.52','CVE-2099-2','nvd','info','LOW',0,'range','2026-12-19','2026-12-19')`); err != nil {
		t.Fatal(err)
	}
	ms, _ := s.SoftwareModulesScoped(ctx, AllScope, "a1")
	if m := moduleBy(t, ms, advPath); m.Open != 1 {
		t.Errorf("open findings of the NVD match = %d, want 1", m.Open)
	}
	if ms, _ = s.SoftwareModulesScoped(ctx, AllScope, "b1"); moduleBy(t, ms, advPath).Open != 0 {
		t.Error("the other tenant has its own asset")
	}
	d, ok, err := s.SoftwareModuleScoped(ctx, AllScope, "a1", advPath, "")
	if err != nil || !ok || len(d.NVD) != 2 || d.NVD[0].VulnID != "CVE-2099-1" {
		t.Errorf("detail findings: %+v %v %v", d.NVD, ok, err)
	}
	// the program goes away on a1 and a2 (tenant t1): its asset and findings go with it
	l := modLang()[3:]
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("a1", "t1", l, nil, nil), modSnap("a2", "t1", l, nil, nil), modSnap("b1", "t2", modLang(), nil, nil)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncModuleAssets(ctx); err != nil {
		t.Fatal(err)
	}
	if got := ids(); strings.Join(got, ",") != "swmod:t2/a:adguard:adguardhome@0.107.52" {
		t.Errorf("after removal: %v", got)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM asset_findings WHERE asset_id LIKE 'swmod:t1/%'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("findings of the removed asset: %d %v", n, err)
	}
}

// A lang list that becomes unknown (agent outage, old item) is not "the program is gone": the mirror asset and its
// findings stay until the host reports a list without the program, or leaves the inventory.
func TestSyncModuleAssetsKeepsUnknownHosts(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	const id = "swmod:t1/a:adguard:adguardhome@0.107.52"
	step := func(lang *inventory.LangScan) {
		t.Helper()
		h := modSnap("a1", "t1", nil, nil, nil)
		h.Lang = lang
		if err := s.ReplaceSnapshot(ctx, []HostSnapshot{h}); err != nil {
			t.Fatal(err)
		}
		if err := s.SyncModuleAssets(ctx); err != nil {
			t.Fatal(err)
		}
	}
	count := func(q string) (n int) {
		t.Helper()
		if err := s.db.QueryRow(q, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	step(&inventory.LangScan{GeneratedAt: time.Now(), Packages: modLang()})
	if _, err := s.db.Exec(`INSERT INTO asset_findings(asset_id,vuln_id,source,state,severity,kev,reason,first_seen,last_seen) VALUES
(?,'CVE-2099-1','nvd','affected','HIGH',0,'range','2026-12-19','2026-12-19')`, id); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // the outage lasts longer than one refresh
		step(nil)
		if count(`SELECT COUNT(*) FROM assets WHERE id=?`) != 1 || count(`SELECT COUNT(*) FROM asset_findings WHERE asset_id=?`) != 1 {
			t.Fatalf("round %d: the asset or its finding is gone while the list is unknown", i)
		}
	}
	step(&inventory.LangScan{GeneratedAt: time.Now()}) // a current list without the program
	if count(`SELECT COUNT(*) FROM assets WHERE id=?`) != 0 || count(`SELECT COUNT(*) FROM asset_findings WHERE asset_id=?`) != 0 {
		t.Error("the program is gone, its asset is not")
	}
}

// A path that a module explains is no unknown software: it is gone from the fleet list, the host list and the count of the host.
func TestModuleExplainsUnmanaged(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	files := []string{"/opt/AdGuardHome", "/opt/patchmon-data", "/usr/local/bin/patchmon-agent", "/opt/nover"}
	procs := []string{advPath, "/usr/local/bin/patchmon-agent", "/opt/stray/run"}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("srv", "", modLang(), files, procs)}); err != nil {
		t.Fatal(err)
	}
	pg, err := s.UnmanagedFleetScoped(ctx, AllScope, "", "", UnmanagedSortPath, false, 25, 0, UnmanagedHostsListed)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range pg.Items {
		got = append(got, it.Kind+" "+it.Path)
	}
	// only the program itself is explained: the folders that hold a program stay listed
	if strings.Join(got, ",") != "file /opt/AdGuardHome,file /opt/nover,file /opt/patchmon-data,process /opt/stray/run" {
		t.Errorf("unknown software after the modules explain their paths: %v", got)
	}
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 1 {
		t.Fatal(hs, err)
	}
	if hs[0].UnmanagedFiles != 3 || hs[0].UnmanagedProcs != 1 {
		t.Errorf("host counts: %d files, %d programs", hs[0].UnmanagedFiles, hs[0].UnmanagedProcs)
	}
	st, err := s.HostStatus(ctx)
	if err != nil || st[0].UnmanagedFiles != 3 {
		t.Errorf("status: %+v %v", st, err)
	}
	// without a current lang list nothing is explained: the paths are unknown software again
	h := modSnap("srv", "", nil, files, procs)
	h.Lang = nil
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	if pg, _ = s.UnmanagedFleetScoped(ctx, AllScope, "", "", UnmanagedSortPath, false, 25, 0, UnmanagedHostsListed); pg.Total != 7 {
		t.Errorf("paths without a module: %d items, want 7 (%+v)", pg.Total, pg.Items)
	}
}

// The migration marks the PHP applications that exist before it runs.
func TestModuleRoleStored(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("srv", "", modLang(), nil, nil)}); err != nil {
		t.Fatal(err)
	}
	got, err := queryAll(ctx, s.db, `SELECT name||'|'||role||'|'||cpe_vendor||':'||cpe_product FROM lang_packages WHERE host='srv' ORDER BY name, path`, func(r *sql.Rows, v *string) error { return r.Scan(v) })
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"acme/shop|app|:", "example.com/nover|app|:", "example.com/rev|app|:", "github.com/AdguardTeam/AdGuardHome|app|adguard:adguardhome",
		"github.com/patchmon/agent|app|:", "golang.org/x/net||:", "stdlib||:", "twig/twig||:",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("rows:\n%v\nwant\n%v", got, want)
	}
}

// The migration marks the PHP applications (composer root packages) that exist before it runs as modules and leaves
// every other row alone. The SQL of the migration runs here on rows in the old state.
func TestMigrationBackfillsModuleRole(t *testing.T) {
	t.Parallel()
	s := open(t)
	if err := s.ReplaceSnapshot(context.Background(), []HostSnapshot{{Name: "h", ZabbixID: "h"}}); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][3]string{
		{"composer", "acme/shop", "/var/www/shop/vendor/composer/installed.php"},
		{"composer", "twig/twig", "/var/www/shop/vendor/composer/installed.json"},
		{"golang", "example.com/x", "/opt/x"},
	} {
		if _, err := s.db.Exec(`INSERT INTO lang_packages(host,ecosystem,name,version,path,count) VALUES('h',?,?,'1.0.0',?,1)`, r[0], r[1], r[2]); err != nil {
			t.Fatal(err)
		}
	}
	b, err := migrationsFS.ReadFile("migrations/0191_software_modules.sql")
	if err != nil {
		t.Fatal(err)
	}
	var upd string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "UPDATE lang_packages SET role='app'") {
			upd = line
		}
	}
	if upd == "" {
		t.Fatal("no UPDATE of lang_packages.role in the migration")
	}
	if _, err := s.db.Exec(upd); err != nil {
		t.Fatal(err)
	}
	got, err := queryAll(context.Background(), s.db, `SELECT name||'|'||role FROM lang_packages WHERE host='h' ORDER BY name`, func(r *sql.Rows, v *string) error { return r.Scan(v) })
	if err != nil || strings.Join(got, ",") != "acme/shop|app,example.com/x|,twig/twig|" {
		t.Errorf("%v %v", got, err)
	}
}

func metaLang() []inventory.LangPackage {
	return []inventory.LangPackage{
		{Ecosystem: "probe", Name: "glpi-agent", Version: "1.7.2", Path: "/opt/glpi_agent", Count: 1, Main: true},
		{Ecosystem: "probe", Name: "glpi", Version: "unknown", Path: "/opt/glpi", Count: 1, Main: true},
		{Ecosystem: "probe", Name: "webdavcgi", Version: "2.1.4", Path: "/var/www/webdavcgi", Count: 1, Main: true},
		{Ecosystem: "probe", Name: "file-tool", Version: "3.4.5", Path: "/opt/tool", Count: 1, Main: true},
		{Ecosystem: "gem", Name: "wayback_machine_downloader", Version: "2.3.1", Path: "/usr/local/lib/ruby/gems/3.2.0/specifications/wayback_machine_downloader-2.3.1.gemspec", Count: 1},
		{Ecosystem: "gem", Name: "wayback_machine_downloader", Version: "2.3.1", Path: "/usr/local/bin/wayback_machine_downloader", Count: 1, Main: true},
		{Ecosystem: "gem", Name: "ghost", Version: "unknown", Path: "/usr/local/bin/ghost", Count: 1, Main: true},
		{Ecosystem: "cpan", Name: "libwww-perl", Version: "6.72", Path: "/usr/local/share/perl/5.36.0/MYMETA.json", Count: 1},
		{Ecosystem: "cpan", Name: "Foo-Bar", Version: "1.05", Path: "/usr/local/share/perl/5.36.0/F/META.yml", Count: 1},
	}
}

// Programs found by a version file, gems with an executable and Perl distributions: the module list shows what is detected, with
// honest coverage. Only a probe with an NVD product whose data was fetched is covered through NVD; a gem with a version is covered
// by the Ruby advisories of the vulnerability scan; Perl distributions are never covered.
func TestSoftwareModulesProbesGemsCPAN(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("srv", "", metaLang(), nil, nil)}); err != nil {
		t.Fatal(err)
	}
	ms, err := s.SoftwareModulesScoped(ctx, AllScope, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 6 { // 4 probes and 2 gem programs; the library rows are no modules
		t.Fatalf("6 modules, got %d: %+v", len(ms), ms)
	}
	agent := moduleBy(t, ms, "/opt/glpi_agent")
	if agent.Source != ModSourceProbe || agent.Product() != "GLPI Agent" || agent.CPEVendor != "glpi-project" || agent.CPEProduct != "glpi_agent" ||
		agent.AssetID != "swmod:/a:glpi-project:glpi_agent@1.7.2" || agent.PURL != "" || agent.SourceLabel() != "program with a version file" ||
		agent.Coverage != ModNotCovered || !strings.Contains(agent.Reason, "not fetched yet") || !strings.Contains(agent.Evidence, "lib/GLPI/Agent/Version.pm") {
		t.Errorf("GLPI Agent before the feed: %+v", agent)
	}
	setFeedOK(t, s, "a:glpi-project:glpi_agent")
	matchAll(t, s)
	ms, _ = s.SoftwareModulesScoped(ctx, AllScope, "srv")
	if agent = moduleBy(t, ms, "/opt/glpi_agent"); agent.Coverage != ModCovered {
		t.Errorf("GLPI Agent with the feed: %+v", agent)
	}
	for path, want := range map[string]string{
		"/opt/glpi":            "no version could be read",
		"/var/www/webdavcgi":   "no product for this program",
		"/opt/tool":            "no entry with an NVD product in the shipped list",
		"/usr/local/bin/ghost": "no installed gemspec",
	} {
		m := moduleBy(t, ms, path)
		if m.Coverage != ModNotCovered || !strings.Contains(m.Reason, want) || m.AssetID != "" || m.CPEVendor != "" {
			t.Errorf("%s: %+v", path, m)
		}
	}
	if tool := moduleBy(t, ms, "/opt/tool"); tool.Product() != "tool" || tool.Version != "3.4.5" {
		t.Errorf("generic version file: %+v", tool)
	}
	// a host that was never scanned: no gem is covered
	if g := moduleBy(t, ms, "/usr/local/bin/wayback_machine_downloader"); g.Coverage != ModNotCovered || !strings.Contains(g.Reason, "no successful vulnerability scan") {
		t.Errorf("gem of a host never scanned: %+v", g)
	}
	if err := s.SaveScan(ctx, "srv", "h", "db", nil); err != nil {
		t.Fatal(err)
	}
	ms, _ = s.SoftwareModulesScoped(ctx, AllScope, "srv")
	gem := moduleBy(t, ms, "/usr/local/bin/wayback_machine_downloader")
	if gem.Source != ModSourceGem || gem.Coverage != ModCovered || gem.PURL != "pkg:gem/wayback_machine_downloader@2.3.1" || gem.Version != "2.3.1" || gem.SourceLabel() != "Ruby gem program" {
		t.Errorf("gem program: %+v", gem)
	}
	// the mirror asset exists for the probe with a CPE only
	if err := s.SyncModuleAssets(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM assets WHERE kind=?`, ModuleAssetKind).Scan(&n); err != nil || n != 1 {
		t.Errorf("mirror assets = %d (%v), want 1", n, err)
	}
	// not covered items of the host: glpi, webdavcgi, file-tool, the ghost gem and the Perl distributions together (one)
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 1 {
		t.Fatal(hs, err)
	}
	if hs[0].Apps != 5 {
		t.Errorf("not covered items = %d, want 5", hs[0].Apps)
	}
	if d, ok, err := s.SoftwareModuleScoped(ctx, AllScope, "srv", "/opt/glpi_agent", ""); err != nil || !ok || d.Identity != "glpi-agent" {
		t.Errorf("detail: %+v %v %v", d, ok, err)
	}
}

// A git checkout with a GitHub origin and a tag (or a commit date) is a software module with the repository as identity. It is
// covered only by the GitHub advisories of that repository: tag exactly at HEAD, source on and fetched, nothing left undecided.
// The path of the checkout is no unknown software any more.
func TestSoftwareModulesGitCheckout(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: true, Interval: time.Hour})
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("mail", "", nil, []string{"/opt/mailcow-dockerized", "/opt/other"}, nil)}); err != nil {
		t.Fatal(err)
	}
	co := func(path, remote, describe, date string) inventory.GitCheckout {
		return inventory.GitCheckout{Path: path, Remote: remote, Head: "0123456789abcdef0123456789abcdef01234567", Describe: describe, CommitDate: date}
	}
	if err := s.RecordGitCheckouts(ctx, "mail", []inventory.GitCheckout{
		co("/opt/mailcow-dockerized", "https://github.com/mailcow/mailcow-dockerized.git", "2026-11b", "2026-11-20"),
		co("/opt/exact", "https://github.com/acme/tool.git", "v1.2.3", "2026-10-01"),
		co("/opt/ahead", "https://github.com/acme/ahead.git", "v2.0.0-5-g1a2b3c4", "2026-10-02"),
		co("/opt/notag", "https://github.com/acme/notag", "", "2026-10-03"),
		co("/opt/nodate", "https://github.com/acme/nodate", "", ""),
		co("/opt/other", "https://git.example.net/acme/other.git", "v1.0.0", "2026-01-01"),
		co("/opt/noorigin", "", "v1.0.0", "2026-01-01"),
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	ms, err := s.SoftwareModulesScoped(ctx, AllScope, "mail")
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 4 {
		t.Fatalf("modules %+v", ms)
	}
	mc := moduleBy(t, ms, "/opt/mailcow-dockerized")
	if mc.Source != ModSourceGit || mc.Identity != "mailcow/mailcow-dockerized" || mc.Version != "2026-11b" || mc.PURL != "pkg:github/mailcow/mailcow-dockerized@2026-11b" ||
		mc.Coverage != ModNotCovered || !strings.Contains(mc.Reason, "not fetched yet") || mc.SourceLabel() != "Git checkout" {
		t.Errorf("mailcow %+v", mc)
	}
	if m := moduleBy(t, ms, "/opt/notag"); m.Version != "2026-10-03" || m.PURL != "" || !strings.Contains(m.Reason, "commit date") {
		t.Errorf("no tag %+v", m)
	}
	if m := moduleBy(t, ms, "/opt/ahead"); m.Version != "v2.0.0" || !strings.Contains(m.Reason, "5 commits after the tag v2.0.0") || m.Coverage != ModNotCovered {
		t.Errorf("ahead %+v", m)
	}
	// the advisories of tool were fetched: a tag at HEAD with a comparable version is covered; the month tag stays in review
	if err := s.SaveAdvisories(ctx, "acme/tool", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAdvisories(ctx, "mailcow/mailcow-dockerized", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO advisory_review(host,app,version,ghsa,reason,title,url) VALUES ('mail','mailcow/mailcow-dockerized','2026-11b','GHSA-aaaa-bbbb-cccc','installed version not comparable','t','https://github.com/mailcow/mailcow-dockerized/security/advisories/GHSA-aaaa-bbbb-cccc')`); err != nil {
		t.Fatal(err)
	}
	ms, err = s.SoftwareModulesScoped(ctx, AllScope, "mail")
	if err != nil {
		t.Fatal(err)
	}
	if m := moduleBy(t, ms, "/opt/exact"); m.Coverage != ModCovered || !strings.Contains(m.Reason, "acme/tool") {
		t.Errorf("exact tag with fetched advisories: %+v", m)
	}
	if m := moduleBy(t, ms, "/opt/mailcow-dockerized"); m.Coverage != ModNotCovered || !strings.Contains(m.Reason, "cannot be decided") {
		t.Errorf("month tag: %+v", m)
	}
	// the advisory source off: never covered
	s.SetAdvisoryPolicy(AdvisoryPolicy{})
	if ms, err = s.SoftwareModulesScoped(ctx, AllScope, "mail"); err != nil {
		t.Fatal(err)
	} else if m := moduleBy(t, ms, "/opt/exact"); m.Coverage != ModNotCovered || !strings.Contains(m.Reason, "advisory source is off") {
		t.Errorf("source off: %+v", m)
	}
	// the checkout path is explained by the module; the other path stays unknown software
	d, ok, err := s.GetHostScoped(ctx, AllScope, "mail")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if strings.Join(d.UnmanagedFileList, " ") != "/opt/other" {
		t.Errorf("unknown files %v", d.UnmanagedFileList)
	}
	// the matcher input: only a checkout exactly at a tag (not after it, not without one), only for hosts with a current inventory
	apps, err := s.GitModuleInstances(ctx)
	if err != nil || len(apps) != 2 || apps[0].Name != "acme/tool" || apps[0].Version != "v1.2.3" || apps[1].Name != "mailcow/mailcow-dockerized" {
		t.Errorf("instances %+v %v", apps, err)
	}
	if repos, err := s.GitModuleRepos(ctx); err != nil || len(repos) != 4 {
		t.Errorf("repos %v %v", repos, err)
	}
	// the module detail of a git checkout opens by path
	det, ok, err := s.SoftwareModuleScoped(ctx, AllScope, "mail", "/opt/exact", "")
	if err != nil || !ok || det.Identity != "acme/tool" {
		t.Errorf("detail %+v %v %v", det, ok, err)
	}
}

// The open CVEs of a covered program count per host, once: a CVE that the scan reports for the same program stays in the
// scan numbers, and the module list counts it once.
func TestProgramCVEsCountOnce(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("a1", "t1", modLang(), nil, nil)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncModuleAssets(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO asset_findings(asset_id,vuln_id,source,state,severity,kev,reason,first_seen,last_seen) VALUES
('swmod:t1/a:adguard:adguardhome@0.107.52','CVE-2099-1','nvd','affected','HIGH',0,'range','2026-12-19','2026-12-19'),
('swmod:t1/a:adguard:adguardhome@0.107.52','CVE-2099-2','nvd','info','LOW',0,'range','2026-12-19','2026-12-19'),
('swmod:t1/a:adguard:adguardhome@0.107.52','CVE-2099-3','nvd','assess','CRITICAL',0,'range','2026-12-19','2026-12-19')`); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "a1", "h", "db", []Finding{{Ecosystem: "golang", Pkg: "github.com/AdguardTeam/AdGuardHome", Installed: "v0.107.52", VulnID: "CVE-2099-3", Severity: "CRITICAL"}}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ProgramCVEsScoped(ctx, AllScope, "a1"); err != nil || n != 1 {
		t.Errorf("program CVEs = %d %v, want 1", n, err)
	}
	ms, err := s.SoftwareModulesScoped(ctx, AllScope, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if m := moduleBy(t, ms, advPath); m.Open != 2 {
		t.Errorf("module open = %d, want 2", m.Open)
	}
	hs, err := s.HostStatus(ctx)
	if err != nil || len(hs) != 1 || hs[0].Programs == nil || hs[0].Programs.High != 1 || hs[0].Findings.High != 1 || hs[0].Findings.Critical != 1 {
		t.Errorf("status: %+v %v", hs, err)
	}
	got, err := s.CVEProgramMatchesScoped(ctx, AllScope, "CVE-2099-1")
	if err != nil || len(got) != 1 || !got[0].Open || got[0].Kind != "Software module" || !strings.HasPrefix(got[0].URL, "/module?") {
		t.Errorf("matches: %+v %v", got, err)
	}
	if got, err = s.CVEProgramMatchesScoped(ctx, TenantScope("other"), "CVE-2099-1"); err != nil || len(got) != 0 {
		t.Errorf("other tenant: %+v %v", got, err)
	}
}

// A host whose newest scan failed is not "fresh" in the host list.
func TestDataStateScanFailed(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("a1", "", nil, nil, nil)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "a1", "h", "db", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScanFailure(ctx, "a1", "boom"); err != nil {
		t.Fatal(err)
	}
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 1 || hs[0].DataState() != "incomplete" || !strings.Contains(hs[0].DataReason(), "last scan failed") {
		t.Errorf("%+v %v", hs, err)
	}
}

// A module whose NVD feed had no success for days is not covered.
func TestSoftwareModuleStaleNVD(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("a1", "", modLang(), nil, nil)}); err != nil {
		t.Fatal(err)
	}
	setFeedOK(t, s, "a:adguard:adguardhome")
	before, err := s.ListHosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE feed_state SET last_ok=?1`, time.Now().Add(-NVDStaleAfter-time.Hour).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	ms, err := s.SoftwareModulesScoped(ctx, AllScope, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if m := moduleBy(t, ms, advPath); m.Coverage != ModNotCovered || !strings.Contains(m.Reason, "stale") {
		t.Errorf("%s %s", m.Coverage, m.Reason)
	}
	after, err := s.ListHosts(ctx)
	if err != nil || after[0].Apps != before[0].Apps+1 {
		t.Errorf("not covered count %d -> %d %v", before[0].Apps, after[0].Apps, err)
	}
}

func TestProgramZeroRequiresCompleteCoverage(t *testing.T) {
	s, ctx := open(t), context.Background()
	snap := modSnap("a1", "t1", modLang()[:1], nil, nil)
	now := time.Now()
	snap.ItemClocks = map[string]time.Time{"patchsight.lang": now, "patchsight.unmanaged.files": now, "patchsight.unmanaged.procs": now}
	save := func() {
		t.Helper()
		if err := s.ReplaceSnapshot(ctx, []HostSnapshot{snap}); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveScan(ctx, "a1", "h", "db", nil); err != nil {
			t.Fatal(err)
		}
	}
	check := func(stage string, wantZero bool) {
		t.Helper()
		hs, err := s.HostStatusScoped(ctx, TenantScope("t1"))
		if err != nil || len(hs) != 1 {
			t.Fatal(hs, err)
		}
		p := hs[0].Programs
		if (p != nil) != wantZero || p != nil && p.Total() != 0 {
			t.Errorf("%s: programs=%+v want known zero=%t", stage, p, wantZero)
		}
	}
	save()
	const key = "a:adguard:adguardhome"
	if err := s.SaveNVD(ctx, key, nil, true); err != nil {
		t.Fatal(err)
	}
	check("no mirror", false)
	if err := s.SyncModuleAssets(ctx); err != nil {
		t.Fatal(err)
	}
	check("no match", false)
	a := AssetRow{ID: ModuleAssetID("t1", "adguard", "adguardhome", "0.107.52"), CPEVendor: "adguard", CPEProduct: "adguardhome", Version: "0.107.52"}
	if err := s.SaveMatchedAssetFindings(ctx, a, nil); err != nil {
		t.Fatal(err)
	}
	check("successful empty match", true)
	if err := s.SaveNVD(ctx, key, nil, false); err != nil {
		t.Fatal(err)
	}
	check("feed changed", false)
	if err := s.SaveMatchedAssetFindings(ctx, a, nil); err != nil {
		t.Fatal(err)
	}
	snap.Lang.Truncated = true
	save()
	check("host cap", false)
	snap.Lang.Truncated = false
	snap.Truncated = []string{"patchsight.lang"}
	save()
	check("item cut", false)
	snap.Truncated = nil
	snap.ItemClocks["patchsight.lang"] = now.Add(-MaxItemAge - time.Minute)
	save()
	check("aged item", false)
	if err := s.ReplaceAssetFindings(ctx, a.ID, []AssetFinding{{VulnID: "CVE-2099-3333", Source: "nvd", State: AssetAffected, Severity: "HIGH"}}); err != nil {
		t.Fatal(err)
	}
	hs, err := s.HostStatus(ctx)
	if err != nil || len(hs) != 1 || hs[0].Programs == nil || hs[0].Programs.High != 1 {
		t.Fatalf("lost known positive: %+v %v", hs, err)
	}
}

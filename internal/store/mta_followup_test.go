package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func softVerRow(t *testing.T, s *Store, host, name, version string, covered ...string) SoftwareRow {
	t.Helper()
	pg, err := s.HostSoftwarePageScoped(context.Background(), AllScope, host, HostSoftwareFilter{CoveredApps: covered}, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range pg.Rows {
		if r.Name == name && (version == "" || r.Version == version) {
			return r
		}
	}
	t.Fatalf("no row %s %s: %+v", name, version, pg.Rows)
	return SoftwareRow{}
}

func reviewMitigated(t *testing.T, s *Store, tenant, asset, vuln string) {
	t.Helper()
	if _, err := s.AssetReviewScoped(context.Background(), TenantScope(tenant), "admin", AssetReviewInput{AssetID: asset, VulnID: vuln, Verdict: ReviewMitigated, Note: "n"}); err != nil {
		t.Fatal(err)
	}
}

var reviewable = []AssetFinding{{VulnID: "CVE-2099-3333", Source: "nvd", State: AssetAffected, Severity: "HIGH", FeedHash: "h"}}

// A reviewed finding that is still stored is no proof that stale NVD data covers a confirmed program.
func TestReviewedFindingDoesNotCoverStaleProgram(t *testing.T) {
	s, ctx := confEnv(t), context.Background()
	c, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", confIn("a1", "/opt/x/bin/x", false))
	if err != nil {
		t.Fatal(err)
	}
	key := "a:" + c.CPEVendor + ":" + c.CPEProduct
	setFeedOK(t, s, key)
	asset := AssetRow{ID: c.AssetID(), CPEVendor: c.CPEVendor, CPEProduct: c.CPEProduct, Version: c.Version}
	if err := s.SaveMatchedAssetFindings(ctx, asset, reviewable); err != nil {
		t.Fatal(err)
	}
	reviewMitigated(t, s, "a", c.AssetID(), "CVE-2099-3333")
	row := func() SoftwareRow { return softVerRow(t, s, "a1", "/opt/x/bin/x", "") }
	if r := row(); r.Coverage() != CoverClean || r.Open != 0 {
		t.Fatalf("fresh and reviewed: %s %d", r.Coverage(), r.Open)
	}
	if _, err := s.db.Exec(`UPDATE feed_state SET last_ok=? WHERE name=?`, time.Now().Add(-NVDStaleAfter-time.Hour).UTC().Format(time.RFC3339), FeedPrefixNVD+key); err != nil {
		t.Fatal(err)
	}
	if r := row(); r.Coverage() != CoverNotScanned {
		t.Errorf("stale feed with a reviewed finding: %s", r.Coverage())
	}
}

// The close of the NVD finding that a scan makes redundant reaches the patch history in the same write.
func TestScanDedupClosesThirdPartyLife(t *testing.T) {
	e := newLifeEnv(t, "a")
	m := ThirdPartyMatch{Host: "a", Name: "docker-ce", Version: "1", Upstream: "1", CPEs: []string{"a:docker:docker"}}
	if err := e.s.SaveThirdPartyMatches(e.ctx, true, []ThirdPartyMatch{m}); err != nil {
		t.Fatal(err)
	}
	e.scan("a", true, nil)
	f := Finding{Host: "a", Ecosystem: EcoNVDCPE, Pkg: "docker-ce", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}
	if err := e.s.SaveThirdPartyFindings(e.ctx, []Finding{f}); err != nil {
		t.Fatal(err)
	}
	const open = `SELECT COUNT(*) FROM finding_life WHERE ecosystem=?1 AND vuln_id='CVE-1' AND closed_at IS NULL`
	if n := e.count(open, EcoNVDCPE); n != 1 {
		t.Fatalf("before: %d open NVD lives", n)
	}
	e.advance(time.Hour)
	e.scan("a", true, nil, Finding{Host: "a", Pkg: "docker-ce", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"})
	if n := e.count(open, EcoNVDCPE); n != 0 {
		t.Errorf("%d NVD lives stay open without a finding", n)
	}
	if n := e.count(open, EcoOS); n != 1 {
		t.Errorf("%d open lives of the scan", n)
	}
	e.lifeCheck("after the dedup", true)
}

// An update that apt offers is not a fix of the scanner: it neither drops the NVD finding nor replaces its fix.
func TestInferredFixKeepsThirdPartyFinding(t *testing.T) {
	for name, scanFirst := range map[string]bool{"scan first": true, "matcher first": false} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			e := newPropEnv(t)
			snapshotA(t, e, HostSnapshot{Upgradable: []inventory.Upgradable{{Name: "docker-ce", Current: "1", Candidate: "2", OriginSuite: "stable"}}})
			m := ThirdPartyMatch{Host: "a", Name: "docker-ce", Version: "1", Upstream: "1", CPEs: []string{"a:docker:docker"}}
			if err := e.s.SaveThirdPartyMatches(ctx, true, []ThirdPartyMatch{m}); err != nil {
				t.Fatal(err)
			}
			nvd := []Finding{{Host: "a", Ecosystem: EcoNVDCPE, Pkg: "docker-ce", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", FixedVersion: "3"}}
			scan := Finding{Pkg: "docker-ce", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}
			if scanFirst {
				e.scan(t, "a", scan)
			}
			if err := e.s.SaveThirdPartyFindings(ctx, nvd); err != nil {
				t.Fatal(err)
			}
			if !scanFirst {
				e.scan(t, "a", scan)
			}
			var osFix, nvdFix string
			if err := e.s.db.QueryRow(`SELECT COALESCE(MAX(CASE WHEN ecosystem='os' THEN fixed_version END),''), COALESCE(MAX(CASE WHEN ecosystem=?1 THEN fixed_version END),'')
FROM findings WHERE host='a' AND vuln_id='CVE-1'`, EcoNVDCPE).Scan(&osFix, &nvdFix); err != nil {
				t.Fatal(err)
			}
			if osFix != "2" || nvdFix != "3" {
				t.Errorf("fix of the scan finding %q (want inferred 2), of the NVD finding %q (want 3)", osFix, nvdFix)
			}
		})
	}
}

// The Software modules table applies the same reviews as the inventory table on the same page.
func TestSoftwareModulesFollowReviews(t *testing.T) {
	s, ctx := open(t), context.Background()
	covSave(t, s, covSnap("z1", "t1"))
	id := covAsset("t1").ID
	if err := s.ReplaceAssetFindings(ctx, id, reviewable); err != nil {
		t.Fatal(err)
	}
	openN := func() int {
		t.Helper()
		ms, err := s.SoftwareModulesScoped(ctx, AllScope, "a1")
		if err != nil {
			t.Fatal(err)
		}
		return moduleBy(t, ms, advPath).Open
	}
	if n := openN(); n != 1 {
		t.Fatalf("before the review: %d", n)
	}
	reviewMitigated(t, s, "t1", id, "CVE-2099-3333")
	if n := openN(); n != 0 {
		t.Errorf("after the review: %d", n)
	}
}

// Only the reviews of assets that the hosts in scope link are read.
func TestSilencedPairsOfScopeOnly(t *testing.T) {
	s, ctx := open(t), context.Background()
	b := covSnap("z2", "t2")
	b.Name = "b1"
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{covSnap("z1", "t1"), b}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncModuleAssets(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{"t1", "t2"} {
		if err := s.ReplaceAssetFindings(ctx, covAsset(tenant).ID, reviewable); err != nil {
			t.Fatal(err)
		}
		reviewMitigated(t, s, tenant, covAsset(tenant).ID, "CVE-2099-3333")
	}
	got, err := s.silencedPairs(ctx, AllScope.only("a1"))
	if want := `["` + covAsset("t1").ID + `\u001fCVE-2099-3333"]`; err != nil || got != want {
		t.Errorf("pairs of a1: %s (%v), want %s", got, err, want)
	}
	if got, err := s.silencedPairs(ctx, AllScope.only("nobody")); err != nil || got != "[]" {
		t.Errorf("host without programs: %s %v", got, err)
	}
}

// No write gets between the check of the reviews and the read of the findings that the check silences.
// Not parallel: it sets a package hook.
func TestReviewCheckAndFindingsShareOneSnapshot(t *testing.T) {
	s, ctx := open(t), context.Background()
	covSave(t, s, covSnap("z1", "t1"))
	id := covAsset("t1").ID
	if err := s.ReplaceAssetFindings(ctx, id, reviewable); err != nil {
		t.Fatal(err)
	}
	reviewMitigated(t, s, "t1", id, "CVE-2099-3333")
	defer func() { afterSilencedRead = func() {} }()
	for name, read := range map[string]func() error{
		"programs": func() error { _, err := s.HostProgramFindingsScoped(ctx, AllScope, "a1"); return err },
		"software": func() error {
			_, err := s.HostSoftwarePageScoped(ctx, AllScope, "a1", HostSoftwareFilter{}, 0, 100)
			return err
		},
		"counts":  func() error { _, err := s.HostSoftwareCountsScoped(ctx, AllScope, "a1", nil); return err },
		"modules": func() error { _, err := s.SoftwareModulesScoped(ctx, AllScope, "a1"); return err },
		"tabs":    func() error { _, err := s.HostTabsScoped(ctx, AllScope, "a1"); return err },
	} {
		ran := false
		var writeErr error
		afterSilencedRead = func() {
			ran = true
			wctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
			defer cancel()
			_, writeErr = s.db.ExecContext(wctx, `UPDATE asset_findings SET feed_hash=feed_hash`)
		}
		if err := read(); err != nil {
			t.Fatal(name, err)
		}
		if !ran || writeErr == nil {
			t.Errorf("%s: hook ran %v, a write got in between: %v", name, ran, writeErr == nil)
		}
	}
}

// Two packages that name one asset give one link, and the next sync does not swap it.
func TestModuleLinkIsStableAcrossSpellings(t *testing.T) {
	s, ctx := open(t), context.Background()
	snap := covSnap("z1", "t1")
	upper := snap.Lang.Packages[0]
	lower := upper
	lower.Name, lower.Path = "github.com/adguardteam/adguardhome", "/opt/other/AdGuardHome"
	snap.Lang.Packages = []inventory.LangPackage{lower, upper}
	covSave(t, s, snap)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var c1, c2 int
	if err := tx.QueryRow(`SELECT total_changes()`).Scan(&c1); err != nil {
		t.Fatal(err)
	}
	if _, err := heldModuleAssetsTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var pkg string
	if err := tx.QueryRow(`SELECT total_changes(), (SELECT pkg FROM module_asset_hosts WHERE host='a1')`).Scan(&c2, &pkg); err != nil {
		t.Fatal(err)
	}
	if c2 != c1 || pkg != upper.Name {
		t.Errorf("second sync changed %d rows, link names %s", c2-c1, pkg)
	}
}

// Two installed versions of an application share neither findings nor coverage.
func TestPHPApplicationsPerVersion(t *testing.T) {
	s := open(t)
	snap := covSnap("z1", "t1")
	app := func(version, dir string) inventory.LangPackage {
		return inventory.LangPackage{Ecosystem: "composer", Name: "acme/shop", Version: version, Path: dir + "/vendor/composer/installed.php", Count: 1}
	}
	snap.Lang.Packages = []inventory.LangPackage{app("2.0.1", "/var/www/a"), app("3.0.0", "/var/www/b")}
	covSave(t, s, snap)
	if _, err := s.db.Exec(`INSERT INTO findings(host,ecosystem,pkg,installed,path,vuln_id,severity,fixed_version,status,title,url,first_seen,last_seen)
VALUES('a1',?1,'acme/shop','2.0.1','','GHSA-1','HIGH','2.0.2','affected','','','','')`, EcoGitHubRepo); err != nil {
		t.Fatal(err)
	}
	covered := CoveredAppKey("acme/shop", "2.0.1")
	if r := softVerRow(t, s, "a1", "acme/shop", "2.0.1", covered); r.Open != 1 || r.Update != "2.0.2" {
		t.Errorf("affected version: %d %q", r.Open, r.Update)
	}
	if r := softVerRow(t, s, "a1", "acme/shop", "3.0.0", covered); r.Open != 0 || r.Coverage() != CoverNotScanned {
		t.Errorf("other version: %d open, %s", r.Open, r.Coverage())
	}
}

// A dependency without a finding is clean only with a scan of the last day.
func TestOldScanIsNotClean(t *testing.T) {
	s := open(t)
	snap := covSnap("z1", "t1")
	snap.Lang.Packages = modLang()[:2]
	covSave(t, s, snap)
	row := func() SoftwareRow { return softVerRow(t, s, "a1", "golang.org/x/net", "") }
	if c := row().Coverage(); c != CoverClean {
		t.Fatalf("fresh scan: %s", c)
	}
	if _, err := s.db.Exec(`UPDATE scan_state SET last_ok_at=?`, time.Now().Add(-MaxItemAge-time.Hour).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if c := row().Coverage(); c != CoverNotScanned {
		t.Errorf("scan of more than a day ago: %s", c)
	}
}

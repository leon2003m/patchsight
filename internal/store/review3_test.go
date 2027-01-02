package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

const covProgram = "github.com/AdguardTeam/AdGuardHome"

func storeRows(t *testing.T, s *Store, q string, args ...any) (n int) {
	t.Helper()
	if err := s.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// pkgSnap is covSnap with one distribution package.
func pkgSnap(zid, tenant string) HostSnapshot {
	h := covSnap(zid, tenant)
	h.Packages = []inventory.Package{{Name: "openssl", Version: "3.0.1-1", Arch: "amd64"}}
	return h
}

// A machine that takes the name of another one never shows the other's scanner findings, also when the language
// findings would be kept because its own list is unknown.
func TestReplacedHostDropsScannerFindings(t *testing.T) {
	s, ctx := open(t), context.Background()
	covSave(t, s, pkgSnap("z1", "t1"))
	if err := s.SaveScan(ctx, "a1", "h", "db", []Finding{
		{Pkg: "openssl", Installed: "3.0.1-1", VulnID: "CVE-2099-0001", Severity: "CRITICAL"},
		{Ecosystem: EcoGolang, Pkg: covProgram, Installed: "v0.107.52", VulnID: "CVE-2099-0002", Severity: "HIGH"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveThirdPartyMatches(ctx, true, []ThirdPartyMatch{{Host: "a1", Name: "openssl", Version: "3.0.1-1", CPEs: []string{"a:openssl:openssl"}}}); err != nil {
		t.Fatal(err)
	}
	if storeRows(t, s, `SELECT COUNT(*) FROM finding_groups WHERE host='a1'`) == 0 {
		t.Fatal("no groups in the fixture")
	}
	next := pkgSnap("z2", "t2")
	next.Lang = nil
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{next}); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"findings", "finding_groups", "third_party_matches", "third_party_suppressed", "scan_state"} {
		if n := storeRows(t, s, `SELECT COUNT(*) FROM `+table+` WHERE host='a1'`); n != 0 {
			t.Errorf("%s: %d rows of the old machine", table, n)
		}
	}
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 1 || hs[0].VulnTotal != 0 || hs[0].Scanned {
		t.Errorf("host list: %+v %v", hs, err)
	}
}

// A scan whose owner is not certain (migration 0206 left it empty) never hands its language findings to the
// current machine, also when this scan keeps the language findings because its own list is unknown.
func TestUnknownOwnerLanguageFindingsDropped(t *testing.T) {
	s, ctx := open(t), context.Background()
	covSave(t, s, pkgSnap("z1", "t1"))
	if err := s.SaveScan(ctx, "a1", "h", "db", []Finding{
		{Ecosystem: EcoGolang, Pkg: covProgram, Installed: "v0.107.52", VulnID: "CVE-2099-0002", Severity: "HIGH"},
	}); err != nil {
		t.Fatal(err)
	}
	if storeRows(t, s, `SELECT COUNT(*) FROM findings WHERE host='a1' AND ecosystem=?`, EcoGolang) != 1 {
		t.Fatal("no language finding in the fixture")
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE scan_state SET zabbix_id='' WHERE host='a1'`); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScanKeepLang(ctx, "a1", "h2", "db", nil); err != nil {
		t.Fatal(err)
	}
	if n := storeRows(t, s, `SELECT COUNT(*) FROM findings WHERE host='a1' AND ecosystem=?`, EcoGolang); n != 0 {
		t.Errorf("%d language findings of an unknown owner kept", n)
	}
	// With a certain owner the language findings stay when the list is unknown.
	if err := s.SaveScan(ctx, "a1", "h3", "db", []Finding{
		{Ecosystem: EcoGolang, Pkg: covProgram, Installed: "v0.107.52", VulnID: "CVE-2099-0002", Severity: "HIGH"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScanKeepLang(ctx, "a1", "h4", "db", nil); err != nil {
		t.Fatal(err)
	}
	if n := storeRows(t, s, `SELECT COUNT(*) FROM findings WHERE host='a1' AND ecosystem=?`, EcoGolang); n != 1 {
		t.Errorf("own language findings: %d, want 1", n)
	}
}

// A host confirmation counts only while the host is in the tenant of the confirmation.
func TestConfirmationStaysWithItsTenant(t *testing.T) {
	s, ctx := confEnv(t), context.Background()
	c, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", confIn("a1", "/opt/x/bin/x", false))
	if err != nil {
		t.Fatal(err)
	}
	a := AssetRow{ID: c.AssetID(), CPEVendor: c.CPEVendor, CPEProduct: c.CPEProduct, Version: c.Version}
	if err := s.SaveMatchedAssetFindings(ctx, a, covFinding); err != nil {
		t.Fatal(err)
	}
	if fs, err := s.HostProgramFindingsScoped(ctx, TenantScope("a"), "a1"); err != nil || len(fs) != 1 {
		t.Fatalf("own tenant: %+v %v", fs, err)
	}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a1", ZabbixID: "1", TenantID: "b",
		Files: &inventory.Result[string]{Items: []string{"/opt/x/bin/x"}}, Procs: &inventory.Result[string]{}}}); err != nil {
		t.Fatal(err)
	}
	if fs, err := s.HostProgramFindingsScoped(ctx, TenantScope("b"), "a1"); err != nil || len(fs) != 0 {
		t.Errorf("another tenant's confirmation: %+v %v", fs, err)
	}
	p, err := s.HostSoftwarePageScoped(ctx, AllScope, "a1", HostSoftwareFilter{}, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range p.Rows {
		if r.Path == "/opt/x/bin/x" && (r.Scanned || r.Open != 0 || r.Version != "") {
			t.Errorf("software row shows another tenant's confirmation: %+v", r)
		}
	}
}

// A purge confirmed for one history never deletes another history that took the name.
func TestPurgeRefusesAnotherHistory(t *testing.T) {
	s, ctx := open(t), context.Background()
	s.SetHistory(HistoryOptions{Enabled: true})
	snap := func(hs ...HostSnapshot) {
		t.Helper()
		if err := s.ReplaceSnapshot(ctx, hs); err != nil {
			t.Fatal(err)
		}
	}
	snap(HostSnapshot{Name: "web", ZabbixID: "1", TenantID: "a"})
	snap()
	old, err := s.HostPurgeTarget(ctx, AllScope, "web")
	if err != nil {
		t.Fatal(err)
	}
	snap(HostSnapshot{Name: "web", ZabbixID: "2", TenantID: "a"})
	snap()
	if _, err := s.PurgeHost(ctx, AllScope, "admin", old); !errors.Is(err, ErrHostChanged) {
		t.Fatalf("stale target: %v", err)
	}
	if n := storeRows(t, s, `SELECT COUNT(*) FROM hist_hosts`); n != 2 {
		t.Errorf("histories left: %d", n)
	}
}

// A scan is stored only for the host and inventory it read, and an older one does not cover a newer inventory.
func TestScanBoundToHostAndInventory(t *testing.T) {
	for name, change := range map[string]func(*HostSnapshot){
		"inventory": func(h *HostSnapshot) { h.Packages[0].Version = "3.0.2-1" },
		"host":      func(h *HostSnapshot) { h.ZabbixID = "z9" },
		"language":  func(h *HostSnapshot) { h.Lang.Packages[0].Version = "v0.107.53" },
	} {
		s, ctx := open(t), context.Background()
		covSave(t, s, pkgSnap("z1", "t1"))
		base, err := s.ScanBaseOf(ctx, "a1")
		if err != nil {
			t.Fatal(err)
		}
		if h := covStatus(t, s); slices.Contains(h.ScanLimits, LimitScanOutdated) {
			t.Fatalf("%s: current scan is outdated: %v", name, h.ScanLimits)
		}
		next := pkgSnap("z1", "t1")
		change(&next)
		if err := s.ReplaceSnapshot(ctx, []HostSnapshot{next}); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveScanAt(ctx, base, "a1", "h", "db", nil, true, nil); !errors.Is(err, ErrScanOutdated) {
			t.Errorf("%s: scan of the old inventory stored: %v", name, err)
		}
		h := covStatus(t, s)
		outdated := slices.Contains(h.ScanLimits, LimitScanOutdated) && h.CoverageState == StateUnknown
		if name == "host" { // the scan of the other machine is gone
			outdated = h.ScanState == ScanNever
		}
		if !outdated {
			t.Errorf("%s: %s %s %v", name, h.ScanState, h.CoverageState, h.ScanLimits)
		}
	}
}

// softRow is the software page row of name on a1.
func softRow(t *testing.T, s *Store, name string) SoftwareRow {
	t.Helper()
	p, err := s.HostSoftwarePageScoped(context.Background(), AllScope, "a1", HostSoftwareFilter{}, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range p.Rows {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("no row %s: %+v", name, p.Rows)
	return SoftwareRow{}
}

// A language list older than a day covers nothing on any surface; its findings stay.
func TestOldLangListIsUnknownEverywhere(t *testing.T) {
	s, ctx := open(t), context.Background()
	snap := pkgSnap("z1", "t1")
	snap.Lang.GeneratedAt = time.Now().Add(-30 * time.Hour)
	covSave(t, s, snap)
	setFeedOK(t, s, covKey)
	if err := s.SaveMatchedAssetFindings(ctx, covAsset("t1"), nil); err != nil {
		t.Fatal(err)
	}
	h := covStatus(t, s)
	if !slices.Contains(h.ScanLimits, LimitLangOutdated) || h.CoverageState != StateUnknown || h.Programs != nil {
		t.Errorf("status: %v %s %+v", h.ScanLimits, h.CoverageState, h.Programs)
	}
	hs, err := s.ListHosts(ctx)
	if err != nil || len(hs) != 1 || !slices.Contains(hs[0].ScanLimits, LimitLangOutdated) || !hs[0].MatchesState(StateFilterNotFull) {
		t.Errorf("fleet: %+v %v", hs, err)
	}
	if r := softRow(t, s, covProgram); r.Coverage() != CoverNotScanned {
		t.Errorf("software row: %s", r.Coverage())
	}
	ms, err := s.SoftwareModulesScoped(ctx, AllScope, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if m := moduleBy(t, ms, advPath); m.Coverage != ModNotCovered {
		t.Errorf("module: %+v", m)
	}
	if err := s.SaveMatchedAssetFindings(ctx, covAsset("t1"), covFinding); err != nil {
		t.Fatal(err)
	}
	if r := softRow(t, s, covProgram); r.Coverage() != CoverFindings {
		t.Errorf("last findings hidden: %s", r.Coverage())
	}
}

// The software page calls no package clean that the scan could not judge.
func TestSoftwareRowsHonourScanLimits(t *testing.T) {
	ctx := context.Background()
	scan := func(t *testing.T, s *Store, limits ...string) {
		t.Helper()
		if err := s.SaveScanLimits(ctx, "a1", "h", "db", nil, true, limits); err != nil {
			t.Fatal(err)
		}
	}
	s := open(t)
	covSave(t, s, pkgSnap("z1", "t1"))
	if c := softRow(t, s, "openssl").Coverage(); c != CoverClean {
		t.Fatalf("baseline: %s", c)
	}
	for _, l := range []string{LimitOSEOL, LimitOSUnknown, LimitFindingsRejected} {
		scan(t, s, l)
		if c := softRow(t, s, "openssl").Coverage(); c != CoverNotScanned {
			t.Errorf("%s: %s", l, c)
		}
	}
	for name, change := range map[string]func(*HostSnapshot){
		"no origin inventory": func(h *HostSnapshot) { h.Origin = nil },
		"rejected rows":       func(h *HostSnapshot) { h.Rejected = 1 },
		"cut package list":    func(h *HostSnapshot) { h.Truncated = []string{keyPackages} },
	} {
		s := open(t)
		snap := pkgSnap("z1", "t1")
		change(&snap)
		covSave(t, s, snap)
		if c := softRow(t, s, "openssl").Coverage(); c != CoverNotScanned {
			t.Errorf("%s: %s", name, c)
		}
	}
	s = open(t)
	snap := pkgSnap("z1", "t1")
	snap.Lang.Packages = []inventory.LangPackage{{Ecosystem: EcoGolang, Name: "unparsed-lockfile", Version: "unknown", Path: "/srv/app/go.mod", Count: 1}}
	covSave(t, s, snap)
	if c := softRow(t, s, "unparsed-lockfile").Coverage(); c != CoverNotScanned {
		t.Errorf("unparsed lockfile: %s", c)
	}
}

// NVD data of the epoch or a pending recompute covers no confirmation.
func TestConfirmationNeedsRefreshedAndMatchedData(t *testing.T) {
	s, ctx := confEnv(t), context.Background()
	c, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", confIn("a2", "/opt/x/bin/x", false))
	if err != nil {
		t.Fatal(err)
	}
	a := AssetRow{ID: c.AssetID(), CPEVendor: c.CPEVendor, CPEProduct: c.CPEProduct, Version: c.Version}
	check := func(when string, covered bool) {
		t.Helper()
		got, ok, err := s.GetUnmanagedConfirmationScoped(ctx, AllScope, c.ID)
		if err != nil || !ok || got.Checked != covered {
			t.Errorf("%s: checked %v %v", when, got.Checked, err)
		}
		hs, err := s.ListHosts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hs {
			if want := map[bool]int{true: 0, false: 1}[covered]; h.Name == "a2" && h.UnmanagedFiles != want {
				t.Errorf("%s: %d uncovered files", when, h.UnmanagedFiles)
			}
		}
	}
	key := "a:acme:x"
	if _, err := s.db.Exec(`INSERT INTO feed_state(name,last_try,last_ok,ok,error) VALUES(?1,'','1970-01-01T00:00:00Z',1,'')`, FeedPrefixNVD+key); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveMatchedAssetFindings(ctx, a, nil); err != nil {
		t.Fatal(err)
	}
	check("epoch data", false)
	if err := s.SaveNVD(ctx, key, nil, true); err != nil {
		t.Fatal(err)
	}
	check("recompute pending", false)
	if err := s.SaveMatchedAssetFindings(ctx, a, nil); err != nil {
		t.Fatal(err)
	}
	check("matched", true)
}

// A link held from before the upgrade names no package and is not counted on top of the scan.
func TestLegacyHeldLinkNotCountedTwice(t *testing.T) {
	s, ctx := open(t), context.Background()
	covSave(t, s, covSnap("z1", "t1"))
	if err := s.ReplaceAssetFindings(ctx, covAsset("t1").ID, covFinding); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "a1", "h", "db", []Finding{{Ecosystem: EcoGolang, Pkg: covProgram, Installed: "v0.107.52", VulnID: "CVE-2099-3333", Severity: "HIGH"}}); err != nil {
		t.Fatal(err)
	}
	next := covSnap("z1", "t1")
	next.Lang = nil
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{next}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE module_asset_hosts SET ecosystem='', pkg='', installed=''`); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ProgramCVEsScoped(ctx, AllScope, "a1"); err != nil || n != 0 {
		t.Errorf("counted twice: %d %v", n, err)
	}
}

// Doctor gets every parked id, also one whose name another host has now.
func TestDoctorSeesHiddenParks(t *testing.T) {
	s, ctx := open(t), context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "web", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.ParkHost(ctx, AllScope, "admin", "web", "off"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "web", ZabbixID: "2"}}); err != nil {
		t.Fatal(err)
	}
	f, err := s.DoctorFacts(ctx)
	if err != nil || !f.ParkedIDs["1"] {
		t.Errorf("parked ids: %v %v", f.ParkedIDs, err)
	}
}

// pw-74f: the OS findings of the previous machine and everything derived from them (groups, counts, status,
// funnel units, package counts, overview) are gone when a new Zabbix host takes the name, also across tenants,
// and the host counts as not scanned until its own scan.
func TestReplacedHostDropsOSFindingRollups(t *testing.T) {
	for _, tenant := range []string{"t1", "t2"} {
		s, ctx := open(t), context.Background()
		covSave(t, s, pkgSnap("z1", "t1"))
		if err := s.SaveScan(ctx, "a1", "h", "db", []Finding{
			{Pkg: "openssl", Installed: "3.0.1-1", VulnID: "CVE-2099-0001", Severity: "CRITICAL"},
		}); err != nil {
			t.Fatal(err)
		}
		if storeRows(t, s, `SELECT COUNT(*) FROM findings WHERE host='a1' AND ecosystem='os'`) != 1 {
			t.Fatal("no OS finding in the fixture")
		}
		next := pkgSnap("z2", tenant)
		if err := s.ReplaceSnapshot(ctx, []HostSnapshot{next}); err != nil {
			t.Fatal(err)
		}
		for _, table := range []string{"findings", "finding_groups", "finding_group_counts", "finding_group_status", "funnel_units", "scan_state"} {
			if n := storeRows(t, s, `SELECT COUNT(*) FROM `+table+` WHERE host='a1'`); n != 0 {
				t.Errorf("%s/%s: %d rows of the old machine", tenant, table, n)
			}
		}
		if n := storeRows(t, s, `SELECT COALESCE(SUM(vuln),0) FROM host_pkg_stats WHERE host='a1'`); n != 0 {
			t.Errorf("%s: host_pkg_stats still counts %d vulnerable packages", tenant, n)
		}
		if h := covStatus(t, s); h.ScanState != ScanNever {
			t.Errorf("%s: scan state %s, want never scanned", tenant, h.ScanState)
		}
		o, err := s.OverviewScoped(ctx, TenantScope(tenant))
		if err != nil || o.PackagesVulnerable != 0 {
			t.Errorf("%s: overview %+v %v", tenant, o, err)
		}
	}
}

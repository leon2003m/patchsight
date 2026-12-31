package store

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

// covSnap is a host with the AdGuardHome program and a complete, current program inventory.
func covSnap(zid, tenant string) HostSnapshot {
	h := modSnap("a1", tenant, modLang()[:1], nil, nil)
	h.ZabbixID = zid
	now := time.Now()
	h.ItemClocks = map[string]time.Time{"patchsight.lang": now, "patchsight.unmanaged.files": now, "patchsight.unmanaged.procs": now}
	return h
}

const covKey = "a:adguard:adguardhome"

func covAsset(tenant string) AssetRow {
	return AssetRow{ID: ModuleAssetID(tenant, "adguard", "adguardhome", "0.107.52"), CPEVendor: "adguard", CPEProduct: "adguardhome", Version: "0.107.52"}
}

// covSave stores the snapshot, its mirror assets and a successful empty scan.
func covSave(t *testing.T, s *Store, snap HostSnapshot) {
	t.Helper()
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncModuleAssets(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "a1", "h", "db", nil); err != nil {
		t.Fatal(err)
	}
}

func covStatus(t *testing.T, s *Store) HostStatus {
	t.Helper()
	hs, err := s.HostStatus(context.Background())
	if err != nil || len(hs) != 1 {
		t.Fatal(hs, err)
	}
	return hs[0]
}

var covFinding = []AssetFinding{{VulnID: "CVE-2099-3333", Source: "nvd", State: AssetAffected, Severity: "HIGH"}}

// A machine that takes the name of another one, with an unknown lang list, does not get its programs or its scan.
func TestReplacedHostInheritsNoProgramsOrScan(t *testing.T) {
	for _, tenant := range []string{"t1", "t2"} {
		s, ctx := open(t), context.Background()
		covSave(t, s, covSnap("z1", "t1"))
		if err := s.ReplaceAssetFindings(ctx, covAsset("t1").ID, covFinding); err != nil {
			t.Fatal(err)
		}
		next := covSnap("z2", tenant)
		next.Lang = nil
		if err := s.ReplaceSnapshot(ctx, []HostSnapshot{next}); err != nil {
			t.Fatal(err)
		}
		if fs, err := s.HostProgramFindingsScoped(ctx, TenantScope(tenant), "a1"); err != nil || len(fs) != 0 {
			t.Errorf("%s: inherited %+v %v", tenant, fs, err)
		}
		if h := covStatus(t, s); h.ScanState != ScanNever || h.Programs != nil {
			t.Errorf("%s: inherited scan: %s %+v", tenant, h.ScanState, h.Programs)
		}
	}
}

// A link that is still stored for an asset of another tenant is never read.
func TestHeldModuleLinkChecksTenant(t *testing.T) {
	s, ctx := open(t), context.Background()
	covSave(t, s, covSnap("z1", "t1"))
	if err := s.ReplaceAssetFindings(ctx, covAsset("t1").ID, covFinding); err != nil {
		t.Fatal(err)
	}
	next := covSnap("z1", "t2")
	next.Lang = nil
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{next}); err != nil {
		t.Fatal(err)
	}
	if fs, err := s.HostProgramFindingsScoped(ctx, TenantScope("t2"), "a1"); err != nil || len(fs) != 0 {
		t.Errorf("foreign asset: %+v %v", fs, err)
	}
	if got, err := s.CVEProgramMatchesScoped(ctx, TenantScope("t1"), "CVE-2099-3333"); err != nil || len(got) != 0 {
		t.Errorf("host of another tenant listed: %+v %v", got, err)
	}
}

// A CVE that the retained language findings report is not counted again while the lang list is unknown.
func TestHeldModuleLinkDeduplicates(t *testing.T) {
	s, ctx := open(t), context.Background()
	covSave(t, s, covSnap("z1", "t1"))
	if err := s.ReplaceAssetFindings(ctx, covAsset("t1").ID, covFinding); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "a1", "h", "db", []Finding{{Ecosystem: EcoGolang, Pkg: "github.com/AdguardTeam/AdGuardHome", Installed: "v0.107.52", VulnID: "CVE-2099-3333", Severity: "HIGH"}}); err != nil {
		t.Fatal(err)
	}
	next := covSnap("z1", "t1")
	next.Lang = nil
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{next}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ProgramCVEsScoped(ctx, AllScope, "a1"); err != nil || n != 0 {
		t.Errorf("counted twice: %d %v", n, err)
	}
}

// Status, host list and fleet filter agree while a match is pending.
func TestPendingMatchIsNotCovered(t *testing.T) {
	s, ctx := open(t), context.Background()
	covSave(t, s, covSnap("z1", "t1"))
	setFeedOK(t, s, covKey)
	counts := func() (int, int) {
		t.Helper()
		hs, err := s.ListHosts(ctx)
		if err != nil || len(hs) != 1 {
			t.Fatal(hs, err)
		}
		return covStatus(t, s).NotCovered(), hs[0].NotCovered()
	}
	st, list := counts()
	if err := s.SaveMatchedAssetFindings(ctx, covAsset("t1"), nil); err != nil {
		t.Fatal(err)
	}
	doneSt, doneList := counts()
	if st != doneSt+1 || list != doneList+1 {
		t.Errorf("pending: status %d list %d, matched: %d %d", st, list, doneSt, doneList)
	}
}

// A program zero needs a scan and a lang list of the last day or so.
func TestProgramZeroRequiresCurrentScanAndList(t *testing.T) {
	s, ctx := open(t), context.Background()
	snap := covSnap("z1", "t1")
	covSave(t, s, snap)
	setFeedOK(t, s, covKey)
	if err := s.SaveMatchedAssetFindings(ctx, covAsset("t1"), nil); err != nil {
		t.Fatal(err)
	}
	if h := covStatus(t, s); h.Programs == nil {
		t.Fatal("no program zero for complete data")
	}
	if _, err := s.db.Exec(`UPDATE scan_state SET last_ok_at=?`, time.Now().Add(-MaxItemAge-time.Hour).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if h := covStatus(t, s); h.Programs != nil {
		t.Errorf("old scan: %+v", h.Programs)
	}
	snap.Lang.GeneratedAt = time.Now().Add(-48 * time.Hour)
	covSave(t, s, snap)
	if h := covStatus(t, s); h.Programs != nil {
		t.Errorf("48 h old lang list: %+v", h.Programs)
	}
}

// The software list of a host does not call a program clean that has findings or was not matched.
func TestHostSoftwareProgramCoverage(t *testing.T) {
	s, ctx := open(t), context.Background()
	covSave(t, s, covSnap("z1", "t1"))
	setFeedOK(t, s, covKey)
	row := func() SoftwareRow {
		t.Helper()
		p, err := s.HostSoftwarePageScoped(ctx, AllScope, "a1", HostSoftwareFilter{}, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range p.Rows {
			if r.Name == "github.com/AdguardTeam/AdGuardHome" {
				return r
			}
		}
		t.Fatalf("no program row: %+v", p.Rows)
		return SoftwareRow{}
	}
	if c := row().Coverage(); c != CoverNotScanned {
		t.Errorf("not matched: %s", c)
	}
	ms, err := s.SoftwareModulesScoped(ctx, AllScope, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if m := moduleBy(t, ms, advPath); m.Coverage != ModNotCovered {
		t.Errorf("module not matched: %+v", m)
	}
	if err := s.SaveMatchedAssetFindings(ctx, covAsset("t1"), nil); err != nil {
		t.Fatal(err)
	}
	if c := row().Coverage(); c != CoverClean {
		t.Errorf("matched: %s", c)
	}
	if err := s.SaveMatchedAssetFindings(ctx, covAsset("t1"), covFinding); err != nil {
		t.Fatal(err)
	}
	if r := row(); r.Coverage() != CoverFindings || r.Open != 1 {
		t.Errorf("with a finding: %s %d", r.Coverage(), r.Open)
	}
}

// An edit of a confirmation drops the findings of the old product, and a match that ran on it is not stored.
func TestEditedConfirmationDropsOldFindings(t *testing.T) {
	s, ctx := confEnv(t), context.Background()
	in := confIn("a1", "/opt/x/bin/x", false)
	c, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", in)
	if err != nil {
		t.Fatal(err)
	}
	old := AssetRow{ID: c.AssetID(), CPEVendor: c.CPEVendor, CPEProduct: c.CPEProduct, Version: c.Version}
	if err := s.SaveMatchedAssetFindings(ctx, old, covFinding); err != nil {
		t.Fatal(err)
	}
	in.Version = "2.0"
	if _, err := s.ConfirmUnmanagedScoped(ctx, AllScope, "al", in); err != nil {
		t.Fatal(err)
	}
	count := func() (n int) {
		t.Helper()
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM asset_findings WHERE asset_id=?`, c.AssetID()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 0 {
		t.Errorf("old findings kept: %d", n)
	}
	if err := s.SaveMatchedAssetFindings(ctx, old, covFinding); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Errorf("stale match stored: %d", n)
	}
}

type countingQuerier struct {
	querier
	n int
}

func (c *countingQuerier) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	c.n++
	return c.querier.QueryContext(ctx, q, args...)
}

func (c *countingQuerier) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	c.n++
	return c.querier.QueryRowContext(ctx, q, args...)
}

// The number of queries of the program findings does not grow with the number of reviews.
func TestProgramFindingsQueryCount(t *testing.T) {
	s, ctx := open(t), context.Background()
	covSave(t, s, covSnap("z1", "t1"))
	id := covAsset("t1").ID
	var fs []AssetFinding
	for _, cve := range []string{"CVE-2099-1001", "CVE-2099-1002", "CVE-2099-1003", "CVE-2099-1004", "CVE-2099-1005"} {
		fs = append(fs, AssetFinding{VulnID: cve, Source: "nvd", State: AssetAffected, Severity: "HIGH", FeedHash: "h"})
	}
	if err := s.ReplaceAssetFindings(ctx, id, fs); err != nil {
		t.Fatal(err)
	}
	queries := func(wantFindings int) int {
		t.Helper()
		c := &countingQuerier{querier: s.db}
		s.txq = c
		defer func() { s.txq = nil }()
		got, err := s.HostProgramFindingsScoped(ctx, AllScope, "a1")
		if err != nil || len(got) != wantFindings {
			t.Fatal(got, err)
		}
		return c.n
	}
	before := queries(5)
	for _, f := range fs[:4] {
		if _, err := s.AssetReviewScoped(ctx, TenantScope("t1"), "admin", AssetReviewInput{AssetID: id, VulnID: f.VulnID, Verdict: ReviewMitigated, Note: "n"}); err != nil {
			t.Fatal(err)
		}
	}
	if after := queries(1); after != before {
		t.Errorf("queries %d with 4 reviews, %d without", after, before)
	}
}

// A parked-only refresh must not drop the hosts without PatchSight items.
func TestHasActiveHostsSeesUninventoried(t *testing.T) {
	s, ctx := open(t), context.Background()
	if err := s.ReplaceUninventoried(ctx, []UninvHost{{Name: "b", ZabbixID: "2"}}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.HasActiveHosts(ctx); err != nil || !ok {
		t.Errorf("uninventoried host not seen: %v %v", ok, err)
	}
}

// matchAll runs the step of the feed loop after a fetch: the module assets, then an empty match of every asset.
func matchAll(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	if err := s.SyncModuleAssets(ctx); err != nil {
		t.Fatal(err)
	}
	as, err := s.ListAssetsScoped(ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range as {
		if err := s.SaveMatchedAssetFindings(ctx, a, nil); err != nil {
			t.Fatal(err)
		}
	}
}

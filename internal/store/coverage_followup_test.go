package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

func nvdCPECount(t *testing.T, s *Store, vuln string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM findings WHERE ecosystem=? AND vuln_id=?`, EcoNVDCPE, vuln).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A scan that starts to report a CVE the matcher already stored for the same package makes the NVD finding redundant:
// it must not count twice until the next match. An NVD finding with a fix stays when the scan has none (the matcher's rule).
func TestScanDropsNewlyDuplicatedThirdPartyFinding(t *testing.T) {
	ctx := context.Background()
	e := newPropEnv(t)
	m := ThirdPartyMatch{Host: "a", Name: "docker-ce", Version: "1", Upstream: "1", CPEs: []string{"a:docker:docker"}}
	if err := e.s.SaveThirdPartyMatches(ctx, true, []ThirdPartyMatch{m}); err != nil {
		t.Fatal(err)
	}
	nvd := func(id, fixed string) Finding {
		return Finding{Host: "a", Ecosystem: EcoNVDCPE, Pkg: "docker-ce", Installed: "1", VulnID: id, Severity: "HIGH", Status: "affected", FixedVersion: fixed}
	}
	if err := e.s.SaveThirdPartyFindings(ctx, []Finding{nvd("CVE-1", ""), nvd("CVE-2", "2")}); err != nil {
		t.Fatal(err)
	}
	scan := func(id string) Finding {
		return Finding{Pkg: "docker-ce", Installed: "1", VulnID: id, Severity: "HIGH", Status: "affected"}
	}
	e.scan(t, "a", scan("CVE-1"), scan("CVE-2"))
	if n := nvdCPECount(t, e.s, "CVE-1"); n != 0 {
		t.Errorf("CVE-1 counted by the scan and by NVD: %d nvd-cpe rows", n)
	}
	if n := nvdCPECount(t, e.s, "CVE-2"); n != 1 {
		t.Errorf("CVE-2 has a fix only in NVD and must stay: %d rows", n)
	}
}

// A valid review that silences the only CVE of a program leaves the package without findings, like the program
// finding list.
func TestSoftwareRowsFollowReviews(t *testing.T) {
	s, ctx := open(t), context.Background()
	covSave(t, s, covSnap("z1", "t1"))
	id := covAsset("t1").ID
	if err := s.ReplaceAssetFindings(ctx, id, reviewable); err != nil {
		t.Fatal(err)
	}
	open1 := func() int {
		t.Helper()
		return softVerRow(t, s, "a1", "github.com/AdguardTeam/AdGuardHome", "").Open
	}
	if got := open1(); got != 1 {
		t.Fatalf("before the review: %d open", got)
	}
	reviewMitigated(t, s, "t1", id, "CVE-2099-3333")
	if got := open1(); got != 0 {
		t.Errorf("after a valid review the package still has %d findings", got)
	}
	if fs, err := s.HostProgramFindingsScoped(ctx, AllScope, "a1"); err != nil || len(fs) != 0 {
		t.Errorf("program findings: %+v %v", fs, err)
	}
}

// Two installed versions of one dependency do not share their findings.
func TestSoftwareRowsPerDependencyVersion(t *testing.T) {
	s, ctx := open(t), context.Background()
	snap := covSnap("z1", "t1")
	old := modLang()[1]
	newer := old
	newer.Version, newer.Path = "v0.31.0", "/opt/other/bin"
	snap.Lang.Packages = []inventory.LangPackage{old, newer}
	covSave(t, s, snap)
	if err := s.SaveScan(ctx, "a1", "h", "db", []Finding{{Ecosystem: EcoGolang, Pkg: old.Name, Installed: old.Version, VulnID: "CVE-2099-7", Severity: "HIGH"}}); err != nil {
		t.Fatal(err)
	}
	if r := softVerRow(t, s, "a1", old.Name, old.Version); r.Open != 1 {
		t.Errorf("affected version: %d open", r.Open)
	}
	if r := softVerRow(t, s, "a1", old.Name, newer.Version); r.Open != 0 {
		t.Errorf("other version: %d open", r.Open)
	}
}

// The program counts are the severity counts of the finding list.
func TestProgramCountsEqualFindingList(t *testing.T) {
	s, ctx := open(t), context.Background()
	covSave(t, s, covSnap("z1", "t1"))
	id := covAsset("t1").ID
	fs := []AssetFinding{
		{VulnID: "CVE-2099-1", Source: "nvd", State: AssetAffected, Severity: "HIGH", FeedHash: "h"},
		{VulnID: "CVE-2099-1", Source: "other", State: AssetAssess, Severity: "CRITICAL", FeedHash: "h"},
		{VulnID: "CVE-2099-2", Source: "nvd", State: AssetAffected, Severity: "weird", FeedHash: "h"},
	}
	if err := s.ReplaceAssetFindings(ctx, id, fs); err != nil {
		t.Fatal(err)
	}
	list, err := s.HostProgramFindingsScoped(ctx, AllScope, "a1")
	if err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	var want Severities
	for _, f := range list {
		want.Add(f.Severity, 1)
	}
	got, err := s.programCounts(ctx, AllScope)
	if err != nil || got["a1"] != want || want.Critical != 1 || want.Unknown != 1 {
		t.Errorf("counts %+v, list gives %+v (%v)", got, want, err)
	}
}

// SyncModuleAssets writes a held link once: a second run changes no row.
func TestSyncModuleAssetsWritesNoUnchangedLinks(t *testing.T) {
	s, ctx := open(t), context.Background()
	covSave(t, s, covSnap("z1", "t1"))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := heldModuleAssetsTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var c1, c2 int
	if err := tx.QueryRow(`SELECT total_changes()`).Scan(&c1); err != nil {
		t.Fatal(err)
	}
	if _, err := heldModuleAssetsTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(`SELECT total_changes()`).Scan(&c2); err != nil {
		t.Fatal(err)
	}
	if c2 != c1 {
		t.Errorf("second run changed %d rows", c2-c1)
	}
}

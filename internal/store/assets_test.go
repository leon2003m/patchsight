package store

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
)

func assetNames(t *testing.T, s *Store, sc Scope) []string {
	t.Helper()
	rows, err := s.ListAssetsScoped(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.ID+"="+r.Name+"/"+r.Version)
	}
	return out
}

func TestAssetsMirrorOnRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	row := func(id, tenant, name, version string) AssetRow {
		return AssetRow{ID: id, TenantID: tenant, Kind: "manual", Name: name, CPEVendor: "v", CPEProduct: "p",
			Version: version, VersionSource: "config", Owner: "o", ReviewDays: 90}
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SyncAssets(ctx, []AssetRow{row("a", "t1", "A", "1"), row("b", "t2", "B", "1")}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	// restart: a changed, b removed, c new
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.SyncAssets(ctx, []AssetRow{row("a", "t1", "A2", "2"), row("c", "t1", "C", "")}); err != nil {
		t.Fatal(err)
	}
	got := assetNames(t, s, AllScope)
	if len(got) != 2 || got[0] != "a=A2/2" || got[1] != "c=C/" {
		t.Fatalf("after restart: %v", got)
	}
	// an empty file removes every asset
	if err := s.SyncAssets(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if got := assetNames(t, s, AllScope); len(got) != 0 {
		t.Fatalf("empty sync: %v", got)
	}
}

func TestListAssetsScoped(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	mk := func(id, tenant string) AssetRow {
		return AssetRow{ID: id, TenantID: tenant, Kind: "saas", Name: id, CPEVendor: "v", CPEProduct: "p", VersionSource: "none", Owner: "o", ReviewDays: 90}
	}
	if err := s.SyncAssets(ctx, []AssetRow{mk("a1", "t1"), mk("b1", "t2"), mk("d1", "default")}); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		sc   Scope
		want int
	}{
		"all":          {AllScope, 3},
		"one tenant":   {TenantScope("t1"), 1},
		"two tenants":  {TenantScope("t1", "t2"), 2},
		"unknown":      {TenantScope("zzz"), 0},
		"empty scope":  {Scope{}, 0},
		"empty tenant": {TenantScope(), 0},
	} {
		if got := assetNames(t, s, tc.sc); len(got) != tc.want {
			t.Errorf("%s: %v, want %d", name, got, tc.want)
		}
	}
}

func TestAssetFindingsLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "f.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	row := func(id, tenant string) AssetRow {
		return AssetRow{ID: id, TenantID: tenant, Kind: "manual", Name: id, CPEPart: "a", CPEVendor: "v", CPEProduct: "p", VersionSource: "none", Owner: "o", ReviewDays: 90}
	}
	if err := s.SyncAssets(ctx, []AssetRow{row("a", "t1"), row("b", "t2")}); err != nil {
		t.Fatal(err)
	}
	f := func(asset, cve, state string) AssetFinding {
		return AssetFinding{AssetID: asset, VulnID: cve, Source: "nvd", State: state, Severity: "HIGH", Reason: "r"}
	}
	if err := s.ReplaceAssetFindings(ctx, "a", []AssetFinding{f("a", "CVE-2026-0002", AssetInfo), f("a", "CVE-2026-0001", AssetAffected)}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceAssetFindings(ctx, "b", []AssetFinding{f("b", "CVE-2026-0003", AssetAssess)}); err != nil {
		t.Fatal(err)
	}
	all, _ := s.ListAssetFindingsScoped(ctx, AllScope)
	if len(all) != 3 || all[0].VulnID != "CVE-2026-0001" || all[1].State != AssetInfo {
		t.Fatalf("order/all: %+v", all)
	}
	first := all[0].FirstSeen
	// scope: tenant t1 sees only its own findings; no tenant sees none
	if got, _ := s.ListAssetFindingsScoped(ctx, TenantScope("t1")); len(got) != 2 || got[0].AssetID != "a" {
		t.Errorf("t1: %+v", got)
	}
	if got, _ := s.ListAssetFindingsScoped(ctx, TenantScope()); len(got) != 0 {
		t.Errorf("empty scope: %+v", got)
	}
	// a changed state keeps first_seen, a vanished CVE is removed
	if err := s.ReplaceAssetFindings(ctx, "a", []AssetFinding{f("a", "CVE-2026-0001", AssetAssess)}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.ListAssetFindingsScoped(ctx, TenantScope("t1"))
	if len(got) != 1 || got[0].State != AssetAssess || got[0].FirstSeen != first {
		t.Errorf("after change: %+v (first %s)", got, first)
	}
	// removing the asset from the file removes its findings
	if err := s.SyncAssets(ctx, []AssetRow{row("b", "t2")}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListAssetFindingsScoped(ctx, AllScope); len(got) != 1 || got[0].AssetID != "b" {
		t.Errorf("after asset removal: %+v", got)
	}
	// findings of an unknown asset are refused
	if err := s.ReplaceAssetFindings(ctx, "nope", []AssetFinding{f("nope", "CVE-2026-0009", AssetInfo)}); err == nil {
		t.Error("finding for an unknown asset accepted")
	}
}

func TestParseList(t *testing.T) {
	t.Parallel()
	if l, err := parseList(""); err != nil || l != nil {
		t.Errorf("empty: %v %v", l, err)
	}
	if l, err := parseList(`["a","b"]`); err != nil || len(l) != 2 {
		t.Errorf("valid: %v %v", l, err)
	}
	if _, err := parseList(`["a"`); err == nil {
		t.Error("corrupt JSON gave no error")
	}
}

// A corrupt stored list must not make the asset look checked: the asset stays
// in the listing with StoredListProblem set, and the asset id is logged once.
func TestListAssetsCorruptListIsMarkedAndLogged(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	row := AssetRow{ID: "corrupt-asset-1", TenantID: "default", Kind: "saas", Name: "x", CPEVendor: "v", CPEProduct: "p",
		VersionSource: "none", Owner: "o", ReviewDays: 90, CSAF: []string{"prov"}}
	if err := s.SyncAssets(ctx, []AssetRow{row}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE assets SET csaf='{not json', csaf_products='[]' WHERE id='corrupt-asset-1'`); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	old := assetListLog
	assetListLog = func() *slog.Logger { return slog.New(slog.NewTextHandler(&buf, nil)) }
	defer func() { assetListLog = old }()

	for i := 0; i < 2; i++ {
		rows, err := s.ListAssetsScoped(ctx, AllScope)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].ID != "corrupt-asset-1" {
			t.Fatalf("asset dropped from the listing: %+v", rows)
		}
		if got := rows[0].StoredListProblem; !strings.Contains(got, "csaf") || strings.Contains(got, "csaf_products") {
			t.Errorf("StoredListProblem = %q", got)
		}
	}
	if n := strings.Count(buf.String(), "level=WARN"); n != 1 {
		t.Errorf("want one warning, got %d:\n%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), "asset=corrupt-asset-1") {
		t.Errorf("log lacks the asset id:\n%s", buf.String())
	}
}

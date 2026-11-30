package assetfeed

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// TestTenantOnlySeesItsOwnAssetsAndFindings: assets, findings, the Zabbix item
// problem, the CSAF provider names and the feed states of one tenant never
// reach a reader scoped to another tenant.
func TestTenantOnlySeesItsOwnAssetsAndFindings(t *testing.T) {
	ctx := context.Background()
	a := csafAsset("alpha-fw", "2.5.0")
	a.TenantID = "a"
	b := csafAsset("bravo-fw", "2.5.0")
	b.TenantID = "b"
	b.CPEVendor, b.CPEProduct = "bravovendor", "bravoproduct"
	b.CSAF = []string{"bravo-prov"}
	z := zabbixAsset()
	z.ID, z.TenantID, z.CPEVendor, z.CPEProduct = "bravo-zx", "b", "bravovendor", "zxproduct"
	e := newEnv(t, a, b, z)
	e.r.NVDURL = ""
	if err := e.st.SaveAssetVersion(ctx, "bravo-zx", "", "bravo-secret-problem: version_re does not match", time.Now()); err != nil {
		t.Fatal(err)
	}
	// findings for both tenants
	for _, id := range []string{"alpha-fw", "bravo-fw", "bravo-zx"} {
		if err := e.st.ReplaceAssetFindings(ctx, id, []store.AssetFinding{{AssetID: id, VulnID: "CVE-2026-9" + fmt.Sprint(len(id)),
			Source: "nvd", State: store.AssetAssess, Severity: "HIGH", Reason: "secret-of-" + id}}); err != nil {
			t.Fatal(err)
		}
	}
	// feed states for both tenants' feeds
	for _, n := range []string{"csaf:acme", "csaf:bravo-prov", "nvd:a:bravovendor:bravoproduct", "nvd:a:acme:gate"} {
		if err := e.st.SaveAssetFeedFailure(ctx, n, "err of "+n); err != nil {
			t.Fatal(err)
		}
	}
	sc := store.TenantScope("a")
	assets, err := e.st.ListAssetsScoped(ctx, sc)
	if err != nil || len(assets) != 1 || assets[0].ID != "alpha-fw" {
		t.Fatalf("assets: %+v %v", assets, err)
	}
	fs, err := e.st.ListAssetFindingsScoped(ctx, sc)
	if err != nil || len(fs) != 1 || fs[0].AssetID != "alpha-fw" {
		t.Fatalf("findings: %+v %v", fs, err)
	}
	states, err := e.st.AssetFeedStates(ctx, sc)
	if err != nil {
		t.Fatal(err)
	}
	for name := range states {
		if strings.Contains(name, "bravo") {
			t.Errorf("feed state of another tenant: %s", name)
		}
	}
	if _, ok := states["csaf:acme"]; !ok {
		t.Error("own CSAF feed state missing")
	}
	views, _ := SummarizeWith(assets, fs, states, true, map[string]bool{"acme": true}, time.Now())
	dump := fmt.Sprintf("%+v", views)
	for _, leak := range []string{"bravo", "secret-of-bravo"} {
		if strings.Contains(dump, leak) {
			t.Errorf("summary leaks %q", leak)
		}
	}
	// the other tenant sees its own and the Zabbix problem, not tenant a's
	bs := store.TenantScope("b")
	bAssets, _ := e.st.ListAssetsScoped(ctx, bs)
	if len(bAssets) != 2 {
		t.Fatalf("tenant b assets: %+v", bAssets)
	}
	bf, _ := e.st.ListAssetFindingsScoped(ctx, bs)
	for _, f := range bf {
		if strings.Contains(f.AssetID, "alpha") {
			t.Errorf("tenant b sees %s", f.AssetID)
		}
	}
	// an empty scope sees nothing
	if as, _ := e.st.ListAssetsScoped(ctx, store.TenantScope()); len(as) != 0 {
		t.Errorf("empty scope: %+v", as)
	}
}

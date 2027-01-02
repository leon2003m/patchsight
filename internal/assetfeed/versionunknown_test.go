package assetfeed

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/store"
)

// An asset without a usable version is never quiet: a manual asset with no version and one
// whose version cannot be compared count as version unknown (a SaaS asset has no version by design).
func TestAssetWithoutUsableVersionIsVersionUnknown(t *testing.T) {
	ctx := context.Background()
	noVer := gate("nover", "")
	bad := gate("bad", "!!no version!!")
	good := gate("good", "2.5.0")
	saas := gate("saas", "")
	saas.Kind, saas.CPEProduct = "saas", "cloud"
	e := newEnv(t, noVer, bad, good, saas)
	e.fake.body = nvdJSON(1, cve("CVE-2026-1111", 9.8, "2.0", "3.0"))
	e.r.Once(ctx)
	views, ov := summary(t, e, store.AllScope, time.Now())
	got := map[string]bool{}
	for _, v := range views {
		got[v.Asset.ID] = v.VersionUnknown
	}
	if !got["nover"] || !got["bad"] || got["good"] || got["saas"] {
		t.Fatalf("version unknown per asset: %v", got)
	}
	if ov.VersionUnknown != 2 {
		t.Fatalf("overview version unknown = %d, want 2", ov.VersionUnknown)
	}
	for _, v := range views {
		if v.Asset.ID == "bad" && v.VersionNote == "" {
			t.Error("a version that cannot be compared shows no reason")
		}
	}
	// the unusable versions list the critical CVE to assess, never as quiet
	f := findings(t, e)
	for _, id := range []string{"nover", "bad"} {
		found := false
		for _, x := range f {
			if x.AssetID == id && x.State == store.AssetAssess {
				found = true
			}
		}
		if !found {
			t.Errorf("asset %s: no assess finding", id)
		}
	}
}

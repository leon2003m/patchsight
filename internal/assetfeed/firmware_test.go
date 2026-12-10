package assetfeed

import (
	"context"
	"os"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// A firmware component of a host is matched with the same matcher and the same NVD fixture as an external asset
// of the assets file: the admin's CPE, the firmware version of the host, one round.
func TestFirmwareComponentMatchedLikeAnExternalAsset(t *testing.T) {
	body, err := os.ReadFile("testdata/nvd_hardware.json")
	if err != nil {
		t.Fatal(err)
	}
	// An asset of the assets file with the same firmware CPE and version (a switch without agent).
	ext := hwAsset("sw-ext", "o", "acme", "gw_firmware", "2.5")
	e := newEnv(t, ext)
	e.fake.body = string(body)
	e.r.FirmwareMatch = true
	ctx := context.Background()
	at := time.Now().UTC()
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "gw1", ZabbixID: "1", TenantID: "default"}}); err != nil {
		t.Fatal(err)
	}
	scan := inventory.FirmwareScan{Format: 1, GeneratedAt: at, System: inventory.FirmwareSystem{Vendor: "Acme", Product: "GW-200"},
		Items: []inventory.FirmwareItem{{Kind: "bmc", ID: "bmc", Name: "BMC", Vendor: "Acme", Model: "gw-bmc", Version: "2.5", Source: "ipmitool"}}}
	if _, err := e.st.RecordFirmwareScan(ctx, "gw1", scan, at); err != nil {
		t.Fatal(err)
	}
	// Without the admin's statement the component has no CPE: no asset, no query, not covered.
	e.r.Once(ctx)
	if len(e.fake.queries) != 1 { // only the asset of the assets file
		t.Fatalf("queries before the statement: %v", e.fake.queries)
	}
	c, _ := e.st.FirmwareMatchCoverageScoped(ctx, store.AllScope)
	if c.Components != 1 || c.NoCPE != 1 || c.Matched != 0 {
		t.Fatalf("coverage before: %+v", c)
	}
	if err := e.st.ConfirmFirmwareModelScoped(ctx, store.AllScope, "admin", store.FirmwareModelInput{Tenant: "default", Kind: "bmc", Vendor: "Acme", Model: "gw-bmc", CPEPart: "o", CPEVendor: "acme", CPEProd: "gw_firmware"}); err != nil {
		t.Fatal(err)
	}
	e.r.Once(ctx)
	fid := store.FirmwareAssetID("default", "o", "acme", "gw_firmware", "2.5")
	fs := findings(t, e)
	f, ok := fs[fid+"/CVE-2026-3002/nvd"]
	if !ok || f.State != store.AssetAffected {
		t.Fatalf("firmware finding: %+v (all: %v)", f, fs)
	}
	// Same finding as the asset of the assets file: one matcher.
	if g := fs["sw-ext/CVE-2026-3002/nvd"]; g.State != f.State || g.Severity != f.Severity {
		t.Errorf("external asset %+v differs from the firmware component %+v", g, f)
	}
	ms, _ := e.st.FirmwareHostMatchesScoped(ctx, store.AllScope, "gw1")
	if m := ms["bmc\x00bmc"]; m.Status != store.FirmwareMatched || len(m.Findings) == 0 {
		t.Errorf("host match %+v", m)
	}
	// Switching the feature off removes the mirror assets and their findings.
	e.r.FirmwareMatch = false
	e.r.Once(ctx)
	if _, ok := findings(t, e)[fid+"/CVE-2026-3002/nvd"]; ok {
		t.Error("firmware finding stays after the switch is off")
	}
}

package store

import (
	"context"
	"errors"
	"testing"

	"patchsight/internal/inventory"
)

func fwMatchEnv(t *testing.T) *Store {
	t.Helper()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "a1", ZabbixID: "1", TenantID: "a"}, {Name: "a2", ZabbixID: "2", TenantID: "a"}, {Name: "b1", ZabbixID: "3", TenantID: "b"}}); err != nil {
		t.Fatal(err)
	}
	bmc := inventory.FirmwareItem{Kind: "bmc", ID: "bmc", Name: "BMC", Vendor: "Dell Inc.", Model: "IPMI product id 256", Version: "6.10.30.00", Source: "ipmitool"}
	for _, h := range []string{"a1", "a2", "b1"} {
		v := "2.17"
		if h == "a2" {
			v = "2.18"
		}
		if _, err := s.RecordFirmwareScan(ctx, h, fwScan(fwT0, nil, fwItem("bios", "bios", v), bmc), fwT0); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func fwModel(t *testing.T, s *Store, sc Scope, kind string) []FirmwareModel {
	t.Helper()
	ms, err := s.ListFirmwareModelsScoped(context.Background(), sc)
	if err != nil {
		t.Fatal(err)
	}
	var out []FirmwareModel
	for _, m := range ms {
		if m.Kind == kind {
			out = append(out, m)
		}
	}
	return out
}

func TestFirmwareMatchGuessAndNotCovered(t *testing.T) {
	t.Parallel()
	s := fwMatchEnv(t)
	ctx := context.Background()
	if err := s.SyncFirmwareMatches(ctx, true); err != nil {
		t.Fatal(err)
	}
	bios := fwModel(t, s, AllScope, "bios")
	if len(bios) != 2 { // one per tenant
		t.Fatalf("bios models %+v", bios)
	}
	m := bios[0]
	if m.CPEVendor != "dell" || m.CPEProduct != "r740_firmware" || m.Origin != "auto" || m.Confidence != "medium" || m.Hosts != 2 || m.Versions != 2 {
		t.Errorf("guess %+v", m)
	}
	// The NVD data was never fetched: a guess is not covered.
	if m.Status != FirmwareUnverified {
		t.Errorf("status %q, want unverified before any NVD fetch", m.Status)
	}
	// The BMC has no automatic match: not covered, never clean.
	bmc := fwModel(t, s, AllScope, "bmc")
	if len(bmc) != 2 || bmc[0].Status != FirmwareNoCPE || bmc[0].CPEVendor != "" {
		t.Errorf("bmc %+v", bmc)
	}
	c, err := s.FirmwareMatchCoverageScoped(ctx, AllScope)
	if err != nil || c.Components != 6 || c.Matched != 0 || c.Unverified != 3 || c.NoCPE != 3 {
		t.Errorf("coverage %+v %v", c, err)
	}
	// One mirror asset for each tenant, CPE and version.
	as, _ := s.ListAssetsScoped(ctx, AllScope)
	n := 0
	for _, a := range as {
		if a.Kind == FirmwareAssetKind {
			n++
			if a.CPEPart != "o" || a.CPEVendor != "dell" {
				t.Errorf("asset %+v", a)
			}
		}
	}
	if n != 3 { // a/2.17, a/2.18, b/2.17
		t.Errorf("%d firmware assets, want 3", n)
	}
	// The assets file sync keeps them.
	if err := s.SyncAssets(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if as, _ = s.ListAssetsScoped(ctx, AllScope); len(as) != 3 {
		t.Errorf("SyncAssets dropped firmware assets: %d left", len(as))
	}
	// Second sync with no change writes nothing and keeps the assets.
	if err := s.SyncFirmwareMatches(ctx, true); err != nil {
		t.Fatal(err)
	}
	// A guess becomes covered only when NVD knows the product.
	if err := s.SaveNVD(ctx, "o:dell:r740_firmware", []NVDRow{{CVE: "CVE-2024-1", CVSS: 7, Configs: "[]", Modified: "2024-01-01T00:00:00Z"}}, true); err != nil {
		t.Fatal(err)
	}
	if m = fwModel(t, s, AllScope, "bios")[0]; m.Status != FirmwareUnverified {
		t.Errorf("status %q before the match ran", m.Status)
	}
	matchAll(t, s)
	if m = fwModel(t, s, AllScope, "bios")[0]; m.Status != FirmwareMatched {
		t.Errorf("status %q after the NVD fetch with data", m.Status)
	}
	// Switch off removes everything.
	if err := s.SyncFirmwareMatches(ctx, false); err != nil {
		t.Fatal(err)
	}
	if as, _ = s.ListAssetsScoped(ctx, AllScope); len(as) != 0 {
		t.Errorf("assets left after switch off: %d", len(as))
	}
	if ms, _ := s.ListFirmwareModelsScoped(ctx, AllScope); len(ms) != 0 {
		t.Errorf("matches left after switch off: %+v", ms)
	}
}

func TestFirmwareConfirmCorrectsAndScopes(t *testing.T) {
	t.Parallel()
	s := fwMatchEnv(t)
	ctx := context.Background()
	if err := s.SyncFirmwareMatches(ctx, true); err != nil {
		t.Fatal(err)
	}
	a := TenantScope("a")
	in := FirmwareModelInput{Tenant: "a", Kind: "bmc", Vendor: "dell inc.", Model: "ipmi product id 256", CPEPart: "o", CPEVendor: "Dell", CPEProd: "idrac9_firmware"}
	// An admin of tenant b cannot confirm a model of tenant a.
	if err := s.ConfirmFirmwareModelScoped(ctx, TenantScope("b"), "bob", in); !errors.Is(err, ErrNoFirmwareModel) {
		t.Fatalf("other tenant: %v", err)
	}
	bad := in
	bad.CPEProd = "a:b"
	if err := s.ConfirmFirmwareModelScoped(ctx, a, "al", bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad cpe: %v", err)
	}
	unknown := in
	unknown.Model = "nothing"
	if err := s.ConfirmFirmwareModelScoped(ctx, a, "al", unknown); !errors.Is(err, ErrNoFirmwareModel) {
		t.Fatalf("unknown model: %v", err)
	}
	if err := s.ConfirmFirmwareModelScoped(ctx, a, "al", in); err != nil {
		t.Fatal(err)
	}
	bmc := fwModel(t, s, a, "bmc")
	if len(bmc) != 1 || bmc[0].CPEProduct != "idrac9_firmware" || bmc[0].Origin != "confirmed" || bmc[0].OverrideID == 0 || bmc[0].ConfirmedBy != "al" {
		t.Fatalf("bmc after confirm %+v", bmc)
	}
	if bmc[0].Status != FirmwareUnverified { // NVD data not fetched yet
		t.Errorf("status %q", bmc[0].Status)
	}
	// Tenant b is untouched.
	if b := fwModel(t, s, TenantScope("b"), "bmc"); len(b) != 1 || b[0].CPEVendor != "" {
		t.Errorf("tenant b bmc %+v", b)
	}
	// The admin corrects a wrong guess of the BIOS.
	fix := FirmwareModelInput{Tenant: "a", Kind: "bios", Vendor: "Dell Inc.", Model: "R740", CPEPart: "o", CPEVendor: "dell", CPEProd: "poweredge_r740_firmware"}
	if err := s.ConfirmFirmwareModelScoped(ctx, a, "al", fix); err != nil {
		t.Fatal(err)
	}
	if m := fwModel(t, s, a, "bios")[0]; m.CPEProduct != "poweredge_r740_firmware" || m.Origin != "confirmed" {
		t.Errorf("corrected %+v", m)
	}
	// A confirmed CPE with no CVE in NVD is covered once the NVD data was fetched (the admin knows the name).
	if err := s.SaveNVD(ctx, "o:dell:poweredge_r740_firmware", nil, true); err != nil {
		t.Fatal(err)
	}
	matchAll(t, s)
	if m := fwModel(t, s, a, "bios")[0]; m.Status != FirmwareMatched {
		t.Errorf("confirmed, fetched, no CVEs: status %q", m.Status)
	}
	// The statement is stale when no host reports the model any more, and removable.
	if err := s.RemoveFirmwareModelScoped(ctx, TenantScope("b"), "bob", bmc[0].OverrideID); !errors.Is(err, ErrNoFirmwareModel) {
		t.Errorf("remove across tenants: %v", err)
	}
	if err := s.RemoveFirmwareModelScoped(ctx, a, "al", bmc[0].OverrideID); err != nil {
		t.Fatal(err)
	}
	if m := fwModel(t, s, a, "bmc")[0]; m.CPEVendor != "" || m.Status != FirmwareNoCPE {
		t.Errorf("after remove %+v", m)
	}
}

func TestFirmwareMatchFindingsOnHost(t *testing.T) {
	t.Parallel()
	s := fwMatchEnv(t)
	ctx := context.Background()
	if err := s.SyncFirmwareMatches(ctx, true); err != nil {
		t.Fatal(err)
	}
	ms, err := s.FirmwareHostMatchesScoped(ctx, TenantScope("a"), "a1")
	if err != nil || len(ms) != 2 {
		t.Fatalf("%v %v", ms, err)
	}
	bios := ms["bios\x00bios"]
	if bios.AssetID != FirmwareAssetID("a", "o", "dell", "r740_firmware", "2.17") {
		t.Fatalf("asset id %q", bios.AssetID)
	}
	if err := s.ReplaceAssetFindings(ctx, bios.AssetID, []AssetFinding{{AssetID: bios.AssetID, VulnID: "CVE-2024-1", Source: "nvd", State: AssetAffected, Severity: "HIGH", Reason: "r"}}); err != nil {
		t.Fatal(err)
	}
	if ms, _ = s.FirmwareHostMatchesScoped(ctx, TenantScope("a"), "a1"); len(ms["bios\x00bios"].Findings) != 1 {
		t.Errorf("findings of a1: %+v", ms["bios\x00bios"])
	}
	// a2 runs another version: its asset has no finding.
	if ms, _ = s.FirmwareHostMatchesScoped(ctx, TenantScope("a"), "a2"); len(ms["bios\x00bios"].Findings) != 0 {
		t.Errorf("findings of a2: %+v", ms["bios\x00bios"])
	}
	// Another tenant cannot read the host.
	if ms, _ = s.FirmwareHostMatchesScoped(ctx, TenantScope("b"), "a1"); len(ms) != 0 {
		t.Errorf("tenant b sees %+v", ms)
	}
	if m := fwModel(t, s, AllScope, "bios")[0]; m.Open != 1 {
		t.Errorf("open %d", m.Open)
	}
	fs, err := s.FirmwareModelFindingsScoped(ctx, TenantScope("a"), "a", "bios", "Dell Inc.", "R740", 10)
	if err != nil || len(fs) != 1 {
		t.Errorf("model findings %v %v", fs, err)
	}
	// A new BIOS version on a1 moves the host to another asset: the old finding no longer applies.
	if _, err := s.RecordFirmwareScan(ctx, "a1", fwScan(fwT0.Add(48*3600e9), nil, fwItem("bios", "bios", "2.19")), fwT0.Add(48*3600e9)); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncFirmwareMatches(ctx, true); err != nil {
		t.Fatal(err)
	}
	if ms, _ = s.FirmwareHostMatchesScoped(ctx, TenantScope("a"), "a1"); len(ms["bios\x00bios"].Findings) != 0 {
		t.Errorf("finding of the old version stays: %+v", ms)
	}
}

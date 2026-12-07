package assetfeed

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"patchsight/internal/store"
)

func hwAsset(id, part, vendor, product, version string) store.AssetRow {
	a := gate(id, version)
	a.CPEPart, a.CPEVendor, a.CPEProduct = part, vendor, product
	return a
}

// hwEnv runs one round against the recorded fixture. The fake serves the same
// body for every CPE, as a mirror would; the matcher must still sort it out.
func hwEnv(t *testing.T, assets ...store.AssetRow) *env {
	t.Helper()
	body, err := os.ReadFile("testdata/nvd_hardware.json")
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, assets...)
	e.fake.body = string(body)
	e.r.Once(context.Background())
	return e
}

func TestHardwareAssetMatchesThroughFirmwareNode(t *testing.T) {
	e := hwEnv(t,
		hwAsset("hw-in", "h", "acme", "gw-200", "3.2.0"),
		hwAsset("hw-out", "h", "acme", "gw-200", "3.5.0"),
		hwAsset("hw-none", "h", "acme", "gw-200", ""))
	if len(e.fake.queries) != 1 || !strings.Contains(e.fake.queries[0], "virtualMatchString=cpe%3A2.3%3Ah%3Aacme%3Agw-200%3A") {
		t.Fatalf("queries: %v", e.fake.queries)
	}
	fs := findings(t, e)
	f, ok := fs["hw-in/CVE-2026-3001/nvd"]
	if !ok || f.State != store.AssetAffected || !strings.Contains(f.Reason, "o:acme:gw_firmware") {
		t.Errorf("hw-in: %+v", f)
	}
	if f, ok := fs["hw-out/CVE-2026-3001/nvd"]; ok {
		t.Errorf("fixed firmware is listed: %+v", f)
	}
	f, ok = fs["hw-none/CVE-2026-3001/nvd"]
	if !ok || f.State == "" || !strings.Contains(f.Reason, "not verified") {
		t.Errorf("hw-none: %+v", f)
	}
	// an unreadable firmware entry next to a readable one: assess, never clean
	if f, ok := fs["hw-out/CVE-2026-3003/nvd"]; !ok || f.State != store.AssetAssess {
		t.Errorf("unreadable firmware entry: %+v", f)
	}
	// other hardware only, or no vulnerable node at all: no finding
	for _, k := range []string{"hw-in/CVE-2026-3002/nvd", "hw-in/CVE-2026-3004/nvd"} {
		if f, ok := fs[k]; ok {
			t.Errorf("%s is listed: %+v", k, f)
		}
	}
}

func TestFirmwareAssetKeepsMatchingAndHardwareNarrows(t *testing.T) {
	fw := func(id, hw string) store.AssetRow {
		a := hwAsset(id, "o", "acme", "gw_firmware", "2.5")
		if hw != "" {
			a.HWVendor, a.HWProduct = "acme", hw
		}
		return a
	}
	e := hwEnv(t, fw("fw-plain", ""), fw("fw-200", "gw-200"), fw("fw-500", "gw-500"))
	fs := findings(t, e)
	// without a hardware model every configuration counts (a false positive beats a miss)
	if f, ok := fs["fw-plain/CVE-2026-3002/nvd"]; !ok || f.State != store.AssetAffected {
		t.Errorf("fw-plain: %+v", f)
	}
	// CVE-3002 is for gw-500 only: the gw-200 firmware is not affected by that configuration
	if f, ok := fs["fw-200/CVE-2026-3002/nvd"]; ok {
		t.Errorf("fw-200 is listed for a gw-500 configuration: %+v", f)
	}
	if f, ok := fs["fw-500/CVE-2026-3002/nvd"]; !ok || f.State != store.AssetAffected {
		t.Errorf("fw-500: %+v", f)
	}
}

func TestToRowHardwareRanges(t *testing.T) {
	var p nvdPage
	body, err := os.ReadFile("testdata/nvd_hardware.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatal(err)
	}
	row, err := toRow(p.Vulnerabilities[2].CVE, "h", "acme", "gw-200")
	if err != nil {
		t.Fatal(err)
	}
	rs, _ := ParseRanges(row.Configs)
	if len(rs) != 2 || rs[0].Exact != "3.1" || rs[0].Via != "o:acme:gw_firmware" || !rs[1].Bad {
		t.Errorf("ranges: %+v", rs)
	}
	row, err = toRow(p.Vulnerabilities[3].CVE, "h", "acme", "gw-200")
	if err != nil || row.Configs != "[]" {
		t.Errorf("hardware node alone: %s %v", row.Configs, err)
	}
}

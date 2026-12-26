package assetfeed

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// nvdAdGuard is one CVE of the NVD product adguard:adguardhome that affects the versions below 0.107.50.
const nvdAdGuard = `{"resultsPerPage":2000,"startIndex":0,"totalResults":1,"vulnerabilities":[
{"cve":{"id":"CVE-2026-4001","lastModified":"2026-11-01T00:00:00.000",
 "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.5}}]},
 "configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
   {"vulnerable":true,"criteria":"cpe:2.3:a:adguard:adguardhome:*:*:*:*:*:*:*:*","versionEndExcluding":"0.107.50"}]}]}]}}]}`

// A Go program that a host reports (main module with a CPE in the shipped list) is matched to NVD by the same matcher as an
// external asset, through its mirror asset. The finding of the old version is affected, the new version is not, and a program
// without a CPE is never queried.
func TestSoftwareModuleMatchedByNVD(t *testing.T) {
	e := newEnv(t)
	e.fake.body = nvdAdGuard
	ctx := context.Background()
	snap := func(name, version string) store.HostSnapshot {
		return store.HostSnapshot{Name: name, ZabbixID: name, TenantID: "default", PackagesAt: time.Now(), Origin: &inventory.Origins{Known: true},
			Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: []inventory.LangPackage{
				{Ecosystem: "golang", Name: "github.com/AdguardTeam/AdGuardHome", Version: version, Path: "/opt/AdGuardHome/AdGuardHome", Count: 1, Main: true},
				{Ecosystem: "golang", Name: "github.com/patchmon/agent", Version: "v1.0.0", Path: "/usr/local/bin/patchmon-agent", Count: 1, Main: true},
			}}}
	}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap("old", "v0.107.40"), snap("new", "v0.107.52")}); err != nil {
		t.Fatal(err)
	}
	e.r.Once(ctx)
	if len(e.fake.queries) != 1 || !strings.Contains(e.fake.queries[0], "adguard") {
		t.Fatalf("one query for the one known CPE expected: %v", e.fake.queries)
	}
	fs := findings(t, e)
	oldID := store.ModuleAssetID("default", "adguard", "adguardhome", "v0.107.40")
	newID := store.ModuleAssetID("default", "adguard", "adguardhome", "v0.107.52")
	if f, ok := fs[oldID+"/CVE-2026-4001/nvd"]; !ok || f.State != store.AssetAffected {
		t.Fatalf("old version: %+v (all %v)", f, fs)
	}
	if f, ok := fs[newID+"/CVE-2026-4001/nvd"]; ok && f.State == store.AssetAffected {
		t.Errorf("fixed version is affected: %+v", f)
	}
	ms, err := e.st.SoftwareModulesScoped(ctx, store.AllScope, "old")
	if err != nil {
		t.Fatal(err)
	}
	var adg store.SoftwareModule
	for _, m := range ms {
		if strings.Contains(m.Identity, "AdGuardHome") {
			adg = m
		}
	}
	if adg.Coverage != store.ModCovered || adg.Open != 1 || !strings.Contains(adg.Reason, "/opt/AdGuardHome/AdGuardHome") {
		t.Errorf("module after the feed round: %+v", adg)
	}
	// the program goes away: the mirror asset and its findings are removed in the next round
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "old", ZabbixID: "old", TenantID: "default", PackagesAt: time.Now(),
		Origin: &inventory.Origins{Known: true}, Lang: &inventory.LangScan{GeneratedAt: time.Now()}}, snap("new", "v0.107.52")}); err != nil {
		t.Fatal(err)
	}
	e.r.Once(ctx)
	if _, ok := findings(t, e)[oldID+"/CVE-2026-4001/nvd"]; ok {
		t.Error("the finding stays after the program is gone")
	}
}

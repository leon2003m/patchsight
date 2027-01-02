package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

func TestOverviewScoped(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	full := func(name, id, tenant string, pkgs ...string) HostSnapshot {
		h := HostSnapshot{Name: name, ZabbixID: id, PackagesAt: e.s.now(), TenantID: tenant,
			Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
			ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: e.s.now()}}
		for _, p := range pkgs {
			h.Packages = append(h.Packages, inventory.Package{Name: p, Version: "1", Arch: "amd64"})
		}
		return h
	}
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		full("crit", "1", "a", "bash", "curl", "vim"),
		full("clean", "2", "a", "nano"),
		{Name: "never", ZabbixID: "3", PackagesAt: e.s.now(), TenantID: "a"}, // never scanned, no inventory
		full("failed", "4", "a", "zsh"),                                      // newest scan failed, no findings kept
		full("other", "5", "b", "bash", "ssl"),
		full("low", "6", "a", "less"),
	}); err != nil {
		t.Fatal(err)
	}
	f := func(pkg, id, sev, impact string, remote bool) Finding {
		x := Finding{Pkg: pkg, Installed: "1", VulnID: id, Severity: sev, Status: "affected", Impact: impact, RemoteUnauth: remote}
		return x
	}
	e.scan(t, "crit", f("bash", "CVE-1", "CRITICAL", ImpactCodeExec, true), f("curl", "CVE-2", "MEDIUM", ImpactInfoLeak, false))
	e.scan(t, "clean")
	e.scan(t, "failed")
	if err := e.s.SaveScanFailure(ctx, "failed", "boom"); err != nil {
		t.Fatal(err)
	}
	e.scan(t, "other", f("bash", "CVE-1", "HIGH", ImpactCodeExec, false))
	e.scan(t, "low", f("less", "CVE-3", "LOW", ImpactDoS, false))
	// An assessed not_affected finding is not open: curl is not vulnerable any more.
	if _, err := e.s.AssessScoped(ctx, AllScope, "admin@x", AssessInput{Host: "crit", VulnID: "CVE-2", State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}

	o, err := e.s.OverviewScoped(ctx, TenantScope("a"))
	if err != nil {
		t.Fatal(err)
	}
	want := Overview{
		Packages: 6, PackagesVulnerable: 2, PackagesVulnerableRemote: 1, PackagesNotScanned: 1, // bash (remote) and less; curl is assessed
		Hosts: 5, HostsCritical: 1, HostsCriticalNoAction: 1, HostsLow: 1, HostsNoKnown: 1, HostsNotCovered: 2, // never + failed are not "no known findings"
		HostsCodeExecRemote: 1, HostsCodeExecNone: 4, CodeExecNotCovered: 2,
	}
	if o != want {
		t.Errorf("tenant a:\n got %+v\nwant %+v", o, want)
	}

	all, err := e.s.OverviewScoped(ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	if all.Hosts != 6 || all.HostsHigh != 1 || all.HostsCodeExecOther != 1 || all.Packages != 8 || all.PackagesVulnerable != 3 {
		t.Errorf("all: %+v", all)
	}
	if none, err := e.s.OverviewScoped(ctx, Scope{}); err != nil || none != (Overview{}) {
		t.Errorf("empty scope must give zeros: %+v %v", none, err)
	}
}

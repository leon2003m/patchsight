package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

// The critical groups of a host split in actionable (fix, not an inactive
// kernel), no fix and old-kernel cleanup; the three add up to VulnCritical.
func TestCriticalSplit(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	no := false
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "vm", ZabbixID: "1", TenantID: "a", RebootRequired: &no, OS: inventory.OS{ID: "ubuntu", Version: "24.04"}, Packages: kernelPkgs()},
		{Name: "lxc", ZabbixID: "2", TenantID: "a", RebootRequired: &no, VirtContainer: "lxc", OS: inventory.OS{ID: "ubuntu", Version: "24.04"}, Packages: kernelPkgs()},
		{Name: "other", ZabbixID: "3", TenantID: "b", RebootRequired: &no, OS: inventory.OS{ID: "ubuntu", Version: "24.04"}, Packages: kernelPkgs()},
	}); err != nil {
		t.Fatal(err)
	}
	kern := func(abiSrc, id, fixed string) Finding { // the image package of one kernel build
		abi := map[string]string{srcOld: "85", srcNew: "87"}[abiSrc]
		return Finding{Pkg: "linux-image-6.8.0-" + abi + "-generic", Installed: abiSrc, VulnID: id, Severity: "CRITICAL", FixedVersion: fixed,
			Status: "affected", SourceName: "linux", SourceVersion: abiSrc, AttackVector: VecLocal, PrivRequired: PrivLow, Impact: ImpactPrivesc}
	}
	bash := func(id, fixed string) Finding {
		return Finding{Pkg: "bash", Installed: "5.2", VulnID: id, Severity: "CRITICAL", FixedVersion: fixed, Status: "affected",
			SourceName: "bash", SourceVersion: "5.2", AttackVector: VecNetwork, PrivRequired: PrivNone, Impact: ImpactCodeExec}
	}
	vmFindings := []Finding{
		kern(srcOld, "CVE-1", "6.8.0-90"), // old build, fixed: cleanup
		kern(srcOld, "CVE-2", ""),         // old build, no fix: cleanup only, not also no-fix
		kern(srcNew, "CVE-3", "6.8.0-90"), // running build: actionable
		kern(srcNew, "CVE-4", ""),         // running build, no fix
		bash("CVE-5", ""),                 // no fix
		bash("CVE-6", "5.3"),              // actionable
		bash("CVE-7", "5.3"),              // assessed not_affected: not counted at all
		{Pkg: "bash", Installed: "5.2", VulnID: "CVE-8", Severity: "HIGH", FixedVersion: "5.3", Status: "affected", SourceName: "bash", SourceVersion: "5.2"},
	}
	if err := s.SaveScan(ctx, "vm", "h", "db", vmFindings); err != nil {
		t.Fatal(err)
	}
	// on the container every kernel package is inactive, whatever the build
	if err := s.SaveScan(ctx, "lxc", "h", "db", []Finding{kern(srcNew, "CVE-3", "6.8.0-90"), kern(srcNew, "CVE-4", ""), kern(srcOld, "CVE-1", ""), bash("CVE-6", "5.3")}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "other", "h", "db", []Finding{bash("CVE-6", "5.3")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", AssessInput{Host: "vm", VulnID: "CVE-7", State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}

	hosts, err := s.ListHostsScoped(ctx, TenantScope("a"))
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 {
		t.Fatalf("tenant a sees %d hosts", len(hosts))
	}
	want := map[string][4]int{ // actionable, no fix, kernel cleanup, critical total
		"vm":  {2, 2, 2, 6}, // CVE-3 + CVE-6 | CVE-4 + CVE-5 | CVE-1 + CVE-2
		"lxc": {1, 0, 0, 1}, // CVE-6 | | the three kernel groups are in the host kernel, not counted
	}
	for _, h := range hosts {
		w := want[h.Name]
		got := [4]int{h.CriticalActionable, h.CriticalNoFix, h.CriticalKernelCleanup, h.VulnCritical}
		if got != w {
			t.Errorf("%s: actionable/nofix/kernel/total = %v, want %v", h.Name, got, w)
		}
		if got[0]+got[1]+got[2] != got[3] {
			t.Errorf("%s: parts do not add up: %v", h.Name, got)
		}
	}

	// the overview: vm has actionable criticals, so both hosts are "fix available"
	o, err := s.OverviewScoped(ctx, TenantScope("a"))
	if err != nil {
		t.Fatal(err)
	}
	if o.HostsCritical != 2 || o.HostsCriticalNoAction != 0 {
		t.Errorf("overview %+v", o)
	}
	// once the fixable criticals are assessed away, only no-fix and cleanup remain
	for _, id := range []string{"CVE-3", "CVE-6"} {
		if _, err := s.AssessScoped(ctx, AllScope, "admin@x", AssessInput{Host: "vm", VulnID: id, State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin@x", AssessInput{Host: "lxc", VulnID: "CVE-6", State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	hosts, _ = s.ListHostsScoped(ctx, TenantScope("a"))
	for _, h := range hosts {
		if h.CriticalActionable != 0 || h.CriticalActionable+h.CriticalNoFix+h.CriticalKernelCleanup != h.VulnCritical {
			t.Errorf("%s after assessment: %+v", h.Name, h)
		}
	}
	o, _ = s.OverviewScoped(ctx, TenantScope("a"))
	if o.HostsCritical != 1 || o.HostsCriticalNoAction != 1 { // the lxc host has no critical group left (its kernel groups are in the host kernel)
		t.Errorf("overview after assessment %+v", o)
	}
	// tenant b sees only its own host
	if ob, _ := s.OverviewScoped(ctx, TenantScope("b")); ob.HostsCritical != 1 || ob.HostsCriticalNoAction != 0 {
		t.Errorf("tenant b %+v", ob)
	}
}

// A host with a pending reboot whose fix is already installed as a newer kernel
// build: those criticals are "reboot needed", not "fix available".
func TestCriticalSplitRebootNeeded(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	yes := true
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "rb", ZabbixID: "1", TenantID: "a", RebootRequired: &yes, OS: inventory.OS{ID: "ubuntu", Version: "24.04"}, Packages: kernelPkgs()},
	}); err != nil {
		t.Fatal(err)
	}
	k := func(src, abi, id, fixed string) Finding {
		return Finding{Pkg: "linux-image-6.8.0-" + abi + "-generic", Installed: src, VulnID: id, Severity: "CRITICAL", FixedVersion: fixed,
			Status: "affected", SourceName: "linux", SourceVersion: src, AttackVector: VecLocal, PrivRequired: PrivLow, Impact: ImpactPrivesc}
	}
	if err := s.SaveScan(ctx, "rb", "h", "db", []Finding{
		k(srcOld, "85", "CVE-1", "6.8.0-86.87"), // fixed by the installed newer build: reboot needed
		k(srcOld, "85", "CVE-2", "6.8.0-90.91"), // the fix is newer than anything installed: actionable
		k(srcOld, "85", "CVE-3", ""),            // no fix
		k(srcNew, "87", "CVE-4", "6.8.0-90.91"), // newest build, fix not installed: actionable
	}); err != nil {
		t.Fatal(err)
	}
	hosts, err := s.ListHostsScoped(ctx, AllScope)
	if err != nil || len(hosts) != 1 {
		t.Fatal(err, hosts)
	}
	h := hosts[0]
	if got := [5]int{h.CriticalActionable, h.CriticalNoFix, h.CriticalKernelCleanup, h.CriticalRebootNeeded, h.VulnCritical}; got != [5]int{2, 1, 0, 1, 4} {
		t.Errorf("actionable/nofix/cleanup/reboot/total = %v", got)
	}
	if o, _ := s.OverviewScoped(ctx, AllScope); o.HostsCritical != 1 || o.HostsCriticalReboot != 0 || o.HostsCriticalNoAction != 0 {
		t.Errorf("host with actionable criticals goes to the actionable bucket: %+v", o)
	}
	// the rows: filter and fix text, the priority is not downgraded
	l, err := s.ListFindingsFiltered(ctx, FindingFilter{Kernel: KernelOnlyReboot}, 100)
	if err != nil || len(l.Findings) != 1 || l.Findings[0].VulnID != "CVE-1" {
		t.Fatalf("reboot filter: %v %+v", err, l.Findings)
	}
	g := l.Findings[0]
	if g.FixText() != KernelRebootFixText || g.Priority() != Priority(g.Severity, g.AttackVector, g.PrivRequired, g.Impact) {
		t.Errorf("fix text %q priority %q", g.FixText(), g.Priority())
	}
	cl, err := s.ListCombined(ctx, CombinedFilter{FindingFilter: FindingFilter{Kernel: KernelOnlyReboot}}, 100)
	if err != nil || len(cl.Findings) != 1 || cl.Findings[0].VulnID != "CVE-1" || !cl.Findings[0].KernelRebootPending {
		t.Fatalf("combined reboot filter: %v %+v", err, cl.Findings)
	}
	if cl, _ := s.ListCombined(ctx, CombinedFilter{}, 100); len(cl.Findings) != 4 {
		t.Errorf("nothing is hidden: %d rows", len(cl.Findings))
	}
	// the other criticals go away: the host is then in the reboot bucket
	for _, id := range []string{"CVE-2", "CVE-4"} {
		if _, err := s.AssessScoped(ctx, AllScope, "admin@x", AssessInput{Host: "rb", VulnID: id, State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
			t.Fatal(err)
		}
	}
	if o, _ := s.OverviewScoped(ctx, AllScope); o.HostsCriticalReboot != 1 || o.HostsCriticalNoAction != 0 {
		t.Errorf("reboot bucket: %+v", o)
	}
}

package store

import (
	"context"
	"fmt"
	"testing"

	"patchsight/internal/inventory"
)

const (
	srcOld = "6.8.0-85.85"
	srcNew = "6.8.0-87.88"
)

// kernelPkgs builds the usual binaries of two Ubuntu kernel builds plus the
// meta packages, which are no images and must never count as a newer kernel.
func kernelPkgs() []inventory.Package {
	var ps []inventory.Package
	for _, b := range []struct{ abi, ver string }{{"85", srcOld}, {"87", srcNew}} {
		for _, n := range []string{"linux-image-6.8.0-%s-generic", "linux-modules-6.8.0-%s-generic", "linux-headers-6.8.0-%s-generic", "linux-tools-6.8.0-%s"} {
			ps = append(ps, inventory.Package{Name: fmt.Sprintf(n, b.abi), Version: b.ver, Arch: "amd64", SourceName: "linux", SourceVersion: b.ver})
		}
	}
	ps = append(ps,
		inventory.Package{Name: "linux-image-generic", Version: "6.8.0-87.90", Arch: "amd64", SourceName: "linux-meta", SourceVersion: "6.8.0-87.90"},
		inventory.Package{Name: "bash", Version: "5.2", Arch: "amd64", SourceName: "bash", SourceVersion: "5.2"})
	return ps
}

// kernelFindings: nCVE CVEs for every binary of both builds, and one for bash.
func kernelFindings(nCVE int) []Finding {
	var fs []Finding
	for _, p := range kernelPkgs() {
		if p.Name == "bash" || p.SourceName == "linux-meta" {
			continue
		}
		for i := 1; i <= nCVE; i++ {
			sev := "HIGH"
			if i == 1 {
				sev = "CRITICAL"
			}
			fixed := ""
			if i == 2 {
				fixed = "6.8.0-90.91"
			}
			fs = append(fs, Finding{Pkg: p.Name, Installed: p.Version, VulnID: fmt.Sprintf("CVE-2026-%04d", i), Severity: sev,
				FixedVersion: fixed, Status: "affected", Title: "kernel bug", SourceName: "linux", SourceVersion: p.SourceVersion,
				AttackVector: VecLocal, PrivRequired: PrivLow, UserInteraction: "none", Impact: ImpactPrivesc})
		}
	}
	return append(fs, Finding{Pkg: "bash", Installed: "5.2", VulnID: "CVE-2026-9999", Severity: "HIGH", Status: "affected",
		SourceName: "bash", SourceVersion: "5.2", AttackVector: VecNetwork, PrivRequired: PrivNone, UserInteraction: "none", Impact: ImpactCodeExec})
}

func kernelEnv(t *testing.T, reboot *bool, pkgs []inventory.Package, fs []Finding) *Store {
	t.Helper()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "u1", ZabbixID: "1", RebootRequired: reboot,
		OS: inventory.OS{ID: "ubuntu", Version: "24.04"}, Packages: pkgs}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "u1", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	return s
}

func rowCount(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM findings`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestGroupingPerSourceBuild(t *testing.T) {
	t.Parallel()
	fs := kernelFindings(3)
	s := kernelEnv(t, nil, kernelPkgs(), fs)
	ctx := context.Background()
	if got := rowCount(t, s); got != len(fs) {
		t.Fatalf("rows %d, want %d (nothing may be dropped)", got, len(fs))
	}
	l, err := s.ListFindingsFiltered(ctx, FindingFilter{}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	// 3 CVEs x 2 builds + bash = 7 groups, not 3*8+1 rows
	if l.Total != 7 || len(l.Findings) != 7 {
		t.Fatalf("groups %d / %d, want 7", l.Total, len(l.Findings))
	}
	sum := 0
	for _, g := range l.Findings {
		sum += len(g.Binaries)
		if g.SourceName == "linux" && len(g.Binaries) != 4 {
			t.Errorf("%s %s: %d binaries", g.VulnID, g.SourceVersion, len(g.Binaries))
		}
	}
	if sum != len(fs) {
		t.Errorf("sum of group sizes %d, rows %d", sum, len(fs))
	}
	// host list counts and status counts use the same unit
	hs, err := s.ListHosts(ctx)
	if err != nil || hs[0].VulnTotal != 7 || hs[0].VulnCritical != 2 || hs[0].VulnHigh != 5 || hs[0].VulnNoFix != 5 {
		t.Errorf("host list counts %+v %v", hs[0], err)
	}
	st, err := s.HostStatus(ctx)
	if err != nil || st[0].Findings == nil {
		t.Fatalf("%+v %v", st, err)
	}
	if v := *st[0].Findings; v.Critical != 2 || v.High != 5 || v.Medium+v.Low+v.Unknown != 0 {
		t.Errorf("status counts %+v", v)
	}
	cs, err := s.FindingCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tot := 0
	for _, c := range cs {
		tot += c.N
	}
	if tot != 7 {
		t.Errorf("diag counts %d, want 7", tot)
	}
	// the combined list (/vulns) agrees with the status API
	cl, err := s.ListCombined(ctx, CombinedFilter{}, 1000)
	if err != nil || cl.Total != 7 {
		t.Fatalf("combined %d %v", cl.Total, err)
	}
	if st[0].Findings.Critical != countSev(cl.Findings, "CRITICAL") || st[0].Findings.High != countSev(cl.Findings, "HIGH") {
		t.Error("status API counts differ from the grouped list")
	}
}

func countSev(fs []ListedFinding, sev string) int {
	n := 0
	for _, f := range fs {
		if f.Severity == sev {
			n++
		}
	}
	return n
}

// Every filter keeps every row: the group sizes add up to the rows the same
// filter matches at row level; nothing disappears.
func TestNoFindingDisappears(t *testing.T) {
	t.Parallel()
	fs := kernelFindings(5)
	s := kernelEnv(t, nil, kernelPkgs(), fs)
	ctx := context.Background()
	filters := []FindingFilter{
		{}, {Severity: "CRITICAL"}, {Severity: "HIGH"}, {Vector: VecLocal}, {Vector: VecNetwork}, {Impact: ImpactPrivesc},
		{RemoteUnauth: true}, {Query: "CVE-2026-0003"}, {Query: "kernel"}, {Host: "u1"}, {Hosts: []string{"u1"}}, {Hosts: []string{}},
		{Kernel: KernelOnlyActive}, {Kernel: KernelOnlyInactive},
	}
	for _, f := range filters {
		where, args := withAll(f).where(true)
		var rows int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM findings`+where, args...).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		gs, err := s.hostGroups(ctx, withAll(f))
		if err != nil {
			t.Fatal(err)
		}
		sum := 0
		for _, g := range gs {
			sum += len(g.Binaries)
		}
		if f.Kernel != "" { // kernel filter is on the group; nothing is marked here (flag unknown)
			if f.Kernel == KernelOnlyInactive && sum != 0 || f.Kernel == KernelOnlyActive && sum != len(fs) {
				t.Errorf("%+v: sum %d", f, sum)
			}
			continue
		}
		if sum != rows {
			t.Errorf("%+v: group sizes %d, rows %d", f, sum, rows)
		}
	}
	all, err := s.hostGroups(ctx, FindingFilter{scope: AllScope})
	if err != nil {
		t.Fatal(err)
	}
	sum := 0
	for _, g := range all {
		sum += len(g.Binaries)
	}
	if sum != len(fs) {
		t.Errorf("before %d rows, after %d", len(fs), sum)
	}
}

func TestPackageSearchMatchesBinaryAndSource(t *testing.T) {
	t.Parallel()
	s := kernelEnv(t, nil, kernelPkgs(), kernelFindings(2))
	ctx := context.Background()
	for _, q := range []string{"linux-headers-6.8.0-87-generic", "6.8.0-87-gen", "linux-tools"} {
		l, err := s.ListFindingsFiltered(ctx, FindingFilter{Query: q}, 100)
		if err != nil {
			t.Fatal(err)
		}
		if q == "linux-tools" {
			if l.Total != 4 { // 2 CVEs x 2 builds
				t.Errorf("%q: %d groups", q, l.Total)
			}
			continue
		}
		if q == "6.8.0-87-gen" && l.Total != 2 {
			t.Errorf("%q: %d groups", q, l.Total)
		}
		for _, g := range l.Findings {
			if len(g.Binaries) != 4 || g.SourceVersion != srcNew && q == "linux-headers-6.8.0-87-generic" {
				t.Errorf("%q: group %s %s with %v", q, g.VulnID, g.SourceVersion, g.Binaries)
			}
		}
	}
	// the source name finds the group, and bash is not found by a kernel binary
	if l, _ := s.ListFindingsFiltered(ctx, FindingFilter{Query: "linux"}, 100); l.Total != 4 {
		t.Errorf("source name: %d", l.Total)
	}
	if l, _ := s.ListFindingsFiltered(ctx, FindingFilter{Query: "bash"}, 100); l.Total != 1 {
		t.Errorf("bash: %d", l.Total)
	}
}

func TestKernelInactiveOnlyWithFlagFalse(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	for _, c := range []struct {
		name   string
		reboot *bool
		marked bool
	}{{"false", &no, true}, {"true", &yes, false}, {"unknown", nil, false}} {
		t.Run(c.name, func(t *testing.T) {
			s := kernelEnv(t, c.reboot, kernelPkgs(), withoutTools(kernelFindings(3)))
			ctx := context.Background()
			l, err := s.ListCombined(ctx, CombinedFilter{}, 1000)
			if err != nil {
				t.Fatal(err)
			}
			inactive := 0
			for _, f := range l.Findings {
				if f.KernelInactive {
					inactive++
					if f.SourceVersion != srcOld || f.Priority() != TierPlan || f.FixText() != KernelFixText {
						t.Errorf("wrong group marked: %+v", f.Finding)
					}
				} else if c.marked && f.SourceVersion == srcOld {
					t.Errorf("old build not marked with flag %s: %s", c.name, f.VulnID)
				}
			}
			if c.marked && inactive != 3 || !c.marked && inactive != 0 {
				t.Errorf("inactive groups: %d", inactive)
			}
			// nothing hidden: the total stays 7, and the filter splits it
			only, _ := s.ListCombined(ctx, CombinedFilter{FindingFilter: FindingFilter{Kernel: KernelOnlyInactive}}, 1000)
			rest, _ := s.ListCombined(ctx, CombinedFilter{FindingFilter: FindingFilter{Kernel: KernelOnlyActive}}, 1000)
			if l.Total != 7 || only.Total != inactive || only.Total+rest.Total != 7 {
				t.Errorf("total %d, only %d, rest %d", l.Total, only.Total, rest.Total)
			}
			if c.marked && l.Counts[TierPlan].Host < 3 {
				t.Errorf("tier counts %+v", l.Counts)
			}
			// the status counts do not drop the marked ones
			st, _ := s.HostStatus(ctx)
			if v := *st[0].Findings; v.Critical+v.High != 7 {
				t.Errorf("status counts %+v", v)
			}
		})
	}
}

func TestKernelBuilds(t *testing.T) {
	t.Parallel()
	no, yes := false, true
	pm := func(n, v string) KernelPkg {
		return KernelPkg{Name: n, Version: v, SourceName: "proxmox-kernel", SourceVersion: v}
	}
	pkgs := []KernelPkg{
		pm("proxmox-kernel-6.8.12-4-pve-signed", "6.8.12-4"),
		pm("proxmox-kernel-6.8.12-9-pve-signed", "6.8.12-9"),
		pm("proxmox-kernel-6.8", "6.8.12-9"),          // series meta package
		pm("pve-kernel-6.2", "6.2.16-20"),             // series meta package
		pm("pve-kernel-5.15.116-1-pve", "5.15.116-1"), // old naming, older series, same flavour
		{Name: "proxmox-kernel-6.8.12-9-pve-dbg", Version: "6.8.12-9", SourceName: "x", SourceVersion: "1"},
		{Name: "linux-image-amd64", Version: "6.1.119-1", SourceName: "linux-signed-amd64", SourceVersion: "6.1.119+1"},
		{Name: "bash", Version: "5"},
	}
	bs := KernelBuilds(pkgs, &no)
	got := map[string]string{}
	for _, b := range bs {
		got[b.Version] = b.State
	}
	want := map[string]string{"6.8.12-9": KernelBooted, "6.8.12-4": KernelNotBooted, "5.15.116-1": KernelNotBooted}
	if len(got) != len(want) {
		t.Fatalf("builds %+v", bs)
	}
	for v, st := range want {
		if got[v] != st {
			t.Errorf("%s: %q, want %q", v, got[v], st)
		}
	}
	for _, flag := range []*bool{&yes, nil} {
		for _, b := range KernelBuilds(pkgs, flag) {
			if b.State != KernelUnknown {
				t.Errorf("flag %v: %s is %s", flag, b.Version, b.State)
			}
		}
		if InactiveKernelBuilds(pkgs, flag) != nil {
			t.Errorf("flag %v marked something", flag)
		}
	}
	in := InactiveKernelBuilds(pkgs, &no)
	if !in[[2]string{"proxmox-kernel", "6.8.12-4"}] || in[[2]string{"proxmox-kernel", "6.8.12-9"}] || !in[[2]string{"proxmox-kernel", "5.15.116-1"}] {
		t.Errorf("inactive %v", in)
	}
	// two flavours installed: the newest of each is unknown, the older ones are not booted
	deb := []KernelPkg{
		{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.119-1", SourceName: "linux-signed-amd64", SourceVersion: "6.1.119+1"},
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.115-1", SourceName: "linux-signed-amd64", SourceVersion: "6.1.115+1"},
		{Name: "linux-image-6.1.0-28-cloud-amd64", Version: "6.1.119-1", SourceName: "linux-signed-cloud", SourceVersion: "6.1.119+1"},
		{Name: "linux-image-unsigned-6.1.0-28-amd64", Version: "6.1.119-1", SourceName: "linux", SourceVersion: "6.1.119-1"},
	}
	st := map[string]string{}
	for _, b := range KernelBuilds(deb, &no) {
		st[b.SourceName+" "+b.SourceVersion] = b.State
	}
	if st["linux-signed-amd64 6.1.115+1"] != KernelNotBooted || st["linux-signed-amd64 6.1.119+1"] != KernelUnknown || st["linux-signed-cloud 6.1.119+1"] != KernelUnknown {
		t.Errorf("%v", st)
	}
	// a single flavour with a left-over build
	one := deb[:2]
	if b := KernelBuilds(one, &no); b[0].State != KernelBooted || b[1].State != KernelNotBooted {
		t.Errorf("%+v", b)
	}
}

func TestHostKernelBuildsSummary(t *testing.T) {
	t.Parallel()
	no := false
	s := kernelEnv(t, &no, kernelPkgs(), withoutTools(kernelFindings(3)))
	bs, err := s.HostKernelBuilds(context.Background(), "u1")
	if err != nil || len(bs) != 2 {
		t.Fatalf("%+v %v", bs, err)
	}
	// newest first: booted 87, not booted 85; 3 CVEs each, 1 with a fix in a newer build
	if bs[0].SourceVersion != srcNew || bs[0].State != KernelBooted || bs[0].CVEs != 3 || bs[0].Fixed != 1 || bs[0].Label() != "linux "+srcNew {
		t.Errorf("%+v", bs[0])
	}
	if bs[1].SourceVersion != srcOld || bs[1].State != KernelNotBooted || bs[1].CVEs != 3 {
		t.Errorf("%+v", bs[1])
	}
}

// Findings of a scan from before the source was stored: each package is its
// own group, nothing is merged, the image package of an old build is marked.
func TestEmptySourceIsOwnGroup(t *testing.T) {
	t.Parallel()
	no := false
	fs := kernelFindings(2)
	for i := range fs {
		fs[i].SourceName, fs[i].SourceVersion = "", ""
	}
	s := kernelEnv(t, &no, kernelPkgs(), fs)
	ctx := context.Background()
	l, err := s.ListFindingsFiltered(ctx, FindingFilter{}, 1000)
	if err != nil || l.Total != len(fs) {
		t.Fatalf("%d groups for %d rows: %v", l.Total, len(fs), err)
	}
	marked := 0
	for _, g := range l.Findings {
		if len(g.Binaries) != 1 {
			t.Errorf("merged: %+v", g.Binaries)
		}
		if g.KernelInactive {
			marked++
			if g.Pkg != "linux-image-6.8.0-85-generic" {
				t.Errorf("marked %s", g.Pkg)
			}
		}
	}
	if marked != 2 {
		t.Errorf("marked %d", marked)
	}
	hs, _ := s.ListHosts(ctx)
	if hs[0].VulnTotal != len(fs) {
		t.Errorf("host count %d", hs[0].VulnTotal)
	}
}

func TestCompareDebVersions(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"6.8.0-87.88", "6.8.0-85.85", 1}, {"6.8.0-9.9", "6.8.0-85.85", -1}, {"1:1.0", "2.0", 1}, {"1.0~rc1", "1.0", -1},
		{"1.0", "1.0", 0}, {"6.1.119-1", "6.1.115-1", 1}, {"6.8.12-4", "6.8.12-10", -1}, {"1.0+b1", "1.0", 1}, {"1.0a", "1.0", 1},
		{"1.0-1", "1.0-01", 0}, {"2.0", "10.0", -1},
	} {
		if got := CompareDebVersions(c.a, c.b); got != c.want {
			t.Errorf("%q vs %q: %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareDebVersions(c.b, c.a); got != -c.want {
			t.Errorf("%q vs %q reversed: %d", c.b, c.a, got)
		}
	}
}

func TestKernelRelease(t *testing.T) {
	t.Parallel()
	for n, want := range map[string]string{
		"linux-image-6.8.0-87-generic": "6.8.0-87-generic", "linux-image-unsigned-6.1.0-28-amd64": "6.1.0-28-amd64",
		"proxmox-kernel-6.8.12-4-pve-signed": "6.8.12-4-pve", "proxmox-kernel-6.8.12-4-pve": "6.8.12-4-pve", "pve-kernel-5.15.116-1-pve": "5.15.116-1-pve",
		"linux-image-generic": "", "linux-image-amd64": "", "linux-image-generic-hwe-24.04": "", "proxmox-kernel-6.8": "", "pve-kernel-6.2": "",
		"linux-image-6.8.0-87-generic-dbgsym": "", "linux-image-6.1.0-28-amd64-dbg": "", "linux-headers-6.8.0-87-generic": "",
	} {
		got, ok := kernelRelease(n)
		if got != want || ok != (want != "") {
			t.Errorf("%s: %q %v, want %q", n, got, ok, want)
		}
	}
	for r, want := range map[string]string{"6.8.0-87-generic": "generic", "6.8.12-4-pve": "pve", "6.1.0-28-cloud-amd64": "cloud-amd64", "6.1.0-28-amd64": "amd64"} {
		if got := kernelFlavour(r); got != want {
			t.Errorf("flavour %s: %q", r, got)
		}
	}
}

// withAll gives a filter the all-hosts scope (the zero scope matches nothing).
func withAll(f FindingFilter) FindingFilter {
	f.scope = AllScope
	return f
}

// On a normal host the not-booted mark needs every binary of the group to be a
// kernel package: linux-libc-dev is user space, removing the old image does not fix it.
func TestNotBootedMarkNeedsOnlyKernelBinaries(t *testing.T) {
	t.Parallel()
	no := false
	pkgs := append(kernelPkgs(), inventory.Package{Name: "linux-libc-dev", Version: srcOld, Arch: "amd64", SourceName: "linux", SourceVersion: srcOld})
	f := func(pkg, id string) Finding {
		return Finding{Pkg: pkg, Installed: srcOld, VulnID: id, Severity: "HIGH", Status: "affected", Title: "k",
			SourceName: "linux", SourceVersion: srcOld, AttackVector: VecLocal, PrivRequired: PrivLow, UserInteraction: "none", Impact: ImpactPrivesc}
	}
	s := kernelEnv(t, &no, pkgs, []Finding{
		f("linux-libc-dev", "CVE-2026-0101"),
		f("linux-image-6.8.0-85-generic", "CVE-2026-0102"), f("linux-libc-dev", "CVE-2026-0102"),
		f("linux-image-6.8.0-85-generic", "CVE-2026-0103"),
	})
	l, err := s.ListFindingsFiltered(context.Background(), FindingFilter{}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"CVE-2026-0101": false, "CVE-2026-0102": false, "CVE-2026-0103": true}
	if len(l.Findings) != len(want) {
		t.Fatalf("groups %d, want %d", len(l.Findings), len(want))
	}
	for _, g := range l.Findings {
		if g.KernelInactive != want[g.VulnID] {
			t.Errorf("%s: not booted = %v, want %v", g.VulnID, g.KernelInactive, want[g.VulnID])
		}
	}
}

// linux-tools-* runs in user space whichever kernel is booted: a group of it alone
// keeps its tier on a normal host, even when its build is an old one.
func TestNotBootedMarkSkipsToolsPackages(t *testing.T) {
	t.Parallel()
	no := false
	pkgs := append(kernelPkgs(), inventory.Package{Name: "linux-tools-6.8.0-85", Version: srcOld, Arch: "amd64", SourceName: "linux", SourceVersion: srcOld})
	s := kernelEnv(t, &no, pkgs, []Finding{{Pkg: "linux-tools-6.8.0-85", Installed: srcOld, VulnID: "CVE-2026-0201", Severity: "HIGH", Status: "affected", Title: "k",
		SourceName: "linux", SourceVersion: srcOld, AttackVector: VecLocal, PrivRequired: PrivLow, UserInteraction: "none", Impact: ImpactPrivesc}})
	l, err := s.ListFindingsFiltered(context.Background(), FindingFilter{}, 1000)
	if err != nil || len(l.Findings) != 1 || l.Findings[0].KernelInactive {
		t.Fatalf("%+v %v", l.Findings, err)
	}
}

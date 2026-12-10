package store

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

func containerEnv(t *testing.T, virt string, reboot *bool, pkgs []inventory.Package, fs []Finding) *Store {
	t.Helper()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "u1", ZabbixID: "1", RebootRequired: reboot, VirtContainer: virt,
		OS: inventory.OS{ID: "ubuntu", Version: "24.04"}, Packages: pkgs, TenantID: "a"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "u1", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	return s
}

// withoutTools drops the findings of linux-tools-* (user space, see IsContainerNoEffectPackage).
func withoutTools(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if !strings.HasPrefix(f.Pkg, "linux-tools-") {
			out = append(out, f)
		}
	}
	return out
}

// containerGroupMarks lists the findings of an LXC host by package and whether they are marked.
func containerGroupMarks(t *testing.T, pkgs []inventory.Package, fs []Finding) map[string]bool {
	t.Helper()
	s := containerEnv(t, "docker", nil, pkgs, fs)
	l, err := s.ListCombined(context.Background(), CombinedFilter{}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, f := range l.Findings {
		if f.KernelContainer != f.KernelInactive {
			t.Errorf("%s: container=%v inactive=%v", f.Pkg, f.KernelContainer, f.KernelInactive)
		}
		out[f.Pkg+"/"+f.VulnID] = f.KernelContainer
	}
	// the kernel=active filter must keep the unmarked groups
	act, _ := s.ListCombined(context.Background(), CombinedFilter{FindingFilter: FindingFilter{Kernel: KernelOnlyActive}}, 1000)
	for _, f := range act.Findings {
		if f.KernelContainer {
			t.Errorf("%s marked but listed under kernel=active", f.Pkg)
		}
	}
	return out
}

func srcLinuxFinding(pkg, ver, id string) Finding {
	return Finding{Pkg: pkg, Installed: ver, VulnID: id, Severity: "HIGH", Status: "affected", Title: "k",
		SourceName: "linux", SourceVersion: "6.8.0-87.88", AttackVector: VecLocal, PrivRequired: PrivLow, UserInteraction: "none", Impact: ImpactPrivesc}
}

// A CVE reported only against user-space binaries of the kernel source build (linux-libc-dev, linux-tools-*)
// keeps its normal tier and stays under kernel=active; a CVE on kernel and user-space binaries of the same
// build keeps its tier too (the group is the counting unit, false alarm preferred); kernel-only is marked.
func TestContainerUserSpaceBinariesKeepTier(t *testing.T) {
	t.Parallel()
	v := "6.8.0-87.88"
	pkgs := []inventory.Package{
		{Name: "linux-image-6.8.0-87-generic", Version: v, Arch: "amd64", SourceName: "linux", SourceVersion: v},
		{Name: "linux-libc-dev", Version: v, Arch: "amd64", SourceName: "linux", SourceVersion: v},
		{Name: "linux-tools-6.8.0-87", Version: v, Arch: "amd64", SourceName: "linux", SourceVersion: v},
	}
	fs := []Finding{
		srcLinuxFinding("linux-libc-dev", v, "CVE-2026-0001"),
		srcLinuxFinding("linux-tools-6.8.0-87", v, "CVE-2026-0002"),
		srcLinuxFinding("linux-image-6.8.0-87-generic", v, "CVE-2026-0003"),
		srcLinuxFinding("linux-image-6.8.0-87-generic", v, "CVE-2026-0004"),
		srcLinuxFinding("linux-libc-dev", v, "CVE-2026-0004"),
	}
	m := containerGroupMarks(t, pkgs, fs)
	want := map[string]bool{
		"linux-libc-dev/CVE-2026-0001": false, "linux-tools-6.8.0-87/CVE-2026-0002": false,
		"linux-image-6.8.0-87-generic/CVE-2026-0003": true,
	}
	for k, w := range want {
		if got, ok := m[k]; !ok || got != w {
			t.Errorf("%s: marked=%v (present %v), want %v", k, got, ok, w)
		}
	}
	// mixed group CVE-2026-0004: one row (representative), not marked
	n := 0
	for k, got := range m {
		if strings.HasSuffix(k, "/CVE-2026-0004") {
			n++
			if got {
				t.Errorf("%s: mixed kernel and user-space group must keep its tier", k)
			}
		}
	}
	if n != 1 {
		t.Errorf("mixed group rows: %d", n)
	}
}

func TestIsContainerNoEffectPackage(t *testing.T) {
	t.Parallel()
	for n, want := range map[string]bool{
		"linux-image-6.8.0-87-generic": true, "linux-modules-extra-6.8.0-87-generic": true, "linux-headers-6.8.0-87": true,
		"proxmox-kernel-6.8.12-4-pve-signed": true, "pve-headers-6.2.16-3-pve": true,
		"linux-tools-6.8.0-87-generic": false, "linux-cloud-tools-6.8.0-87": false, "linux-libc-dev": false, "linux-tools-common": false, "bash": false,
	} {
		if IsContainerNoEffectPackage(n) != want {
			t.Errorf("%q: want %v", n, want)
		}
	}
}

// A host that reports a container type: every kernel build and its sibling binaries are marked, whatever the
// reboot flag says (even true or unknown); nothing is hidden; the other packages are untouched.
func TestContainerKernelMarked(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	for _, reboot := range []*bool{nil, &yes, &no} {
		s := containerEnv(t, "docker", reboot, kernelPkgs(), withoutTools(kernelFindings(3)))
		ctx := context.Background()
		l, err := s.ListCombined(ctx, CombinedFilter{}, 1000)
		if err != nil {
			t.Fatal(err)
		}
		marked := 0
		for _, f := range l.Findings {
			if f.Pkg == "bash" || f.SourceName == "bash" {
				if f.KernelInactive || f.KernelContainer || f.FixText() != "" {
					t.Errorf("bash must stay unmarked: %+v", f.Finding)
				}
				continue
			}
			marked++
			if !f.KernelInactive || !f.KernelContainer || f.Priority() != TierPlan || f.FixText() != ContainerKernelFixText {
				t.Errorf("kernel group not marked (reboot %v): %+v", reboot, f.Finding)
			}
		}
		// both builds, 3 CVEs each, plus bash: nothing hidden
		if marked != 6 || l.Total != 7 {
			t.Errorf("reboot %v: marked %d, total %d", reboot, marked, l.Total)
		}
		only, _ := s.ListCombined(ctx, CombinedFilter{FindingFilter: FindingFilter{Kernel: KernelOnlyInactive}}, 1000)
		if only.Total != 6 {
			t.Errorf("kernel filter: %d", only.Total)
		}
		bs, err := s.HostKernelBuilds(ctx, "u1")
		if err != nil || len(bs) != 2 {
			t.Fatalf("builds %v %v", bs, err)
		}
		for _, b := range bs {
			if b.State != KernelContainer {
				t.Errorf("build state %q", b.State)
			}
		}
		// the status counts still count them (never deleted)
		st, _ := s.HostStatus(ctx)
		if v := *st[0].Findings; v.Critical+v.High != 7 {
			t.Errorf("status counts %+v", v)
		}
	}
}

// Not a container, unknown, and an unlisted value keep today's behaviour.
func TestContainerOnlyWithPositiveReport(t *testing.T) {
	t.Parallel()
	no := false
	for _, virt := range []string{"", "none", "kvm", "LXC", "weird-container"} {
		s := containerEnv(t, virt, &no, kernelPkgs(), withoutTools(kernelFindings(3)))
		ctx := context.Background()
		l, _ := s.ListCombined(ctx, CombinedFilter{}, 1000)
		inactive := 0
		for _, f := range l.Findings {
			if f.KernelContainer {
				t.Errorf("virt %q: container mark", virt)
			}
			if f.KernelInactive {
				inactive++
				if f.SourceVersion != srcOld || f.FixText() != KernelFixText {
					t.Errorf("virt %q: %+v", virt, f.Finding)
				}
			}
		}
		if inactive != 3 { // the old build, as before (reboot flag false)
			t.Errorf("virt %q: inactive %d", virt, inactive)
		}
		if c, err := s.HostContainerScoped(ctx, AllScope, "u1"); err != nil || c != "" {
			t.Errorf("virt %q: container %q %v", virt, c, err)
		}
		bs, _ := s.HostKernelBuilds(ctx, "u1")
		for _, b := range bs {
			if b.State == KernelContainer {
				t.Errorf("virt %q: build state container", virt)
			}
		}
	}
	// unknown reboot flag and not a container: nothing marked, as before
	s := containerEnv(t, "none", nil, kernelPkgs(), kernelFindings(3))
	l, _ := s.ListCombined(context.Background(), CombinedFilter{}, 1000)
	for _, f := range l.Findings {
		if f.KernelInactive {
			t.Errorf("marked without flag: %+v", f.Finding)
		}
	}
}

func TestContainerHeadersAndModulesOnlyHost(t *testing.T) {
	t.Parallel()
	// a container with only linux-headers/linux-modules (no image package) and findings from the source
	pkgs := []inventory.Package{
		{Name: "linux-headers-6.8.0-87-generic", Version: srcNew, Arch: "amd64", SourceName: "linux", SourceVersion: srcNew},
		{Name: "linux-tools-6.8.0-87", Version: srcNew, Arch: "amd64", SourceName: "linux", SourceVersion: srcNew},
		{Name: "bash", Version: "5.2", Arch: "amd64", SourceName: "bash", SourceVersion: "5.2"}}
	fs := []Finding{
		{Pkg: "linux-headers-6.8.0-87-generic", Installed: srcNew, VulnID: "CVE-2026-0001", Severity: "HIGH", Status: "affected", SourceName: "linux", SourceVersion: srcNew,
			AttackVector: VecNetwork, PrivRequired: PrivNone, Impact: ImpactCodeExec},
		{Pkg: "bash", Installed: "5.2", VulnID: "CVE-2026-9999", Severity: "HIGH", Status: "affected", SourceName: "bash", SourceVersion: "5.2", FixedVersion: "5.3",
			AttackVector: VecNetwork, PrivRequired: PrivNone, Impact: ImpactCodeExec}}
	s := containerEnv(t, "docker", nil, pkgs, fs)
	l, _ := s.ListCombined(context.Background(), CombinedFilter{}, 100)
	for _, f := range l.Findings {
		if (f.Pkg == "bash") == f.KernelContainer || (f.Pkg == "bash") != (f.Priority() == TierNow) {
			t.Errorf("%s: container=%v prio=%s", f.Pkg, f.KernelContainer, f.Priority())
		}
	}
}

func TestIsKernelPackage(t *testing.T) {
	t.Parallel()
	for n, want := range map[string]bool{
		"linux-image-6.8.0-87-generic": true, "linux-image-unsigned-6.8.0-87-generic": true, "linux-modules-extra-6.8.0-87-generic": true,
		"linux-headers-6.8.0-87": true, "linux-tools-6.8.0-87-generic": true, "linux-cloud-tools-6.8.0-87": true,
		"proxmox-kernel-6.8.12-4-pve-signed": true, "pve-kernel-6.2.16-3-pve": true, "pve-headers-6.2.16-3-pve": true,
		"linux-image-6.12.48+deb13-amd64": true,
		"linux-image-generic":             false, "linux-image-amd64": false, "linux-tools-common": false, "linux-libc-dev": false,
		"linux-base": false, "linux-firmware": false, "proxmox-kernel-6.8": true /* has a digit after the prefix: a series package */, "bash": false, "": false,
	} {
		if IsKernelPackage(n) != want {
			t.Errorf("%q: want %v", n, want)
		}
	}
}

// Tenant scoping of the new store methods: a host outside the scope is not a container for the caller.
func TestContainerScoped(t *testing.T) {
	t.Parallel()
	s := containerEnv(t, "lxc", nil, kernelPkgs(), kernelFindings(1))
	ctx := context.Background()
	for _, c := range []struct {
		sc   Scope
		want string
	}{{AllScope, "lxc"}, {TenantScope("a"), "lxc"}, {TenantScope("b"), ""}, {TenantScope(), ""}, {Scope{}, ""}} {
		got, err := s.HostContainerScoped(ctx, c.sc, "u1")
		if err != nil || got != c.want {
			t.Errorf("%+v: %q %v, want %q", c.sc, got, err, c.want)
		}
		m, err := s.InactiveKernelsScoped(ctx, c.sc, "u1")
		if err != nil || (len(m) > 0) != (c.want != "") {
			t.Errorf("%+v: inactive %v %v", c.sc, m, err)
		}
		bs, err := s.HostKernelBuildsScoped(ctx, c.sc, "u1")
		if err != nil || (len(bs) > 0) != (c.want != "") {
			t.Errorf("%+v: builds %v %v", c.sc, bs, err)
		}
	}
	if m, err := s.HostVirtContainers(ctx, []string{"u1", "nope"}); err != nil || len(m) != 1 || m["u1"] != "lxc" {
		t.Errorf("HostVirtContainers %v %v", m, err)
	}
	if m, err := s.HostVirtContainers(ctx, nil); err != nil || len(m) != 0 {
		t.Errorf("HostVirtContainers nil %v %v", m, err)
	}
	// the snapshot replaces the value: a host that stops reporting a container is none again
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "u1", ZabbixID: "1", TenantID: "a", Packages: kernelPkgs()}}); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.HostContainerScoped(ctx, AllScope, "u1"); c != "" {
		t.Errorf("stale container value %q", c)
	}
}

package fixplan

import (
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func apt(usable bool, cands ...string) *store.HostApt {
	a := &store.HostApt{Usable: usable, Candidates: map[string]string{}}
	for i := 0; i+1 < len(cands); i += 2 {
		a.Candidates[cands[i]] = cands[i+1]
	}
	return a
}

func TestIsKernelABI(t *testing.T) {
	for _, c := range []struct {
		pkg  string
		want bool
	}{
		{"linux-image-6.8.0-139-generic", true},
		{"linux-image-unsigned-6.8.0-139-generic", true},
		{"linux-headers-6.8.0-139", true},
		{"linux-headers-6.8.0-139-generic", true},
		{"linux-modules-6.8.0-139-generic", true},
		{"linux-modules-extra-6.8.0-139-generic", true},
		{"linux-tools-6.8.0-139", true},
		{"linux-tools-6.8.0-139-generic", true},
		{"linux-cloud-tools-6.8.0-139-generic", true},
		{"linux-image-6.12.48+deb13-amd64", true},
		{"linux-image-6.1.0-37-amd64-dbg", true},
		{"proxmox-kernel-6.8.12-4-pve-signed", true},
		{"proxmox-headers-6.8.12-4-pve", true},
		{"pve-kernel-5.15.0-1-pve", true},
		{"pve-headers-6.2.16-3-pve", true},
		// metapackages and unrelated packages are upgraded normally
		{"linux-image-generic", false},
		{"linux-image-amd64", false},
		{"linux-headers-generic", false},
		{"linux-tools-common", false},
		{"linux-tools-generic", false},
		{"proxmox-kernel-6.8", false},
		{"proxmox-default-kernel", false},
		{"pve-headers-6.8", false},
		{"linux-libc-dev", false},
		{"linux-source-6.8.0", false},
		{"curl", false},
	} {
		if got := IsKernelABI(c.pkg); got != c.want {
			t.Errorf("IsKernelABI(%q) = %v, want %v", c.pkg, got, c.want)
		}
	}
}

// Defect 1: a kernel ABI package can never be fixed by --only-upgrade.
func TestBuildKernelABIPackagesGetKernelAdviceAndReboot(t *testing.T) {
	targets := []store.ProposalTarget{
		tg("CVE-1", "linux-headers-6.8.0-139", "6.8.0-139.139", "6.8.0-149.149", "HIGH"),
		tg("CVE-1", "linux-modules-extra-6.8.0-139-generic", "6.8.0-139.139", "6.8.0-149.149", "HIGH"),
		tg("CVE-1", "linux-tools-6.8.0-139", "6.8.0-139.139", "6.8.0-149.149", "HIGH"),
		tg("CVE-2", "curl", "1", "2", "LOW"),
	}
	for name, ap := range map[string]*store.HostApt{"without apt data": nil, "with apt data": apt(true, "curl", "2")} {
		p := BuildWith(targets, nil, Opts{Apt: ap})
		if p.Command != "apt-get update && apt-get install --only-upgrade curl" {
			t.Errorf("%s: kernel packages must not be in the command: %q", name, p.Command)
		}
		for _, g := range p.Groups {
			for _, u := range g.Upgrades {
				kernel := strings.HasPrefix(u.Pkg, "linux-")
				if kernel && (u.Action != ActionKernel || u.Clear || u.Note == "") {
					t.Errorf("%s: %s: %+v", name, u.Pkg, u)
				}
				if !kernel && (u.Action != ActionUpgrade || !u.Clear) {
					t.Errorf("%s: %s: %+v", name, u.Pkg, u)
				}
			}
		}
		var kernel *Hint
		for i, h := range p.Hints {
			if h.Disruption == DisruptReboot {
				kernel = &p.Hints[i]
			}
		}
		if kernel == nil || len(kernel.Pkgs) != 3 || !strings.Contains(kernel.Text, "full-upgrade") ||
			!strings.Contains(kernel.Text, "autoremove") || !strings.Contains(kernel.Text, "metapackage") || !strings.HasPrefix(kernel.Text, "Reboot") {
			t.Errorf("%s: hints %+v", name, p.Hints)
		}
		if len(p.Hints) != 1 {
			t.Errorf("%s: kernel ABI packages must produce one hint: %+v", name, p.Hints)
		}
	}
	if got := Disruption([]string{"linux-headers-6.8.0-139", "linux-tools-6.8.0-139", "linux-modules-extra-6.8.0-139-generic", "linux-cloud-tools-6.8.0-139-generic"}); got != DisruptReboot {
		t.Errorf("Disruption %d", got)
	}
	if got := Disruption([]string{"linux-tools-common", "linux-libc-dev"}); got != DisruptNone {
		t.Errorf("metapackages need no reboot by name: %d", got)
	}
}

func TestBuildKernelABIInactiveBuildNote(t *testing.T) {
	pkgs := []inventory.Package{{Name: "linux-headers-6.8.0-139", Version: "6.8.0-139.139", SourceName: "linux", SourceVersion: "6.8.0-139.139"}}
	in := map[[2]string]bool{{"linux", "6.8.0-139.139"}: true}
	p := BuildWith([]store.ProposalTarget{tg("CVE-1", "linux-headers-6.8.0-139", "6.8.0-139.139", "6.8.0-149.149", "HIGH")}, pkgs, Opts{InactiveKernels: in})
	u := p.Groups[0].Upgrades[0]
	if !strings.Contains(u.Note, "not the running one") || !strings.Contains(u.Note, "autoremove") || u.Action != ActionKernel {
		t.Errorf("%+v", u)
	}
	// the finding is kept (never dropped), and the other builds get no such note
	p = BuildWith([]store.ProposalTarget{tg("CVE-1", "linux-headers-6.8.0-139", "6.8.0-139.139", "6.8.0-149.149", "HIGH")}, pkgs, Opts{})
	if strings.Contains(p.Groups[0].Upgrades[0].Note, "not the running one") {
		t.Errorf("%+v", p.Groups[0].Upgrades[0])
	}
}

// Defect 2: bookworm / bullseye libraries on a trixie host.
func TestBuildObsoleteReleasePackagesAreRemoved(t *testing.T) {
	targets := []store.ProposalTarget{
		tg("CVE-1", "libperl5.36", "5.36.0-7+deb12u1", "5.40.1-6+deb13u1", "HIGH"),
		tg("CVE-1", "perl-modules-5.36", "5.36.0-7+deb12u1", "5.40.1-6+deb13u1", "HIGH"),
		tg("CVE-2", "libssl1.1", "1.1.1w-0+deb11u1", "3.0.15-1~deb12u1", "HIGH"),
		tg("CVE-3", "libicu67", "67.1-7", "72.1-3+deb12u1", "MEDIUM"),
		tg("CVE-4", "curl", "8.0-1", "8.0-2", "LOW"),
	}
	// apt on the host offers nothing for the old libraries, only for curl
	p := BuildWith(targets, nil, Opts{Apt: apt(true, "curl", "8.0-2")})
	if p.Command != "apt-get update && apt-get install --only-upgrade curl" {
		t.Errorf("command %q", p.Command)
	}
	var removeHint *Hint
	for _, g := range p.Groups {
		for _, u := range g.Upgrades {
			if u.Pkg == "curl" {
				if u.Action != ActionUpgrade || !u.Clear || u.Note != "" {
					t.Errorf("curl must be a normal upgrade: %+v", u)
				}
				continue
			}
			if u.Action != ActionRemove || u.Clear || !strings.Contains(u.Note, "other release line") {
				t.Errorf("%s: %+v", u.Pkg, u)
			}
		}
	}
	for i, h := range p.Hints {
		if strings.HasPrefix(h.Text, "Other release line") {
			removeHint = &p.Hints[i]
		}
	}
	if removeHint == nil || len(removeHint.Pkgs) != 4 || removeHint.Disruption != DisruptNone ||
		!strings.Contains(removeHint.Command, "apt-get remove --simulate libperl5.36") || strings.Contains(removeHint.Command, "--purge") ||
		!strings.Contains(removeHint.Text, "autoremove") {
		t.Fatalf("hints %+v", p.Hints)
	}
	// libssl1.1 is removed, so its "restart services" hint must not appear
	for _, h := range p.Hints {
		if h.Disruption == DisruptRestart {
			t.Errorf("a package that is removed needs no service restart: %+v", h)
		}
	}
	// the same with no apt data on the host: the name rules still catch them
	p = BuildWith(targets, nil, Opts{Apt: apt(false)})
	for _, g := range p.Groups {
		for _, u := range g.Upgrades {
			if (u.Pkg != "curl") != (u.Action == ActionRemove) {
				t.Errorf("no data: %+v", u)
			}
		}
	}
}

// Data first: if apt does offer a version that fixes it, it is a plain upgrade, whatever the name looks like.
func TestAssessDataBeatsNameHeuristic(t *testing.T) {
	a := Assess("libperl5.36", "5.36.0-7+deb12u1", "5.40.1-6+deb13u1", apt(true, "libperl5.36", "5.40.1-6+deb13u1"))
	if a.Action != ActionUpgrade || !a.Clear {
		t.Errorf("%+v", a)
	}
	// a candidate that is older than the fix does not count
	a = Assess("libperl5.36", "5.36.0-7+deb12u1", "5.40.1-6+deb13u1", apt(true, "libperl5.36", "5.36.0-7+deb12u9"))
	if a.Action != ActionRemove || a.Clear {
		t.Errorf("%+v", a)
	}
}

func TestAssessNormalPackage(t *testing.T) {
	cases := []struct {
		name      string
		ap        *store.HostApt
		clear     bool
		noteHas   string
		wantEmpty bool
	}{
		{"candidate reaches the fix", apt(true, "curl", "8.0-2"), true, "", true},
		{"candidate newer than the fix", apt(true, "curl", "8.0-3"), true, "", true},
		{"data not supplied (legacy callers)", nil, true, "", true},
		{"no candidate on a host with current data: apt does not offer the fix", apt(true), false, "apt offers no version >= 8.0-2 (candidate: none)", false},
		{"candidate older than the fix", apt(true, "curl", "8.0-1+b1"), false, "candidate: 8.0-1+b1", false},
		{"host data missing or stale: not verified, never clear", apt(false), false, "missing or stale", false},
		{"stale data is ignored even if it has the package", apt(false, "curl", "8.0-2"), false, "missing or stale", false},
	}
	for _, c := range cases {
		a := Assess("curl", "8.0-1", "8.0-2", c.ap)
		if a.Action != ActionUpgrade || a.Clear != c.clear || (c.wantEmpty && a.Note != "") || !strings.Contains(a.Note, c.noteHas) {
			t.Errorf("%s: %+v", c.name, a)
		}
	}
}

func TestOtherReleaseLine(t *testing.T) {
	for _, c := range []struct {
		pkg, inst, fixed string
		want             bool
	}{
		{"libperl5.36", "5.36.0-7+deb12u1", "5.40.1-6+deb13u1", true},
		{"perl-modules-5.36", "5.36.0-7+deb12u1", "5.40.1-6+deb13u1", true},
		{"libssl1.1", "1.1.1w-0+deb11u1", "3.0.15-1~deb12u1", true},
		{"libicu67", "67.1-7", "72.1-3", true},
		{"libpython3.11-stdlib", "3.11.2-6", "3.13.5-2", true},
		// same line: a plain upgrade
		{"libperl5.36", "5.36.0-7+deb12u1", "5.36.0-7+deb12u3", false},
		{"libssl1.1", "1.1.1n-0+deb11u3", "1.1.1w-0+deb11u1", false},
		{"libicu72", "72.1-3", "72.1-3+deb12u1", false},
		{"curl", "7.88.1-10+deb12u5", "7.88.1-10+deb12u8", false},
		// soname numbers are not versions
		{"libc6", "2.36-9+deb12u3", "2.36-9+deb12u10", false},
		{"libx11-6", "2:1.8.4-2", "2:1.8.4-2+deb12u2", false},
		// release marker only on one side: no claim
		{"curl", "8.0-1", "8.0-1+deb13u1", false},
	} {
		if got := OtherReleaseLine(c.pkg, c.inst, c.fixed); got != c.want {
			t.Errorf("OtherReleaseLine(%q,%q,%q) = %v", c.pkg, c.inst, c.fixed, got)
		}
	}
}

// Without the apt argument Build behaves as before for ordinary packages.
func TestBuildWithoutAptKeepsOrdinaryPlan(t *testing.T) {
	p := Build([]store.ProposalTarget{tg("CVE-1", "openssl", "1", "2", "HIGH"), tg("CVE-2", "curl", "1", "2", "LOW")}, nil)
	if p.Command != "apt-get update && apt-get install --only-upgrade openssl curl" {
		t.Errorf("%q", p.Command)
	}
	for _, g := range p.Groups {
		for _, u := range g.Upgrades {
			if u.Action != ActionUpgrade || !u.Clear {
				t.Errorf("%+v", u)
			}
		}
	}
}

// A line whose target ChooseTarget flagged (no listed fixed version is newer than the installed one) is never
// Clear, even when apt offers a candidate >= the target: the ranking says "fixed versions unclear" too.
func TestBuildFlaggedTargetIsNeverClear(t *testing.T) {
	targets := []store.ProposalTarget{tg("CVE-1", "libfoo", "1.2-3", "1.1-1", "HIGH")}
	for _, a := range []*store.HostApt{apt(true, "libfoo", "1.2-3"), apt(true, "libfoo", "1.3"), nil} {
		p := BuildWith(targets, nil, Opts{Apt: a})
		for _, g := range p.Groups {
			for _, u := range g.Upgrades {
				if u.Clear || !strings.Contains(u.Note, "check manually") {
					t.Errorf("apt %+v: %+v", a, u)
				}
			}
		}
	}
}

// Two CVEs of one package, one flagged by ChooseTarget and one not: the
// flag survives a later, larger target, whatever the order.
func TestBuildFlagSurvivesLaterTarget(t *testing.T) {
	flagged := tg("CVE-A", "libfoo", "1.0-1", "1.2-1, 2.0-1", "HIGH")
	plain := tg("CVE-B", "libfoo", "1.0-1", "1.5-1", "HIGH")
	for _, targets := range [][]store.ProposalTarget{{flagged, plain}, {plain, flagged}} {
		p := BuildWith(targets, nil, Opts{Apt: apt(true, "libfoo", "1.6-1")})
		for _, g := range p.Groups {
			for _, u := range g.Upgrades {
				if u.Clear {
					t.Errorf("%v: flagged package is Clear: %+v", targets, u)
				}
			}
		}
	}
}

// An inferred fix (the scanner has none, apt offers the update) is planned like a normal fix
// and labelled in its note.
func TestBuildWithInferredFixIsLabelled(t *testing.T) {
	ts := []store.ProposalTarget{
		{VulnID: "CVE-2025-0001", Pkg: "libc6", Installed: "2.39-0ubuntu8.12", FixedVersion: "2.39-0ubuntu8.13", Severity: "HIGH", FixInferred: store.FixInferredSecurity},
		{VulnID: "CVE-2025-1001", Pkg: "libdbus-1-3", Installed: "1.14.10-4ubuntu4.1", FixedVersion: "1.14.10-4ubuntu4.2", Severity: "MEDIUM", FixInferred: store.FixInferredUpdate},
		{VulnID: "CVE-2025-2001", Pkg: "curl", Installed: "1", FixedVersion: "2", Severity: "LOW"},
	}
	a := apt(true, "libc6", "2.39-0ubuntu8.13", "libdbus-1-3", "1.14.10-4ubuntu4.2", "curl", "2")
	p := BuildWith(ts, nil, Opts{Apt: a})
	notes := map[string]Upgrade{}
	for _, g := range p.Groups {
		for _, u := range g.Upgrades {
			notes[u.Pkg] = u
		}
	}
	if u := notes["libc6"]; !u.Clear || u.Action != ActionUpgrade || !strings.Contains(u.Note, "security update available, CVE mapping pending") {
		t.Errorf("libc6: %+v", u)
	}
	if u := notes["libdbus-1-3"]; !u.Clear || !strings.Contains(u.Note, "not confirmed as security") {
		t.Errorf("libdbus-1-3: %+v", u)
	}
	if u := notes["curl"]; u.Note != "" || !u.Clear {
		t.Errorf("a scanner fix has no inferred note: %+v", u)
	}
	for _, want := range []string{"libc6", "libdbus-1-3", "curl"} {
		if !strings.Contains(p.Command, want) {
			t.Errorf("%s missing in command %q", want, p.Command)
		}
	}
}

package fixplan

import (
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestCompareRpm(t *testing.T) {
	// a < b in every row (rpmvercmp test vectors and typical release strings)
	less := [][2]string{
		{"1.0", "1.1"}, {"1.0", "1.0.1"}, {"1.0-1", "1.0-2"}, {"1.0-9", "1.0-10"},
		{"3.0.7-24.el9", "3.0.7-27.el9_4"}, {"3.0.7-27.el9", "3.0.7-27.el9_4"},
		{"1:3.0.1-1.el9", "1:3.0.1-43.el9_0"}, {"3.0.7-24.el9", "1:1.0-1"}, // the epoch wins
		{"1.0~rc1-1", "1.0-1"}, {"1.0~rc1", "1.0~rc2"}, {"1.0~~", "1.0~"}, {"1.0~", "1.0"},
		{"1.0-1", "1.0-1^20240101"}, {"1.0^20240101", "1.0^20240102"}, {"1.0^git1", "1.0.1"},
		{"1.0a", "1.0b"}, {"1.0a", "1.0.1"}, {"a", "1"}, {"1.0", "1.0a"},
		{"2.31-150300.74.1", "2.31-150300.74.2"}, {"1.1.1d-11.3.1", "1.1.1l-150500.17.31.1"},
		{"5.14.21-150500.55.39.1", "5.14.21-150500.55.100.1"},
		{"0-0", "3.0.7-24.el9"}, {"9999999999999999999999-1", "10000000000000000000000-1"},
	}
	for _, c := range less {
		if CompareRpm(c[0], c[1]) != -1 || CompareRpm(c[1], c[0]) != 1 {
			t.Errorf("%q < %q: got %d, %d", c[0], c[1], CompareRpm(c[0], c[1]), CompareRpm(c[1], c[0]))
		}
	}
	equal := [][2]string{
		{"1.0-1", "1.0-1"}, {"0:1.0-1", "1.0-1"}, {"00:1.0-1", "1.0-1"}, {"1.0", "1_0"}, {"1..0", "1.0"},
		{"1.0-1.el9", "1.0-1.el9"}, {"", ""}, {"001", "1"},
	}
	for _, c := range equal {
		if CompareRpm(c[0], c[1]) != 0 {
			t.Errorf("%q = %q: got %d", c[0], c[1], CompareRpm(c[0], c[1]))
		}
	}
	// odd input never panics and is deterministic
	for _, c := range []string{":", "::1", "-", "--", "~", "^", "~^", "1:", ":-", "\x00", strings.Repeat("1", 5000), strings.Repeat("~", 100)} {
		for _, d := range []string{"1", "~", "^", c} {
			if CompareRpm(c, d) != -CompareRpm(d, c) {
				t.Errorf("not antisymmetric: %q %q", c, d)
			}
		}
	}
}

func rpmApt(manager string, cands map[string]string) *store.HostApt {
	return &store.HostApt{Usable: true, Candidates: cands, Manager: manager}
}

func TestChooseTargetForRpm(t *testing.T) {
	rpm := rpmApt(store.ManagerDnf, nil)
	// the installed branch (same epoch and version) is preferred
	v, note := ChooseTargetFor(rpm, "1:3.0.1-1.el9", "1:3.0.1-43.el9_0, 1:3.2.2-6.el9_5")
	if v != "1:3.0.1-43.el9_0" || note != "" {
		t.Errorf("%q %q", v, note)
	}
	// no listed version is newer
	v, note = ChooseTargetFor(rpm, "1:3.2.2-6.el9_5", "1:3.0.1-43.el9_0")
	if v == "" || note == "" {
		t.Errorf("%q %q", v, note)
	}
	// "el9_4" is newer than "el9" for RPM; dpkg ordering gives the same here, but a "~" or "^" differs
	v, _ = ChooseTargetFor(rpm, "1.0-1", "1.0-1^20240101")
	if v != "1.0-1^20240101" {
		t.Errorf("caret fix not newer: %q", v)
	}
	if v, _ = ChooseTargetFor(nil, "1.0-1", "1.0-2"); v != "1.0-2" {
		t.Errorf("deb default: %q", v)
	}
}

func rpmTargets() []store.ProposalTarget {
	return []store.ProposalTarget{
		{VulnID: "CVE-2022-3602", Pkg: "openssl-libs", Installed: "1:3.0.1-1.el9", FixedVersion: "1:3.0.1-43.el9_0", Severity: "HIGH"},
		{VulnID: "CVE-2022-4203", Pkg: "openssl-libs", Installed: "1:3.0.1-1.el9", FixedVersion: "1:3.0.1-47.el9_1", Severity: "MEDIUM"},
		{VulnID: "CVE-2023-4911", Pkg: "glibc", Installed: "2.34-1.el9", FixedVersion: "2.34-60.el9_2.7", Severity: "HIGH"},
	}
}

func TestBuildWithRpmCommand(t *testing.T) {
	pkgs := []inventory.Package{
		{Name: "openssl-libs", Version: "1:3.0.1-1.el9", SourceName: "openssl", SourceVersion: "1:3.0.1-1.el9"},
		{Name: "glibc", Version: "2.34-1.el9", SourceName: "glibc", SourceVersion: "2.34-1.el9"},
	}
	for _, c := range []struct {
		manager, want string
	}{
		{store.ManagerDnf, "dnf upgrade --refresh "},
		{store.ManagerZypper, "zypper refresh && zypper update "},
		{"", "apt-get update && apt-get install --only-upgrade "},
	} {
		apt := rpmApt(c.manager, map[string]string{"openssl-libs": "1:3.0.1-47.el9_1", "glibc": "2.34-100.el9"})
		p := BuildWith(rpmTargets(), pkgs, Opts{Apt: apt})
		if !strings.HasPrefix(p.Command, c.want) || !strings.Contains(p.Command, "openssl-libs") || !strings.Contains(p.Command, "glibc") {
			t.Errorf("%q: command %q", c.manager, p.Command)
		}
		if len(p.Skipped) != 0 {
			t.Errorf("skipped %v", p.Skipped)
		}
		for _, g := range p.Groups {
			for _, u := range g.Upgrades {
				if !u.Clear || u.Action != ActionUpgrade {
					t.Errorf("%s: not clear: %+v", c.manager, u)
				}
				if u.Pkg == "openssl-libs" && u.Target != "1:3.0.1-47.el9_1" {
					t.Errorf("target %q", u.Target)
				}
			}
		}
	}
	// An update that dnf does not offer yet is flagged with dnf's words, and never advised as "remove".
	apt := rpmApt(store.ManagerDnf, map[string]string{"openssl-libs": "1:3.0.1-43.el9_0", "glibc": "2.34-1.el9"})
	p := BuildWith(rpmTargets(), pkgs, Opts{Apt: apt})
	for _, g := range p.Groups {
		for _, u := range g.Upgrades {
			if u.Clear || u.Action != ActionUpgrade || !strings.Contains(u.Note, "dnf offers no version") {
				t.Errorf("unreachable fix: %+v", u)
			}
		}
	}
	// A kernel of an RPM host gets the reboot hint and is an ordinary upgrade.
	k := []store.ProposalTarget{{VulnID: "CVE-1", Pkg: "kernel-core", Installed: "5.14.0-362.el9", FixedVersion: "5.14.0-427.el9", Severity: "HIGH"}}
	p = BuildWith(k, nil, Opts{Apt: rpmApt(store.ManagerDnf, map[string]string{"kernel-core": "5.14.0-427.el9"})})
	if len(p.Hints) != 1 || p.Hints[0].Disruption != DisruptReboot || !strings.HasPrefix(p.Command, "dnf upgrade") {
		t.Errorf("kernel: %+v %q", p.Hints, p.Command)
	}
	// glibc asks for a restart
	if d := Disruption([]string{"glibc", "openssl-libs"}); d != DisruptRestart {
		t.Errorf("disruption %d", d)
	}
}

func TestAssessRpmNoOtherReleaseLine(t *testing.T) {
	// On Debian "libssl1.1" with a fix from another line means "remove"; the heuristic is not used for RPM names.
	apt := rpmApt(store.ManagerDnf, map[string]string{})
	a := Assess("openssl-1_1", "1.1.1k-1.el8", "1.1.1k-12.el8_9", apt)
	if a.Action != ActionUpgrade || a.Clear {
		t.Errorf("%+v", a)
	}
	// unreadable data: not verified, never clear
	bad := &store.HostApt{Manager: store.ManagerZypper, Candidates: map[string]string{}}
	a = Assess("glibc", "2.31-1", "2.31-2", bad)
	if a.Clear || !strings.Contains(a.Note, "zypper") {
		t.Errorf("%+v", a)
	}
}

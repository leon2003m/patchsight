package fixplan

import (
	"strings"
	"testing"

	"patchsight/internal/store"
)

func archT(pkg, installed, fixed, cve, sev string) store.ProposalTarget {
	return store.ProposalTarget{VulnID: cve, Pkg: pkg, Installed: installed, FixedVersion: fixed, Severity: sev,
		URL: store.ArchTrackerPrefix + "AVG-1"}
}

func TestArchChooseTargetUsesPacmanRules(t *testing.T) {
	// "1.0rc1" is older than "1.0" for pacman (letters never beat the end) but newer for dpkg.
	at := archT("foo", "1.0rc1-1", "1.0-1", "CVE-2024-0001", "HIGH")
	if v, note := ChooseTargetForTarget(nil, at); v != "1.0-1" || note != "" {
		t.Errorf("arch: %q %q", v, note)
	}
	dt := at
	dt.URL = "https://security-tracker.debian.org/tracker/CVE-2024-0001"
	if v, note := ChooseTargetForTarget(nil, dt); v != "1.0-1" || note == "" {
		t.Errorf("deb must keep the dpkg rules (no newer fixed version): %q %q", v, note)
	}
	// An epoch in the fixed version wins over a plain installed version.
	if v, note := ChooseTargetForTarget(nil, archT("freerdp", "2.6.0-1", "2:2.7.0-1", "CVE-2024-0002", "HIGH")); v != "2:2.7.0-1" || note != "" {
		t.Errorf("epoch: %q %q", v, note)
	}
}

func TestArchPlanIsAFullUpgrade(t *testing.T) {
	targets := []store.ProposalTarget{
		archT("libxml2", "1:2.14.4-1", "1:2.14.5-1", "CVE-2025-1", "HIGH"),
		archT("libxml2", "1:2.14.4-1", "1:2.14.6-1", "CVE-2025-2", "CRITICAL"),
		archT("linux", "6.12.1.arch1-1", "6.12.2.arch1-1", "CVE-2025-3", "HIGH"),
		archT("zlib", "1:1.3.0-1", "", "CVE-2025-4", "LOW"), // no fix: not in the plan
	}
	// No candidate data supplied: a plain upgrade.
	p := BuildWith(targets, nil, Opts{})
	if p.Command != "pacman -Syu" {
		t.Fatalf("command %q", p.Command)
	}
	if strings.Contains(p.Command, "apt") {
		t.Errorf("apt in an Arch plan: %q", p.Command)
	}
	var libxml, kernel *Upgrade
	for _, g := range p.Groups {
		for i := range g.Upgrades {
			switch g.Upgrades[i].Pkg {
			case "libxml2":
				libxml = &g.Upgrades[i]
			case "linux":
				kernel = &g.Upgrades[i]
			}
		}
	}
	if libxml == nil || libxml.Target != "1:2.14.6-1" || libxml.CVEs != 2 || libxml.Severity != "CRITICAL" || !libxml.Clear || libxml.Action != ActionUpgrade {
		t.Errorf("libxml2: %+v", libxml)
	}
	if kernel == nil || kernel.Target != "6.12.2.arch1-1" {
		t.Errorf("linux: %+v", kernel)
	}
	var rolling, reboot bool
	for _, h := range p.Hints {
		rolling = rolling || strings.Contains(h.Text, "partial upgrades")
		reboot = reboot || (strings.Contains(h.Text, "Reboot required") && h.Disruption == DisruptReboot && len(h.Pkgs) == 1 && h.Pkgs[0] == "linux")
	}
	if !rolling || !reboot {
		t.Errorf("hints: %+v", p.Hints)
	}

	// With the host's pending upgrades (checkupdates): offered = clear; a lower candidate or none = flagged.
	apt := &store.HostApt{Usable: true, Candidates: map[string]string{"libxml2": "1:2.14.6-1", "linux": "6.12.1.arch1-2"}}
	p = BuildWith(targets, nil, Opts{Apt: apt})
	for _, g := range p.Groups {
		for _, u := range g.Upgrades {
			switch u.Pkg {
			case "libxml2":
				if !u.Clear {
					t.Errorf("libxml2 is offered: %+v", u)
				}
			case "linux":
				if u.Clear || !strings.Contains(u.Note, "checkupdates offers no version") {
					t.Errorf("a lower candidate must not be clear: %+v", u)
				}
			}
		}
	}
	// Candidate data that is stale or unreadable: never clear.
	p = BuildWith(targets, nil, Opts{Apt: UnreadableApt()})
	for _, g := range p.Groups {
		for _, u := range g.Upgrades {
			if u.Clear || !strings.Contains(u.Note, "checkupdates") {
				t.Errorf("unverified must not be clear: %+v", u)
			}
		}
	}
}

// The apt rules do not apply to Arch: a package name that looks like a Debian kernel ABI package or a
// library of another release line is an ordinary upgrade there.
func TestArchSkipsAptHeuristics(t *testing.T) {
	a := AssessFor(archT("libssl1.1", "1.1.1-1", "1.1.2-1", "CVE-1", "HIGH"), "libssl1.1", "1.1.1-1", "1.1.2-1", nil)
	if a.Action != ActionUpgrade || !a.Clear {
		t.Errorf("%+v", a)
	}
	d := store.ProposalTarget{Pkg: "libssl1.1", URL: "https://security-tracker.debian.org/x"}
	if got := AssessFor(d, "libssl1.1", "1.1.1w-0+deb11u1", "3.0.0-1", nil); got.Action != ActionRemove {
		t.Errorf("deb heuristics must stay: %+v", got)
	}
}

func TestArchSummary(t *testing.T) {
	s := SummaryWith([]store.ProposalTarget{archT("libxml2", "1-1", "2-1", "CVE-1", "HIGH"), archT("zlib", "1-1", "2-1", "CVE-2", "HIGH")}, &Opts{})
	if s != "upgrade 2 packages: libxml2, zlib" {
		t.Errorf("%q", s)
	}
}

func TestDebKernelHintsUnchanged(t *testing.T) {
	// A package that merely starts with "linux-" is no Arch kernel.
	for _, n := range []string{"linux-base", "linux-libc-dev", "linux-firmware", "linux-tools-common"} {
		for _, h := range Hints([]string{n}) {
			if strings.Contains(h.Text, "new kernel") {
				t.Errorf("%s got a kernel hint", n)
			}
		}
	}
	if h := Hints([]string{"glibc"}); len(h) != 1 || h[0].Disruption != DisruptRestart {
		t.Errorf("glibc: %+v", h)
	}
}

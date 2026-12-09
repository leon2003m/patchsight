package fixplan

import (
	"strings"
	"testing"

	"patchsight/internal/store"
)

func alpineT(pkg, installed, fixed, cve, sev string) store.ProposalTarget {
	return store.ProposalTarget{VulnID: cve, Pkg: pkg, Installed: installed, FixedVersion: fixed, Severity: sev}
}

func apkHost(usable bool, cand map[string]string) *store.HostApt {
	return &store.HostApt{Manager: store.ManagerApk, Usable: usable, Candidates: cand}
}

// An Alpine fix compares with the apk rules: "_rc1" is older than the release, "_p1" newer.
func TestAlpineChooseTargetUsesApkRules(t *testing.T) {
	if v, note := ChooseTargetForTarget(apkHost(true, nil), alpineT("foo", "1.0_rc1-r0", "1.0-r0", "CVE-2025-1", "HIGH")); v != "1.0-r0" || note != "" {
		t.Errorf("rc to release: %q %q", v, note)
	}
	// the installed _p1 patch release is newer than 1.0-r5: no fixed version is newer, so the target is flagged
	if _, note := ChooseTargetForTarget(apkHost(true, nil), alpineT("foo", "1.0_p1-r0", "1.0-r5", "CVE-2025-2", "HIGH")); note == "" {
		t.Error("a fix that is not newer than the installed version must be flagged")
	}
}

func TestAlpinePlanUsesApkCommand(t *testing.T) {
	targets := []store.ProposalTarget{
		alpineT("libcrypto3", "3.3.2-r1", "3.3.2-r2", "CVE-2025-10", "HIGH"),
		alpineT("musl", "1.2.5-r9", "1.2.5-r10", "CVE-2025-11", "MEDIUM"),
		alpineT("zlib", "1.3.1-r2", "", "CVE-2025-12", "LOW"), // no fix: not in the plan
	}
	p := BuildWith(targets, nil, Opts{Apt: apkHost(true, map[string]string{"libcrypto3": "3.3.2-r2", "musl": "1.2.5-r10"})})
	if p.Command != "apk update && apk upgrade libcrypto3 musl" {
		t.Errorf("command %q", p.Command)
	}
	for _, g := range p.Groups {
		for _, u := range g.Upgrades {
			if u.Action != ActionUpgrade || !u.Clear {
				t.Errorf("%s must be a clear upgrade: %+v", u.Pkg, u)
			}
		}
	}
	// the host offers no new version: not clear, and the note names apk (never an apt or dnf word)
	p = BuildWith(targets[:1], nil, Opts{Apt: apkHost(true, nil)})
	u := p.Groups[0].Upgrades[0]
	if u.Clear || !strings.Contains(u.Note, "apk offers no version >= 3.3.2-r2") || !strings.Contains(u.Note, "apk update") {
		t.Errorf("no candidate: %+v", u)
	}
	// the data of the host is stale: not verified
	p = BuildWith(targets[:1], nil, Opts{Apt: apkHost(false, nil)})
	if u := p.Groups[0].Upgrades[0]; u.Clear || !strings.Contains(u.Note, "apk candidate data") {
		t.Errorf("stale data: %+v", u)
	}
	// the Debian name rules never advise to remove an Alpine package
	p = BuildWith([]store.ProposalTarget{alpineT("libcrypto1.1", "1.1.1g-r0", "3.0.0-r0", "CVE-2025-13", "HIGH")}, nil, Opts{Apt: apkHost(true, nil)})
	if u := p.Groups[0].Upgrades[0]; u.Action == ActionRemove {
		t.Errorf("remove advice on an apk host: %+v", u)
	}
}

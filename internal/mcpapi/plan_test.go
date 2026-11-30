package mcpapi

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"patchsight/internal/fixplan"
	"patchsight/internal/inventory"
	"patchsight/internal/proprank"
	"patchsight/internal/store"
)

type fixedSource struct{ sig proprank.Signals }

func (f fixedSource) Signals(context.Context, []string, []string) (proprank.Signals, error) {
	return f.sig, nil
}

func bigHost() extraHost {
	h := extraHost{snap: store.HostSnapshot{Name: "big-host", IPs: []string{"10.9.9.9"},
		Packages:   []inventory.Package{{Name: "pkg0", Version: "1", Arch: "amd64"}},
		Upgradable: []inventory.Upgradable{{Name: "pkg0", Current: "1", Candidate: "2"}}}}
	for i := 0; i < 350; i++ {
		h.findings = append(h.findings, store.Finding{Pkg: fmt.Sprintf("pkg%d", i), Installed: "1", FixedVersion: "2", Status: "fixed",
			VulnID: fmt.Sprintf("CVE-2026-%04d", i), Severity: "LOW", Title: "t",
			AttackVector: "local", PrivRequired: "low", Impact: "dos"}) // tier plan
	}
	// the interesting ones come last in id order
	h.findings[347] = store.Finding{Pkg: "pkg347", Installed: "1", FixedVersion: "2", Status: "fixed", VulnID: "CVE-2026-0347", Severity: "HIGH", Title: "now tier",
		AttackVector: "network", PrivRequired: "none", Impact: "code-exec"}
	return h
}

// Defect 3: get_proposal orders the targets by the ranking signals before it cuts them, has kev/epss per
// target and reports total versus returned.
func TestGetProposalOrdersTargetsAndCountsKEV(t *testing.T) {
	sig := proprank.Signals{KEVState: proprank.FeedOK, EPSSState: proprank.FeedOK,
		KEV:  map[string]bool{"CVE-2026-0349": true, "CVE-2026-0001": true},
		EPSS: map[string]float64{"CVE-2026-0348": 0.97, "CVE-2026-0002": 0.40, "CVE-2026-0349": 0.10}}
	f := newFixtureWith(t, func(o *Options) { o.Rank = fixedSource{sig} }, []extraHost{bigHost()})
	var out GetProposalOut
	f.call(t, uAll, "get_proposal", map[string]any{"id": f.props["big-host"]}, &out)
	if out.TargetsTotal != 350 || out.TargetsReturned != maxTargets || len(out.Targets) != maxTargets || !out.TargetsTruncated || out.TargetCount != 350 {
		t.Fatalf("counts total %d returned %d len %d truncated %v target_count %d", out.TargetsTotal, out.TargetsReturned, len(out.Targets), out.TargetsTruncated, out.TargetCount)
	}
	if out.KEVTargetsTotal != 2 || out.KEVTargetsReturned != 2 {
		t.Errorf("kev counts %d/%d", out.KEVTargetsTotal, out.KEVTargetsReturned)
	}
	var ids []string
	for _, tg := range out.Targets[:6] {
		ids = append(ids, tg.VulnID)
	}
	// KEV first (0001 before 0349 by id: both tier plan, EPSS 0.10 for 0349 sorts it first), then tier now,
	// then the highest EPSS of the plan tier, then the rest by id
	if want := "CVE-2026-0349 CVE-2026-0001 CVE-2026-0347 CVE-2026-0348 CVE-2026-0002 CVE-2026-0000"; strings.Join(ids, " ") != want {
		t.Errorf("order %v, want %s", ids, want)
	}
	first := out.Targets[0]
	if !first.KEV || first.EPSS == nil || *first.EPSS != 0.10 {
		t.Errorf("first target: %+v", first)
	}
	if t3 := out.Targets[2]; t3.KEV || t3.EPSS != nil || t3.Tier != "now" {
		t.Errorf("third target (no data): %+v", t3)
	}
	// the KEV target with the highest CVE id is not cut even though it comes last by id
	found := false
	for _, tg := range out.Targets {
		found = found || tg.VulnID == "CVE-2026-0349"
	}
	if !found {
		t.Error("KEV target was cut")
	}
}

// Without feeds the order falls back to tier and severity, the fields are present but empty.
func TestGetProposalTargetsWithoutFeeds(t *testing.T) {
	f := newFixtureWith(t, nil, []extraHost{bigHost()})
	var out GetProposalOut
	f.call(t, uAll, "get_proposal", map[string]any{"id": f.props["big-host"]}, &out)
	if out.Targets[0].VulnID != "CVE-2026-0347" || out.Targets[0].KEV || out.KEVTargetsTotal != 0 || out.TargetsReturned != maxTargets {
		t.Errorf("%+v kev %d", out.Targets[0], out.KEVTargetsTotal)
	}
	for _, tg := range out.Targets {
		if tg.EPSS != nil {
			t.Fatalf("epss without a feed: %+v", tg)
		}
	}
}

func kernelHost() extraHost {
	pk := func(n, v string) inventory.Package {
		return inventory.Package{Name: n, Version: v, Arch: "amd64", SourceName: "linux", SourceVersion: v}
	}
	h := extraHost{snap: store.HostSnapshot{Name: "kern-host", IPs: []string{"10.9.9.8"},
		Packages: []inventory.Package{pk("linux-headers-6.8.0-139", "6.8.0-139.139"), pk("linux-image-6.8.0-149-generic", "6.8.0-149.149"),
			{Name: "libperl5.36", Version: "5.36.0-7+deb12u1", Arch: "amd64"}, {Name: "curl", Version: "1", Arch: "amd64"}},
		Upgradable: []inventory.Upgradable{{Name: "curl", Current: "1", Candidate: "2"}}}}
	fd := func(pkg, inst, fixed string) store.Finding {
		return store.Finding{Pkg: pkg, Installed: inst, FixedVersion: fixed, Status: "fixed", VulnID: "CVE-2026-7" + pkg[:3], Severity: "HIGH", Title: "t",
			AttackVector: "network", PrivRequired: "none", Impact: "code-exec"}
	}
	h.findings = []store.Finding{
		fd("linux-headers-6.8.0-139", "6.8.0-139.139", "6.8.0-149.149"),
		fd("libperl5.36", "5.36.0-7+deb12u1", "5.40.1-6+deb13u1"),
		fd("curl", "1", "2"),
	}
	return h
}

// Defects 1 and 2 as the MCP client sees them.
func TestGetProposalFixForKernelABIAndObsoletePackages(t *testing.T) {
	f := newFixtureWith(t, nil, []extraHost{kernelHost()})
	var out GetProposalOut
	f.call(t, uAll, "get_proposal", map[string]any{"id": f.props["kern-host"]}, &out)
	if out.Fix.Command != "apt-get update && apt-get install --only-upgrade curl" {
		t.Errorf("command %q", out.Fix.Command)
	}
	by := map[string]Upgrade{}
	for _, u := range out.Fix.Upgrades {
		by[u.Package] = u
	}
	if u := by["linux-headers-6.8.0-139"]; u.Action != "kernel" || u.FixClear {
		t.Errorf("kernel: %+v", u)
	}
	if u := by["libperl5.36"]; u.Action != "remove" || u.FixClear || !strings.Contains(u.Note, "older release") {
		t.Errorf("obsolete: %+v", u)
	}
	if u := by["curl"]; u.Action != "upgrade" || !u.FixClear || u.Note != "" {
		t.Errorf("curl: %+v", u)
	}
	hints := strings.Join(out.Fix.Hints, "\n")
	for _, must := range []string{"Reboot required (kernel ABI package)", "full-upgrade", "autoremove", "Left over from an older release", "apt-get remove --simulate libperl5.36"} {
		if !strings.Contains(hints, must) {
			t.Errorf("hints lack %q:\n%s", must, hints)
		}
	}
	// the rank keys agree with the plan
	if out.RankKeys == nil || out.RankKeys.FixClear || out.RankKeys.Disruption != "reboot" {
		t.Errorf("rank keys %+v", out.RankKeys)
	}
	if !strings.Contains(out.RankReason, "fixed versions unclear") || !strings.Contains(out.RankReason, "reboot needed") {
		t.Errorf("rank reason: %s", out.RankReason)
	}
	// the old ABI header package is not the running kernel here (newer image installed, reboot flag false)
}

// A failed apt lookup must not read as "no data supplied": nothing is verified, nothing is fix_clear.
func TestUnreadableAptNeverClear(t *testing.T) {
	targets := []store.ProposalTarget{{VulnID: "CVE-1", Pkg: "curl", Installed: "1", FixedVersion: "2", Severity: "HIGH"}}
	p := fixplan.BuildWith(targets, nil, fixplan.Opts{Apt: fixplan.UnreadableApt()})
	n := 0
	for _, g := range p.Groups {
		for _, u := range g.Upgrades {
			n++
			if u.Clear || !strings.Contains(u.Note, "not verified") {
				t.Errorf("%+v", u)
			}
		}
	}
	if n != 1 {
		t.Errorf("lines: %d", n)
	}
}

// flakySource answers the first lookup and fails every later one.
type flakySource struct{ calls *int }

func (f flakySource) Signals(context.Context, []string, []string) (proprank.Signals, error) {
	*f.calls++
	if *f.calls > 1 {
		return proprank.Signals{}, fmt.Errorf("feed lookup failed")
	}
	return proprank.Signals{}, nil
}

// A failed KEV lookup in get_proposal is an error, not KEV 0 (list_proposals fails the same way).
func TestGetProposalSignalsFailureIsAnError(t *testing.T) {
	n := 0
	f := newFixtureWith(t, func(o *Options) { o.Rank = flakySource{&n} }, nil)
	r := f.call(t, uAll, "get_proposal", map[string]any{"id": f.props["alpha-web"]}, nil)
	if n < 2 {
		t.Fatalf("test setup: the signals were looked up %d times", n)
	}
	if r.errText() == "" {
		t.Errorf("get_proposal answered with unknown KEV data: %s", r.Body)
	}
}

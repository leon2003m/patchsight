package mcpapi

import (
	"strings"
	"testing"

	"patchsight/internal/fixplan"
	"patchsight/internal/inventory"
	"patchsight/internal/proprank"
	"patchsight/internal/store"
)

// A container host (virt = docker) and a normal host with the same packages and findings.
func ctHost(name, virt string, withCurl bool) extraHost {
	pk := func(n, v string) inventory.Package {
		return inventory.Package{Name: n, Version: v, Arch: "amd64", SourceName: "linux", SourceVersion: v}
	}
	h := extraHost{snap: store.HostSnapshot{Name: name, IPs: []string{"10.9.8.7"}, VirtContainer: virt,
		Packages: []inventory.Package{pk("linux-image-6.8.0-87-generic", "6.8.0-87.88"), pk("linux-headers-6.8.0-87", "6.8.0-87.88"),
			{Name: "curl", Version: "1", Arch: "amd64"}},
		Upgradable: []inventory.Upgradable{{Name: "curl", Current: "1", Candidate: "2"}}}}
	for _, p := range []string{"linux-image-6.8.0-87-generic", "linux-headers-6.8.0-87"} {
		h.findings = append(h.findings, store.Finding{Pkg: p, Installed: "6.8.0-87.88", FixedVersion: "6.8.0-100.100", Status: "fixed", VulnID: "CVE-2026-7001",
			Severity: "CRITICAL", Title: "kernel", SourceName: "linux", SourceVersion: "6.8.0-87.88",
			AttackVector: "network", PrivRequired: "none", Impact: "code-exec"})
	}
	if withCurl {
		h.findings = append(h.findings, store.Finding{Pkg: "curl", Installed: "1", FixedVersion: "2", Status: "fixed", VulnID: "CVE-2026-7002", Severity: "LOW", Title: "curl",
			AttackVector: "local", PrivRequired: "low", Impact: "dos"}) // tier plan
	}
	return h
}

func TestContainerProposalPlanAndRankKeys(t *testing.T) {
	f := newFixtureWith(t, nil, []extraHost{
		ctHost("ct-mixed", "docker", true),
		ctHost("ct-kernel-only", "docker", false),
		ctHost("vm-mixed", "none", true),
		ctHost("vm-kernel-only", "", false),
	})
	var list ListProposalsOut
	f.call(t, uAll, "list_proposals", map[string]any{}, &list)
	by := map[string]ProposalSummary{}
	for _, p := range list.Proposals {
		by[p.Host] = p
	}
	// mixed container proposal: only curl counts (tier plan, 1 target, 1 CVE), the kernel CVE is in no key
	k := by["ct-mixed"].RankKeys
	if k == nil || k.WorstTier != "plan" || k.TierTargets != 1 || k.RemoteUnauthTargets != 0 || k.CVECount != 1 || k.ContainerKernel != 2 ||
		k.ContainerType != "docker" || k.WorstSeverity != "LOW" || !k.FixClear || k.Disruption != "none" || k.Bucket != "other" {
		t.Errorf("ct-mixed keys %+v", k)
	}
	if by["ct-mixed"].WorstTier != "plan" || !strings.Contains(by["ct-mixed"].RankReason, "host is a container (docker)") {
		t.Errorf("ct-mixed %+v", by["ct-mixed"])
	}
	// the same proposal on a host that is not a container (none) or unknown: today's keys
	for _, h := range []string{"vm-mixed", "vm-kernel-only"} {
		k := by[h].RankKeys
		if k == nil || k.WorstTier != "now" || k.ContainerKernel != 0 || k.ContainerType != "" || k.Bucket == "other" || k.CVECount < 1 || by[h].WorstTier != "now" {
			t.Errorf("%s keys %+v", h, k)
		}
		if strings.Contains(by[h].RankReason, "container") {
			t.Errorf("%s reason mentions a container: %s", h, by[h].RankReason)
		}
	}
	if k := by["vm-mixed"].RankKeys; k.Disruption != "reboot" || k.FixClear || k.CVECount != 2 {
		t.Errorf("vm-mixed keys %+v", k)
	}
	// a container with only kernel findings: no tier, bucket other, last, with the reason
	ko := by["ct-kernel-only"]
	if ko.RankKeys == nil || ko.RankKeys.WorstTier != "" || ko.RankKeys.TierTargets != 0 || ko.RankKeys.CVECount != 0 || ko.RankKeys.KEV || ko.RankKeys.FixClear ||
		ko.RankKeys.Disruption != "none" || ko.RankKeys.Bucket != "other" || ko.RankKeys.ContainerKernel != 2 || ko.WorstTier != "" {
		t.Errorf("ct-kernel-only keys %+v", ko.RankKeys)
	}
	if !strings.Contains(ko.RankReason, "ranks last") || !strings.Contains(ko.RankReason, "patch that") {
		t.Errorf("reason %s", ko.RankReason)
	}
	if last := list.Proposals[len(list.Proposals)-1]; last.Host != "ct-kernel-only" {
		t.Errorf("last is %s, want ct-kernel-only", last.Host)
	}
	if by["ct-kernel-only"].Rank <= by["ct-mixed"].Rank {
		t.Errorf("ranks: kernel-only %d, mixed %d", by["ct-kernel-only"].Rank, by["ct-mixed"].Rank)
	}

	// get_proposal: the plan has only curl in the command, no reboot hint, kernel lines carry the note
	var out GetProposalOut
	f.call(t, uAll, "get_proposal", map[string]any{"id": f.props["ct-mixed"]}, &out)
	if out.Fix.Command != "apt-get update && apt-get install --only-upgrade curl" {
		t.Errorf("command %q", out.Fix.Command)
	}
	for _, h := range out.Fix.Hints {
		if strings.Contains(h, "Reboot") || strings.Contains(h, "reboot") {
			t.Errorf("reboot hint on a container: %s", h)
		}
	}
	acts := map[string]Upgrade{}
	for _, u := range out.Fix.Upgrades {
		acts[u.Package] = u
	}
	for _, p := range []string{"linux-image-6.8.0-87-generic", "linux-headers-6.8.0-87"} {
		if u := acts[p]; u.Action != "container_kernel" || u.FixClear || !strings.Contains(u.Note, "patch the host kernel") {
			t.Errorf("%s: %+v", p, u)
		}
	}
	if u := acts["curl"]; u.Action != "upgrade" || !u.FixClear {
		t.Errorf("curl %+v", u)
	}
	// targets: the container kernel targets are flagged, tier plan, and come last; the list is not cut
	if out.TargetsTotal != 3 || len(out.Targets) != 3 {
		t.Fatalf("targets %d/%d", out.TargetsTotal, len(out.Targets))
	}
	if out.Targets[0].Package != "curl" || out.Targets[0].NoEffect {
		t.Errorf("first target %+v", out.Targets[0])
	}
	for _, tg := range out.Targets[1:] {
		if !tg.NoEffect || tg.Tier != "plan" || !strings.Contains(tg.Note, "patch the host kernel") {
			t.Errorf("kernel target %+v", tg)
		}
	}
	// the list's one-line fix follows the plan (container: kernel packages without effect; VM: kernel needs metapackage + reboot)
	if got, want := by["ct-mixed"].Fix, "upgrade 1 package: curl; 2 kernel packages without effect (container)"; got != want {
		t.Errorf("ct-mixed fix %q, want %q", got, want)
	}
	if got, want := by["ct-kernel-only"].Fix, "2 kernel packages without effect (container)"; got != want {
		t.Errorf("ct-kernel-only fix %q, want %q", got, want)
	}
	if got, want := by["vm-mixed"].Fix, "upgrade 1 package: curl; kernel: upgrade metapackage + reboot (2)"; got != want {
		t.Errorf("vm-mixed fix %q, want %q", got, want)
	}
	// the same proposal on a VM: unchanged (reboot hint, kernel action, tier now)
	f.call(t, uAll, "get_proposal", map[string]any{"id": f.props["vm-mixed"]}, &out)
	hints := strings.Join(out.Fix.Hints, "\n")
	if !strings.Contains(hints, "Reboot required") || out.Targets[0].NoEffect || out.Targets[0].Tier != "now" {
		t.Errorf("vm-mixed changed: %+v\n%s", out.Targets[0], hints)
	}
	for _, u := range out.Fix.Upgrades {
		if u.Action == "container_kernel" {
			t.Errorf("vm: %+v", u)
		}
	}
}

// Tenant scoping: a viewer of another tenant does not see the proposal at all, so nothing leaks through the new lookups.
func TestContainerProposalTenantScope(t *testing.T) {
	h := ctHost("ct-a", "docker", true)
	h.snap.TenantID = "a"
	f := newFixtureWith(t, nil, []extraHost{h})
	var list ListProposalsOut
	f.call(t, uB, "list_proposals", map[string]any{}, &list)
	for _, p := range list.Proposals {
		if p.Host == "ct-a" {
			t.Errorf("tenant b sees ct-a")
		}
	}
	f.call(t, uA, "list_proposals", map[string]any{}, &list)
	seen := false
	for _, p := range list.Proposals {
		if p.Host == "ct-a" {
			seen = p.RankKeys != nil && p.RankKeys.ContainerType == "docker"
		}
	}
	if !seen {
		t.Error("tenant a: ct-a not ranked with its container type")
	}
}

// A closed proposal has no rank keys, but its summary still leaves out the
// kernel targets of a container host: tier, counts and worst severity agree with the keys.
func TestSummaryOfClosedContainerProposalSkipsKernelTargets(t *testing.T) {
	kernel := store.ProposalTarget{VulnID: "CVE-2026-7001", Pkg: "linux-image-6.8.0-87-generic", FixedVersion: "6.8.0-100.100", Severity: "CRITICAL", AttackVector: "network", PrivRequired: "none", Impact: "code-exec"}
	curl := store.ProposalTarget{VulnID: "CVE-2026-7002", Pkg: "curl", FixedVersion: "2", Severity: "LOW", AttackVector: "local", PrivRequired: "low", Impact: "dos"}
	for name, c := range map[string]struct {
		container, tier, sev string
		targets              []store.ProposalTarget
		cves                 int
	}{
		"container, kernel only":     {"docker", "", "", []store.ProposalTarget{kernel}, 0},
		"container, mixed":           {"docker", "plan", "LOW", []store.ProposalTarget{kernel, curl}, 1},
		"no container report, mixed": {"", "now", "CRITICAL", []store.ProposalTarget{kernel, curl}, 2},
	} {
		p := store.Proposal{ID: 1, Host: "h", State: store.StateDismissed, Targets: c.targets}
		out := (&server{}).summary(proprank.Item{Proposal: p}, proprank.FixData{"h": fixplan.Opts{Container: c.container}})
		if out.WorstTier != c.tier || out.WorstSeverity != c.sev || out.CVECount != c.cves {
			t.Errorf("%s: tier %q severity %q cves %d", name, out.WorstTier, out.WorstSeverity, out.CVECount)
		}
	}
}

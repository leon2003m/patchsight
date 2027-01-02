package store

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestMachineTypeOf(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ vc, vm, want string }{
		{"lxc", "", MachLXC}, {"lxc", "kvm", MachLXC}, {"lxc", "none", MachLXC}, {"docker", "", MachLXC}, {"container-other", "none", MachLXC},
		{"none", "kvm", MachVM}, {"none", "vmware", MachVM}, {"none", "vm-other", MachVM},
		{"none", "none", MachPhysical},
		{"none", "", MachUnknown}, {"", "", MachUnknown}, {"", "kvm", MachUnknown}, {"", "none", MachUnknown},
		{"none", "weird", MachUnknown}, {"weird", "kvm", MachUnknown},
	} {
		if got := MachineTypeOf(c.vc, c.vm); got != c.want {
			t.Errorf("MachineTypeOf(%q,%q)=%s want %s", c.vc, c.vm, got, c.want)
		}
	}
	for _, ty := range MachineTypes {
		if MachineTypeLabel(ty) == "" {
			t.Errorf("no label for %s", ty)
		}
	}
}

func TestHostsOfMachineType(t *testing.T) {
	t.Parallel()
	hs := []HostSummary{
		{Name: "ct", VirtContainer: "lxc"}, {Name: "vm", VirtContainer: "none", VirtMachine: "kvm"},
		{Name: "bm", VirtContainer: "none", VirtMachine: "none"}, {Name: "u"}, {Name: "ctvm", VirtContainer: "lxc", VirtMachine: "kvm"},
	}
	for ty, want := range map[string][]string{MachLXC: {"ct", "ctvm"}, MachVM: {"vm"}, MachPhysical: {"bm"}, MachUnknown: {"u"}} {
		names, loc := HostsOfMachineType(hs, ty)
		if !slices.Equal(names, want) || loc != LocHost {
			t.Errorf("%s: %v %s, want %v host", ty, names, loc, want)
		}
	}
	if names, loc := HostsOfMachineType(hs, MachDocker); names != nil || loc != LocContainer {
		t.Errorf("docker: %v %s", names, loc)
	}
	if names, _ := HostsOfMachineType(nil, MachVM); names == nil {
		t.Error("an empty type must give an empty non-nil set (matches no host), not nil (matches all)")
	}
}

// The Type filter reaches the findings through FindingFilter.Hosts (the hosts of
// the chosen type): the findings query and the finding_groups query of the /vulns
// pages must be served by the host indexes, never a full scan.
func TestMachineTypeHostsFilterPlan(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	f := FindingFilter{Hosts: []string{"h01", "h05"}, scope: AllScope}
	where, args := f.where(true)
	noScan(t, "findings hosts=[h01,h05]", plan(t, s, `SELECT `+findingCols+` FROM findings`+where, args...), "findings")
	gw, gargs := groupWhere(f, "")
	noScan(t, "finding_groups hosts=[h01,h05]", plan(t, s, `SELECT `+groupCols+` FROM finding_groups g`+gw, gargs...), "finding_groups", "g")
	// no host set: the clause stays constant true
	w2, _ := FindingFilter{scope: AllScope}.where(true)
	if !strings.Contains(w2, "?8=''") {
		t.Errorf("no-hosts clause: %s", w2)
	}
}

// ListCombined with the hosts of a type returns exactly the unrestricted rows of those hosts.
func TestMachineTypeFilterResult(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	hosts, err := s.ListHostNamesScoped(ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	names, loc := HostsOfMachineType(hosts, MachLXC)
	if !slices.Equal(names, []string{"h01", "h05", "h09"}) || loc != LocHost {
		t.Fatalf("lxc hosts %v %s", names, loc)
	}
	all, err := s.ListCombinedScoped(ctx, AllScope, CombinedFilter{Location: LocHost}, 100000)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.ListCombinedScoped(ctx, AllScope, CombinedFilter{FindingFilter: FindingFilter{Hosts: names}, Location: loc}, 100000)
	if err != nil {
		t.Fatal(err)
	}
	want := 0
	for _, r := range all.Findings {
		if slices.Contains(names, r.Host) {
			want++
		}
	}
	if want == 0 || got.Total != want || len(got.Findings) != want {
		t.Errorf("rows %d (total %d), want %d", len(got.Findings), got.Total, want)
	}
	for _, r := range got.Findings {
		if r.Container != "" || !slices.Contains(names, r.Host) {
			t.Errorf("row outside the type: %+v", r.Finding)
		}
	}
	// a type without hosts matches nothing
	none, err := s.ListCombinedScoped(ctx, AllScope, CombinedFilter{FindingFilter: FindingFilter{Hosts: []string{}}, Location: LocHost}, 100)
	if err != nil || none.Total != 0 {
		t.Errorf("empty type: %d %v", none.Total, err)
	}
}

// A host with an OS that PatchSight cannot read says "unsupported OS" in the Data column, not
// "incomplete" or fresh. A supported host and a host with no OS item keep their old labels.
func TestDataStateUnsupportedOS(t *testing.T) {
	t.Parallel()
	h := HostSummary{Name: "a"}
	h.OS.Pretty = "Gentoo Linux"
	h.StaleItems = []string{keyPackages}
	st, why := h.dataState()
	if st != "unsupported OS" || !strings.Contains(why, "Gentoo Linux") || !strings.Contains(why, "not clean") {
		t.Errorf("unsupported host: state=%q reason=%q", st, why)
	}
	if h.DataRank() != 3 {
		t.Errorf("DataRank=%d want 3", h.DataRank())
	}
	for _, id := range []string{"debian", "arch", "fedora"} {
		g := HostSummary{Name: "b"}
		g.OS.ID, g.OS.Pretty = id, "x"
		if g.UnsupportedOS() {
			t.Errorf("%s must not be unsupported", id)
		}
	}
	if (HostSummary{Name: "c"}).UnsupportedOS() {
		t.Error("a host without an OS item is not an unsupported OS")
	}
}

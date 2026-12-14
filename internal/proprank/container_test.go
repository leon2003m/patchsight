package proprank

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/store"
)

func kernelT(vuln string) store.ProposalTarget {
	t := nowT(vuln, "linux-image-6.8.0-87-generic", "CRITICAL")
	t.RemoteUnauth = true
	return t
}

func ctSig(host string) Signals {
	return Signals{Containers: map[string]string{strings.ToLower(host): "lxc"},
		KEV: map[string]bool{"CVE-K": true}, KEVState: FeedOK, EPSS: map[string]float64{"CVE-K": 0.99}, EPSSState: FeedOK,
		Exposure: map[string]string{"h": ExpInternet}, ExposureOn: true}
}

// On a container the kernel package targets are in no key: not the tier, tier targets, remote-unauth, KEV,
// EPSS, severity, CVE count, fix_clear or disruption.
func TestContainerKernelTargetsAreInNoKey(t *testing.T) {
	p := prop(1, "2026-11-10T00:00:00Z", kernelT("CVE-K"), kernelT("CVE-K2"), planT("CVE-P", "curl", "LOW"))
	sig := ctSig("h")
	ct := KeysOf(p, sig)
	if ct.WorstTier != store.TierPlan || ct.TierTargets != 1 || ct.RemoteUnauthTargets != 0 || ct.KEV || ct.KEVTargets != 0 || ct.MaxEPSS != nil ||
		ct.WorstSeverity != "LOW" || ct.CVECount != 1 || !ct.FixClear || ct.Disruption != "none" || ct.Bucket != "other" ||
		ct.ContainerKernel != 2 || ct.ContainerType != "lxc" {
		t.Errorf("container keys %+v", ct)
	}
	// the same proposal on a host that is no container (not in Containers): all counted
	sig.Containers = nil
	vm := KeysOf(p, sig)
	if vm.WorstTier != store.TierNow || vm.TierTargets != 2 || vm.RemoteUnauthTargets != 2 || !vm.KEV || vm.WorstSeverity != "CRITICAL" ||
		vm.CVECount != 3 || vm.Disruption != "reboot" || vm.ContainerKernel != 0 || vm.ContainerType != "" || vm.Bucket != "exposed+KEV" {
		t.Errorf("vm keys %+v", vm)
	}
}

func TestContainerKernelOnlyProposalRanksLastWithReason(t *testing.T) {
	kernelOnly := prop(1, "2026-11-01T00:00:00Z", kernelT("CVE-K"))
	normal := prop(2, "2026-11-10T00:00:00Z", planT("CVE-P", "curl", "LOW"))
	items := Sort([]store.Proposal{kernelOnly, normal}, ctSig("h"))
	if got := ids(items); len(got) != 2 || got[0] != 2 || got[1] != 1 {
		t.Fatalf("order %v", got)
	}
	k := items[1].Keys
	if k.WorstTier != "" || k.TierTargets != 0 || k.FixClear || k.Bucket != "other" || k.ContainerKernel != 1 {
		t.Errorf("keys %+v", k)
	}
	r := items[1].Reason()
	for _, must := range []string{"no tier", "host is a container (lxc)", "1 target of kernel packages have no effect", "ranks last"} {
		if !strings.Contains(r, must) {
			t.Errorf("reason lacks %q: %s", must, r)
		}
	}
	// on a host that is not a container the older kernel proposal (tier now) ranks first, as before
	if got := ids(Sort([]store.Proposal{kernelOnly, normal}, Signals{})); got[0] != 1 {
		t.Errorf("unchanged order %v", got)
	}
}

type containerLister struct {
	fakeLister
	virt map[string]string
}

func (c containerLister) HostVirtContainers(_ context.Context, hosts []string) (map[string]string, error) {
	out := map[string]string{}
	for _, h := range hosts {
		if v, ok := c.virt[h]; ok {
			out[h] = v
		}
	}
	return out, nil
}

func TestPageAsksTheListerForContainerHosts(t *testing.T) {
	kernelOnly := prop(1, "2026-11-01T00:00:00Z", kernelT("CVE-K"))
	normal := prop(2, "2026-11-10T00:00:00Z", planT("CVE-P", "curl", "LOW"))
	l := containerLister{fakeLister: fakeLister{open: []store.Proposal{kernelOnly, normal}}, virt: map[string]string{"h": "lxc"}}
	items, _, err := Page(context.Background(), l, nil, nil, store.AllScope, false, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(items); got[0] != 2 || items[1].Keys.ContainerType != "lxc" {
		t.Errorf("order %v keys %+v", got, items[1].Keys)
	}
	// a lister that does not know containers: unchanged
	items, _, _ = Page(context.Background(), fakeLister{open: []store.Proposal{kernelOnly, normal}}, nil, nil, store.AllScope, false, 10, 0)
	if got := ids(items); got[0] != 1 {
		t.Errorf("order %v", got)
	}
}

func TestOrderTargetsOnContainerPutsKernelLast(t *testing.T) {
	ts := []store.ProposalTarget{kernelT("CVE-K"), planT("CVE-P", "curl", "LOW")}
	if got := OrderTargetsOn(ts, Signals{}, "lxc"); got[0].Pkg != "curl" {
		t.Errorf("%+v", got)
	}
	if got := OrderTargetsOn(ts, Signals{}, ""); got[0].Pkg == "curl" {
		t.Errorf("not a container: kernel (tier now) first: %+v", got)
	}
}

// Host names that differ only by case are different hosts: container type and fix data are looked up by the
// exact name. "web01" is an LXC, "Web01" is bare metal with a real kernel proposal.
func TestHostNamesDifferingByCaseDoNotShareData(t *testing.T) {
	mk := func(id int64, host string) store.Proposal {
		p := prop(id, "2026-11-10T00:00:00Z", kernelT("CVE-K"))
		p.Host = host
		return p
	}
	lxc, metal := mk(1, "web01"), mk(2, "Web01")
	l := containerLister{fakeLister: fakeLister{open: []store.Proposal{lxc, metal}}, virt: map[string]string{"web01": "lxc"}}
	items, _, err := Page(context.Background(), l, nil, nil, store.AllScope, false, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		switch it.Proposal.Host {
		case "web01":
			if it.Keys.ContainerType != "lxc" || it.Keys.ContainerKernel != 1 {
				t.Errorf("web01: %+v", it.Keys)
			}
		case "Web01":
			if it.Keys.ContainerType != "" || it.Keys.ContainerKernel != 0 || it.Keys.WorstTier != store.TierNow {
				t.Errorf("Web01 took web01's container type: %+v", it.Keys)
			}
		}
	}
	fd := FixDataOf(context.Background(), l, []store.Proposal{lxc, metal})
	if fd["web01"].Container != "lxc" || fd["Web01"].Container != "" {
		t.Errorf("fix data: %+v", fd)
	}
}

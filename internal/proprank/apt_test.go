package proprank

import (
	"context"
	"testing"

	"patchsight/internal/fixplan"
	"patchsight/internal/store"
)

type aptLister struct {
	fakeLister
	apts map[string]*store.HostApt
}

func (a aptLister) HostApts(_ context.Context, hosts []string) (map[string]*store.HostApt, error) {
	out := map[string]*store.HostApt{}
	for _, h := range hosts {
		if x := a.apts[h]; x != nil {
			out[h] = x
		} else {
			out[h] = &store.HostApt{Candidates: map[string]string{}}
		}
	}
	return out, nil
}

func fixT(vuln, pkg, inst, fixed string) store.ProposalTarget {
	t := nowT(vuln, pkg, "HIGH")
	t.Installed, t.FixedVersion = inst, fixed
	return t
}

func TestKeysFixClearAndDisruptionUseAptDataAndPackageNames(t *testing.T) {
	cands := func(kv ...string) *store.HostApt {
		a := &store.HostApt{Usable: true, Candidates: map[string]string{}}
		for i := 0; i+1 < len(kv); i += 2 {
			a.Candidates[kv[i]] = kv[i+1]
		}
		return a
	}
	cases := []struct {
		name      string
		targets   []store.ProposalTarget
		apt       *store.HostApt
		clear     bool
		disrupt   string
		withoutAp string // keys when Signals.Apt is not supplied at all
	}{
		{"normal package, apt offers the fix", []store.ProposalTarget{fixT("CVE-1", "curl", "1", "2")}, cands("curl", "2"), true, "none", "none"},
		{"normal package, apt offers nothing", []store.ProposalTarget{fixT("CVE-1", "curl", "1", "2")}, cands(), false, "none", "none"},
		{"host data missing", []store.ProposalTarget{fixT("CVE-1", "curl", "1", "2")}, &store.HostApt{}, false, "none", "none"},
		{"kernel ABI helper package: reboot, never clear",
			[]store.ProposalTarget{fixT("CVE-1", "linux-headers-6.8.0-139", "6.8.0-139", "6.8.0-149")}, cands("linux-headers-6.8.0-139", "6.8.0-149"), false, "reboot", "reboot"},
		{"obsolete release library: not clear, its restart hint is gone",
			[]store.ProposalTarget{fixT("CVE-1", "libssl1.1", "1.1.1w-0+deb11u1", "3.0.15-1~deb12u1")}, cands(), false, "none", "none"},
		{"obsolete plus normal", []store.ProposalTarget{fixT("CVE-1", "libperl5.36", "5.36.0-7+deb12u1", "5.40.1-6+deb13u1"), fixT("CVE-2", "curl", "1", "2")}, cands("curl", "2"), false, "none", "none"},
	}
	for _, c := range cases {
		p := prop(1, "2026-11-10T00:00:00Z", c.targets...)
		with := KeysOf(p, Signals{Apt: map[string]*store.HostApt{"h": c.apt}})
		if with.FixClear != c.clear || with.Disruption != c.disrupt {
			t.Errorf("%s: fix_clear %v disruption %s", c.name, with.FixClear, with.Disruption)
		}
		if without := KeysOf(p, Signals{}); without.Disruption != c.withoutAp {
			t.Errorf("%s (no apt data supplied): disruption %s", c.name, without.Disruption)
		}
	}
}

func TestPageAskesTheListerForAptData(t *testing.T) {
	ctx := context.Background()
	mk := func(id int64, host string) store.Proposal {
		return onHost(prop(id, "2026-11-01T00:00:00Z", fixT("CVE-1", "curl", "1", "2")), host)
	}
	l := aptLister{fakeLister: fakeLister{open: []store.Proposal{mk(1, "Good"), mk(2, "bad")}},
		apts: map[string]*store.HostApt{"Good": {Usable: true, Candidates: map[string]string{"curl": "2"}}}}
	items, _, err := Page(ctx, l, nil, nil, store.AllScope, false, 10, 0)
	if err != nil || len(items) != 2 {
		t.Fatalf("%v %v", items, err)
	}
	// the proposal whose fix apt can do ranks before the one that is unclear (key 7), same everything else
	if items[0].ID != 1 || !items[0].Keys.FixClear || items[1].Keys.FixClear {
		t.Errorf("%+v / %+v", items[0].Keys, items[1].Keys)
	}
}

// get_proposal (fixplan) and the ranking agree on fix_clear for a target ChooseTarget flags.
func TestFixClearAgreesWithPlanForFlaggedTarget(t *testing.T) {
	tgt := fixT("CVE-1", "libfoo", "1.2-3", "1.1-1")
	a := &store.HostApt{Usable: true, Candidates: map[string]string{"libfoo": "1.3"}}
	k := KeysOf(prop(1, "2026-11-10T00:00:00Z", tgt), Signals{Apt: map[string]*store.HostApt{"h": a}})
	p := fixplan.BuildWith([]store.ProposalTarget{tgt}, nil, fixplan.Opts{Apt: a})
	for _, g := range p.Groups {
		for _, u := range g.Upgrades {
			if u.Clear != k.FixClear {
				t.Errorf("plan Clear=%v, ranking FixClear=%v", u.Clear, k.FixClear)
			}
		}
	}
	if k.FixClear {
		t.Error("flagged target must not be fix_clear")
	}
}

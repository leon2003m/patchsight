package proprank

import (
	"context"
	"slices"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// target builders: the tier follows store.Priority.
func nowT(vuln, pkg, sev string) store.ProposalTarget {
	return store.ProposalTarget{VulnID: vuln, Pkg: pkg, Installed: "1", FixedVersion: "2", Severity: sev,
		AttackVector: store.VecNetwork, PrivRequired: store.PrivNone, Impact: store.ImpactCodeExec}
}

func soonT(vuln, pkg, sev string) store.ProposalTarget {
	return store.ProposalTarget{VulnID: vuln, Pkg: pkg, Installed: "1", FixedVersion: "2", Severity: sev} // unknown vector = soon
}

func planT(vuln, pkg, sev string) store.ProposalTarget {
	return store.ProposalTarget{VulnID: vuln, Pkg: pkg, Installed: "1", FixedVersion: "2", Severity: sev,
		AttackVector: store.VecLocal, PrivRequired: store.PrivLow, Impact: store.ImpactDoS}
}

func remote(t store.ProposalTarget) store.ProposalTarget { t.RemoteUnauth = true; return t }

func prop(id int64, created string, ts ...store.ProposalTarget) store.Proposal {
	return store.Proposal{ID: id, Host: "h", State: store.StateOpen, CreatedAt: created, Targets: ts}
}

func ids(items []Item) []int64 {
	var out []int64
	for _, it := range items {
		out = append(out, it.ID)
	}
	return out
}

func TestSortKeys(t *testing.T) {
	const old, mid, young = "2026-11-01T00:00:00Z", "2026-11-05T00:00:00Z", "2026-11-10T00:00:00Z"
	unclear := nowT("CVE-1", "curl", "HIGH")
	unclear.FixedVersion = "0.5" // not newer than installed: check manually
	nofix := nowT("CVE-1", "curl", "HIGH")
	nofix.FixedVersion = ""
	cases := []struct {
		name string
		a, b store.Proposal // a must rank before b
		key  string         // what decides
	}{
		{"tier now beats soon even with lower severity and fewer CVEs",
			prop(2, young, nowT("CVE-1", "curl", "LOW")), prop(1, old, soonT("CVE-2", "curl", "CRITICAL"), soonT("CVE-3", "curl", "CRITICAL")), "tier"},
		{"tier soon beats plan", prop(2, young, soonT("CVE-1", "curl", "LOW")), prop(1, old, planT("CVE-2", "curl", "CRITICAL")), "tier"},
		{"worst tier counts even if mixed", prop(2, young, nowT("CVE-1", "curl", "LOW"), planT("CVE-9", "curl", "LOW")), prop(1, old, soonT("CVE-2", "curl", "HIGH")), "tier"},
		{"more targets in the worst tier first",
			prop(2, young, nowT("CVE-1", "curl", "LOW"), nowT("CVE-2", "curl", "LOW")), prop(1, old, nowT("CVE-3", "curl", "CRITICAL")), "tier-count"},
		{"more remote-unauth targets first",
			prop(2, young, remote(nowT("CVE-1", "curl", "LOW")), nowT("CVE-2", "curl", "LOW")), prop(1, old, nowT("CVE-3", "curl", "CRITICAL"), nowT("CVE-4", "curl", "CRITICAL")), "remote"},
		{"worst severity: CRITICAL before HIGH", prop(2, young, nowT("CVE-1", "curl", "CRITICAL")), prop(1, old, nowT("CVE-2", "curl", "HIGH")), "severity"},
		{"worst severity: LOW before unknown", prop(2, young, nowT("CVE-1", "curl", "LOW")), prop(1, old, nowT("CVE-2", "curl", "")), "severity"},
		{"clear fix before unclear fix", prop(2, young, nowT("CVE-1", "curl", "HIGH")), prop(1, old, unclear), "fix"},
		{"clear fix before no fixed version", prop(2, young, nowT("CVE-1", "curl", "HIGH")), prop(1, old, nofix), "fix"},
		{"no reboot before restart services", prop(2, young, nowT("CVE-1", "curl", "HIGH")), prop(1, old, nowT("CVE-2", "openssl", "HIGH")), "disruption"},
		{"restart services before reboot", prop(2, young, nowT("CVE-1", "openssl", "HIGH")), prop(1, old, nowT("CVE-2", "linux-image-6.1", "HIGH")), "disruption"},
		{"more distinct CVEs first (same CVE on two packages counts once)",
			prop(2, young, nowT("CVE-1", "curl", "HIGH"), nowT("CVE-2", "curl", "HIGH")),
			prop(1, old, nowT("CVE-1", "curl", "HIGH"), nowT("CVE-1", "libcurl4", "HIGH")), "cves"},
		{"older proposal first", prop(5, old, nowT("CVE-1", "curl", "HIGH")), prop(1, young, nowT("CVE-2", "curl", "HIGH")), "age"},
		{"same age: lower id first", prop(1, mid, nowT("CVE-1", "curl", "HIGH")), prop(2, mid, nowT("CVE-2", "curl", "HIGH")), "id"},
	}
	for _, c := range cases {
		for _, in := range [][]store.Proposal{{c.a, c.b}, {c.b, c.a}} {
			got := ids(Sort(in, Signals{}))
			if got[0] != c.a.ID {
				t.Errorf("%s (%s): order %v, want %d first", c.name, c.key, got, c.a.ID)
			}
		}
	}
}

func TestSortDropsNotOpenAndIsDeterministic(t *testing.T) {
	closed := prop(9, "2026-11-01T00:00:00Z", nowT("CVE-1", "curl", "CRITICAL"))
	closed.State = store.StateDismissed
	ps := []store.Proposal{closed, prop(3, "2026-11-02T00:00:00Z", soonT("CVE-2", "curl", "HIGH")), prop(1, "2026-11-02T00:00:00Z", soonT("CVE-3", "curl", "HIGH")),
		prop(2, "2026-11-03T00:00:00Z", nowT("CVE-4", "curl", "LOW"))}
	got := Sort(ps, Signals{})
	if want := []int64{2, 1, 3}; !slices.Equal(ids(got), want) {
		t.Fatalf("order %v, want %v", ids(got), want)
	}
	for i, it := range got {
		if it.Rank != i+1 || it.OpenTotal != 3 || it.Keys == nil {
			t.Errorf("item %d: %+v", i, it)
		}
	}
	slices.Reverse(ps)
	if !slices.Equal(ids(Sort(ps, Signals{})), ids(got)) {
		t.Error("order depends on input order")
	}
}

func TestKeysAndReasonCarryTheRealValues(t *testing.T) {
	p := prop(7, "2026-11-10T08:00:00Z",
		remote(nowT("CVE-1", "openssl", "CRITICAL")), nowT("CVE-2", "linux-image-6.1", "HIGH"), nowT("CVE-3", "libc6", "LOW"), planT("CVE-4", "curl", "HIGH"), nowT("CVE-1", "libssl3", "CRITICAL"))
	k := KeysOf(p, Signals{})
	want := Keys{WorstTier: "now", TierTargets: 4, RemoteUnauthTargets: 1, WorstSeverity: "CRITICAL", FixClear: true, Disruption: "reboot", CVECount: 4, CreatedAt: "2026-11-10T08:00:00Z",
		Exposure: "unknown", KEVFeed: "off", EPSSFeed: "off", ExposureSource: "off", exposure: 1, Bucket: "exposed+now", bucket: 1}
	k.disruption = 0
	if k != want {
		t.Fatalf("keys %+v, want %+v", k, want)
	}
	it := Sort([]store.Proposal{p}, Signals{})[0]
	r := it.Reason()
	for _, must := range []string{"rank 1 of 1", "tier now (4 targets, 1 of them remote without auth)", "worst CRITICAL", "fixed versions clear", "reboot needed", "4 CVEs", "open since 2026-11-10"} {
		if !strings.Contains(r, must) {
			t.Errorf("reason lacks %q: %s", must, r)
		}
	}
	unclear := nowT("CVE-1", "curl", "")
	unclear.FixedVersion = "0.5"
	r = Sort([]store.Proposal{prop(1, "2026-11-10T08:00:00Z", unclear)}, Signals{})[0].Reason()
	for _, must := range []string{"worst UNKNOWN", "fixed versions unclear", "no reboot needed", "1 CVE,", "1 target,"} {
		if !strings.Contains(r, must) {
			t.Errorf("reason lacks %q: %s", must, r)
		}
	}
	if r := (Item{Proposal: store.Proposal{State: store.StateFailed}}).Reason(); !strings.Contains(r, "not ranked") || !strings.Contains(r, "failed") {
		t.Errorf("unranked reason: %s", r)
	}
}

// fakeLister serves a fixed proposal set.
type fakeLister struct{ open, rest []store.Proposal }

func (f fakeLister) ListOpenProposalsScoped(context.Context, store.Scope, int) ([]store.Proposal, error) {
	return f.open, nil
}

func (f fakeLister) ListNonOpenProposalsPageScoped(_ context.Context, _ store.Scope, limit, offset int) ([]store.Proposal, int, error) {
	r := f.rest
	if offset > len(r) {
		offset = len(r)
	}
	r = r[offset:]
	if limit < len(r) {
		r = r[:limit]
	}
	return r, len(f.rest), nil
}

func TestPagePagesOverTheRankedOrder(t *testing.T) {
	ctx := context.Background()
	l := fakeLister{
		open: []store.Proposal{ // id order, not rank order
			prop(1, "2026-11-01T00:00:00Z", planT("CVE-1", "curl", "LOW")),
			prop(2, "2026-11-02T00:00:00Z", soonT("CVE-2", "curl", "LOW")),
			prop(3, "2026-11-03T00:00:00Z", nowT("CVE-3", "curl", "LOW")),
		},
		rest: []store.Proposal{{ID: 9, State: store.StateFailed}, {ID: 8, State: store.StateDismissed}},
	}
	var got []Item
	for off := 0; ; off += 2 {
		items, total, err := Page(ctx, l, nil, nil, store.AllScope, false, 2, off)
		if err != nil || total != 3 {
			t.Fatalf("page %d: %v %d", off, err, total)
		}
		if len(items) == 0 {
			break
		}
		got = append(got, items...)
	}
	if want := []int64{3, 2, 1}; !slices.Equal(ids(got), want) {
		t.Fatalf("paged order %v, want %v", ids(got), want)
	}
	for i, it := range got {
		if it.Rank != i+1 {
			t.Errorf("rank at %d: %d", i, it.Rank)
		}
	}
	// state=all: ranked open first, then the others newest first, across page borders
	got = nil
	for off := 0; off < 5; off += 2 {
		items, total, err := Page(ctx, l, nil, nil, store.AllScope, true, 2, off)
		if err != nil || total != 5 {
			t.Fatalf("all page %d: %v %d", off, err, total)
		}
		got = append(got, items...)
	}
	if want := []int64{3, 2, 1, 9, 8}; !slices.Equal(ids(got), want) {
		t.Fatalf("all order %v, want %v", ids(got), want)
	}
	if got[2].Rank != 3 || got[3].Rank != 0 || got[3].Keys != nil || got[4].Rank != 0 {
		t.Errorf("ranks in all list: %+v", got)
	}
	// get_proposal's rank is the position in the same order
	for i, p := range l.open {
		it, err := Of(ctx, l, nil, nil, store.AllScope, p)
		if err != nil || it.Rank != []int{3, 2, 1}[i] || it.OpenTotal != 3 || it.Keys == nil {
			t.Errorf("Of %d: %+v %v", p.ID, it, err)
		}
	}
	if it, _ := Of(ctx, l, nil, nil, store.AllScope, l.rest[0]); it.Rank != 0 || it.Keys != nil {
		t.Errorf("Of not open: %+v", it)
	}
}

// An open proposal beyond the MaxOpen bound is in no list, and its reason says so.
func TestOpenProposalBeyondMaxOpenIsNotClaimedToBeListed(t *testing.T) {
	ctx := context.Background()
	outside := prop(1, "2026-11-01T00:00:00Z", nowT("CVE-1", "curl", "LOW"))
	outside.State = store.StateOpen
	l := fakeLister{open: []store.Proposal{prop(2, "2026-11-02T00:00:00Z", nowT("CVE-2", "curl", "LOW"))}}
	items, _, err := Page(ctx, l, nil, nil, store.AllScope, true, 10, 0)
	if err != nil || slices.Contains(ids(items), outside.ID) {
		t.Fatalf("%v %v", ids(items), err)
	}
	it, err := Of(ctx, l, nil, nil, store.AllScope, outside)
	if err != nil || it.Rank != 0 || !strings.Contains(it.Reason(), "not listed by list_proposals") || strings.Contains(it.Reason(), "listed after") {
		t.Errorf("%+v %v", it, err)
	}
}

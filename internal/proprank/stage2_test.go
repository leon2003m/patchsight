package proprank

import (
	"cmp"
	"context"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"patchsight/internal/store"
)

func onHost(p store.Proposal, host string) store.Proposal { p.Host = host; return p }

// sigOn is a Signals with both feeds and the exposure file on.
func sigOn() Signals {
	return Signals{KEVState: FeedOK, KEVDate: "2026-11-11", EPSSState: FeedOK, EPSSDate: "2026-11-12",
		KEV: map[string]bool{}, EPSS: map[string]float64{}, Exposure: map[string]string{}, ExposureOn: true, ExposureGenerated: "2026-11-12T10:00:00Z"}
}

func TestSortKeysStage2(t *testing.T) {
	const old, young = "2026-11-01T00:00:00Z", "2026-11-10T00:00:00Z"
	sig := sigOn()
	sig.KEV["CVE-2026-1"], sig.KEV["CVE-2026-2"], sig.KEV["CVE-2026-3"] = true, true, true
	sig.EPSS["CVE-2026-10"], sig.EPSS["CVE-2026-11"], sig.EPSS["CVE-2026-12"], sig.EPSS["CVE-2026-13"] = 0.94, 0.50, 0.504, 0.496
	sig.Exposure = map[string]string{"net": "internet", "dmz1": "dmz", "inner": "lan", "adm": "mgmt"}
	cases := []struct {
		name string
		a, b store.Proposal // a must rank before b
	}{
		{"KEV beats a worse tier and a higher EPSS (same bucket rules: both exposed)",
			onHost(prop(2, young, planT("CVE-2026-1", "curl", "LOW")), "dmz1"), onHost(prop(1, old, nowT("CVE-2026-10", "curl", "CRITICAL")), "net")},
		{"more KEV targets first",
			prop(2, young, planT("CVE-2026-1", "curl", "LOW"), planT("CVE-2026-2", "curl", "LOW")), prop(1, old, nowT("CVE-2026-3", "curl", "CRITICAL"))},
		{"tier decides after KEV (both none)", prop(2, young, nowT("CVE-A", "curl", "LOW")), prop(1, old, soonT("CVE-B", "curl", "CRITICAL"))},
		{"tier beats exposure",
			onHost(prop(2, young, nowT("CVE-A", "curl", "LOW")), "adm"), onHost(prop(1, old, soonT("CVE-B", "curl", "LOW")), "net")},
		{"exposure internet before dmz", onHost(prop(2, young, soonT("CVE-A", "curl", "LOW")), "net"), onHost(prop(1, old, soonT("CVE-B", "curl", "CRITICAL")), "dmz1")},
		{"exposure dmz before lan", onHost(prop(2, young, soonT("CVE-A", "curl", "LOW")), "dmz1"), onHost(prop(1, old, soonT("CVE-B", "curl", "CRITICAL")), "inner")},
		{"exposure unknown (not in file) before lan", onHost(prop(2, young, soonT("CVE-A", "curl", "LOW")), "stranger"), onHost(prop(1, old, soonT("CVE-B", "curl", "CRITICAL")), "inner")},
		{"exposure lan before mgmt", onHost(prop(2, young, soonT("CVE-A", "curl", "LOW")), "inner"), onHost(prop(1, old, soonT("CVE-B", "curl", "CRITICAL")), "adm")},
		{"exposure beats target count",
			onHost(prop(2, young, nowT("CVE-A", "curl", "LOW")), "net"), onHost(prop(1, old, nowT("CVE-B", "curl", "LOW"), nowT("CVE-C", "curl", "LOW")), "inner")},
		{"host names match case-insensitively", onHost(prop(2, young, soonT("CVE-A", "curl", "LOW")), "NET"), onHost(prop(1, old, soonT("CVE-B", "curl", "LOW")), "dmz1")},
		{"target count beats EPSS (same exposure)",
			prop(2, young, nowT("CVE-A", "curl", "LOW"), nowT("CVE-B", "curl", "LOW")), prop(1, old, nowT("CVE-2026-10", "curl", "LOW"))},
		{"remote-unauth beats EPSS", prop(2, young, remote(nowT("CVE-A", "curl", "LOW"))), prop(1, old, nowT("CVE-2026-10", "curl", "LOW"))},
		{"higher EPSS first, beats severity", prop(2, young, nowT("CVE-2026-10", "curl", "LOW")), prop(1, old, nowT("CVE-2026-11", "curl", "CRITICAL"))},
		{"EPSS beats missing EPSS", prop(2, young, nowT("CVE-2026-11", "curl", "LOW")), prop(1, old, nowT("CVE-A", "curl", "CRITICAL"))},
		{"EPSS counts the highest target", prop(2, young, nowT("CVE-2026-11", "curl", "LOW"), nowT("CVE-2026-10", "curl", "LOW")), prop(1, old, nowT("CVE-2026-11", "curl", "LOW"), nowT("CVE-2026-12", "curl", "LOW"))},
		// 0.504 and 0.496 round to 0.50 each: severity then decides, so the older/lower-sev-looking one cannot win by EPSS
		{"EPSS is compared after rounding to 2 decimals", prop(2, young, nowT("CVE-2026-12", "curl", "CRITICAL")), prop(1, old, nowT("CVE-2026-13", "curl", "HIGH"))},
	}
	for _, c := range cases {
		for _, in := range [][]store.Proposal{{c.a, c.b}, {c.b, c.a}} {
			if got := ids(Sort(in, sig)); got[0] != c.a.ID {
				t.Errorf("%s: order %v, want %d first", c.name, got, c.a.ID)
			}
		}
	}
}

// 0.504 and 0.496 both round to 0.50: they tie and the next keys decide.
func TestEPSSRoundingTiesFallThrough(t *testing.T) {
	sig := sigOn()
	sig.EPSS["CVE-2026-12"], sig.EPSS["CVE-2026-13"], sig.EPSS["CVE-2026-14"] = 0.504, 0.496, 0.51
	a := prop(1, "2026-11-10T00:00:00Z", nowT("CVE-2026-13", "curl", "LOW"))
	b := prop(2, "2026-11-01T00:00:00Z", nowT("CVE-2026-12", "curl", "LOW"))
	c := prop(3, "2026-11-11T00:00:00Z", nowT("CVE-2026-14", "curl", "LOW"))
	got := ids(Sort([]store.Proposal{a, b, c}, sig))
	if want := []int64{3, 2, 1}; !slices.Equal(got, want) { // 0.51 first; then the tie 0.50/0.50 by age
		t.Fatalf("order %v, want %v", got, want)
	}
}

func TestUnknownExposureRanksLikeDMZ(t *testing.T) {
	sig := sigOn()
	sig.Exposure = map[string]string{"d": "dmz"}
	// same everything else: ties on exposure, age decides
	a := onHost(prop(1, "2026-11-05T00:00:00Z", nowT("CVE-A", "curl", "LOW")), "d")
	b := onHost(prop(2, "2026-11-01T00:00:00Z", nowT("CVE-B", "curl", "LOW")), "other")
	if got := ids(Sort([]store.Proposal{a, b}, sig)); got[0] != 2 {
		t.Fatalf("unknown must tie with dmz (older first), got %v", got)
	}
	k := KeysOf(b, sig)
	if k.Exposure != "unknown" || k.ExposureSource != "file" {
		t.Errorf("keys %+v", k)
	}
	if r := Sort([]store.Proposal{b}, sig)[0].Reason(); !strings.Contains(r, "exposure unknown (ranked as dmz)") {
		t.Errorf("reason: %s", r)
	}
}

// With every feed and the exposure file off the order must be the stage 1 order.
func TestStage1EquivalenceWhenEverythingIsOff(t *testing.T) {
	stage1 := func(a, b ranked) int {
		return cmp.Or(
			cmp.Compare(store.TierRank(a.k.WorstTier), store.TierRank(b.k.WorstTier)),
			cmp.Compare(b.k.TierTargets, a.k.TierTargets),
			cmp.Compare(b.k.RemoteUnauthTargets, a.k.RemoteUnauthTargets),
			cmp.Compare(sevRank(b.k.WorstSeverity), sevRank(a.k.WorstSeverity)),
			boolFirst(a.k.FixClear, b.k.FixClear),
			cmp.Compare(a.k.disruption, b.k.disruption),
			cmp.Compare(b.k.CVECount, a.k.CVECount),
			cmp.Compare(a.p.CreatedAt, b.p.CreatedAt),
			cmp.Compare(a.p.ID, b.p.ID),
		)
	}
	rnd := rand.New(rand.NewSource(1))
	mk := []func(string, string, string) store.ProposalTarget{nowT, soonT, planT}
	pkgs := []string{"curl", "openssl", "linux-image-6.1", "libc6"}
	sevs := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", ""}
	var ps []store.Proposal
	for i := 1; i <= 120; i++ {
		var ts []store.ProposalTarget
		for j := 0; j < 1+rnd.Intn(4); j++ {
			tg := mk[rnd.Intn(3)]("CVE-"+string(rune('A'+rnd.Intn(8))), pkgs[rnd.Intn(4)], sevs[rnd.Intn(5)])
			tg.RemoteUnauth = rnd.Intn(4) == 0
			ts = append(ts, tg)
		}
		p := prop(int64(i), "2026-11-0"+string(rune('1'+rnd.Intn(9)))+"T00:00:00Z", ts...)
		p.Host = []string{"a", "b", "c"}[rnd.Intn(3)]
		ps = append(ps, p)
	}
	var want []ranked
	for _, p := range ps {
		want = append(want, ranked{p, KeysOf(p, Signals{})})
	}
	slices.SortFunc(want, stage1)
	got := Sort(ps, Signals{})
	for i := range want {
		if want[i].p.ID != got[i].ID {
			t.Fatalf("position %d: stage 1 has %d, now %d", i, want[i].p.ID, got[i].ID)
		}
	}
	// feeds "on" but without any data, or a source that knows nothing, also equal
	s := sigOn()
	s.KEVState, s.EPSSState, s.ExposureOn = FeedUnavailable, FeedUnavailable, false
	got2 := Sort(ps, s)
	for i := range got {
		if got[i].ID != got2[i].ID {
			t.Fatalf("empty data changed the order at %d", i)
		}
	}
}

func TestStage2KeysAndReason(t *testing.T) {
	sig := sigOn()
	sig.KEV["CVE-2026-1"], sig.KEV["CVE-2026-2"] = true, true
	sig.EPSS["CVE-2026-1"], sig.EPSS["CVE-2026-9"] = 0.936, 0.2
	sig.Exposure["web01"] = "dmz"
	p := onHost(prop(7, "2026-11-10T08:00:00Z", nowT("cve-2026-1", "curl", "HIGH"), nowT("CVE-2026-2", "curl", "HIGH"), nowT("CVE-2026-9", "curl", "HIGH")), "WEB01")
	it := Sort([]store.Proposal{p}, sig)[0]
	k := it.Keys
	if !k.KEV || k.KEVTargets != 2 || k.Exposure != "dmz" || k.MaxEPSS == nil || *k.MaxEPSS != 0.936 || k.EPSSDate != "2026-11-12" ||
		k.KEVFeed != "ok" || k.KEVDate != "2026-11-11" || k.EPSSFeed != "ok" || k.ExposureSource != "file" || k.ExposureGenerated != "2026-11-12T10:00:00Z" {
		t.Fatalf("keys %+v", k)
	}
	r := it.Reason()
	for _, must := range []string{"KEV listed (2 targets)", "exposure dmz", "EPSS 0.94"} {
		if !strings.Contains(r, must) {
			t.Errorf("reason lacks %q: %s", must, r)
		}
	}
	// everything off
	off := Sort([]store.Proposal{prop(1, "2026-11-10T08:00:00Z", nowT("CVE-2026-1", "curl", "HIGH"))}, Signals{})[0]
	if off.Keys.KEV || off.Keys.MaxEPSS != nil || off.Keys.Exposure != "unknown" || off.Keys.KEVFeed != "off" || off.Keys.EPSSFeed != "off" {
		t.Errorf("off keys %+v", off.Keys)
	}
	for _, must := range []string{"KEV feed off", "EPSS feed off", "exposure unknown (exposure file off, ranked as dmz)"} {
		if !strings.Contains(off.Reason(), must) {
			t.Errorf("off reason lacks %q: %s", must, off.Reason())
		}
	}
	// on, but this proposal has nothing
	s2 := sigOn()
	s2.KEVState = FeedStale
	r2 := Sort([]store.Proposal{prop(1, "2026-11-10T08:00:00Z", nowT("CVE-2026-1", "curl", "HIGH"))}, s2)[0].Reason()
	for _, must := range []string{"not in KEV [data stale]", "no EPSS data"} {
		if !strings.Contains(r2, must) {
			t.Errorf("reason lacks %q: %s", must, r2)
		}
	}
}

type fakeSource struct {
	sig        Signals
	cves, host []string
	calls      int
}

func (f *fakeSource) Signals(_ context.Context, cves, hosts []string) (Signals, error) {
	f.calls++
	f.cves, f.host = cves, hosts
	return f.sig, nil
}

func TestPageAndOfAskTheSourceOnceForTheOpenProposals(t *testing.T) {
	ctx := context.Background()
	l := fakeLister{open: []store.Proposal{
		onHost(prop(1, "2026-11-01T00:00:00Z", nowT("cve-2026-1", "curl", "LOW"), nowT("CVE-2026-1", "libcurl", "LOW")), "A"),
		onHost(prop(2, "2026-11-02T00:00:00Z", nowT("CVE-2026-2", "curl", "LOW")), "b"),
	}}
	src := &fakeSource{sig: sigOn()}
	src.sig.KEV["CVE-2026-2"] = true
	items, _, err := Page(ctx, l, src, nil, store.AllScope, false, 10, 0)
	if err != nil || src.calls != 1 {
		t.Fatalf("%v, calls %d", err, src.calls)
	}
	if want := []string{"CVE-2026-1", "CVE-2026-2"}; !slices.Equal(src.cves, want) {
		t.Errorf("cves %v", src.cves)
	}
	if want := []string{"a", "b"}; !slices.Equal(src.host, want) {
		t.Errorf("hosts %v", src.host)
	}
	if items[0].ID != 2 || !items[0].Keys.KEV {
		t.Errorf("KEV proposal must come first: %v", ids(items))
	}
	it, err := Of(ctx, l, src, nil, store.AllScope, l.open[1])
	if err != nil || it.Rank != 1 || src.calls != 2 {
		t.Errorf("Of: %+v %v calls %d", it, err, src.calls)
	}
}

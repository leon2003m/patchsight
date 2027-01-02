package mcpapi

import (
	"context"
	"fmt"
	"hash/fnv"
	"math/rand"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"patchsight/internal/proprank"
	"patchsight/internal/store"
	"patchsight/internal/testsupport/perffix"
)

// computeFixSnapshotOld is the first implementation of computeFixSnapshot (the rows
// built one after the other in the caller's goroutine), kept as the oracle of the
// concurrent one. The store side has its own oracle (internal/store).
func (s *server) computeFixSnapshotOld(ctx context.Context, c Caller, q store.FixCandidatesQuery) (*oldSnap, error) {
	cand, err := s.o.Store.FixCandidatesScoped(ctx, c.Scope, q)
	if err != nil {
		return nil, err
	}
	var sig proprank.Signals
	if s.o.Rank != nil && len(cand.Findings) > 0 {
		cves, hosts := map[string]bool{}, map[string]bool{}
		for _, l := range cand.Findings {
			cves[strings.ToUpper(l.VulnID)], hosts[strings.ToLower(l.Host)] = true, true
		}
		if sig, err = s.o.Rank.Signals(ctx, keysOf(cves), keysOf(hosts)); err != nil {
			return nil, err
		}
	}
	sn := &oldSnap{generated: s.now().UTC().Format(time.RFC3339), kev: orOff(sig.KEVState), epss: orOff(sig.EPSSState), hosts: map[string]FixHostInfo{}}
	accs := s.groupFixFindings(cand, &sn.skipped)
	hostsOf := map[string][]*fixAcc{}
	for _, a := range accs {
		if a.loc != LocContainer {
			hostsOf[a.host] = append(hostsOf[a.host], a)
		} else {
			sn.rows = append(sn.rows, s.containerRow(a, cand, sig))
		}
	}
	for host, as := range hostsOf {
		sn.rows = append(sn.rows, s.packageRows(host, as, cand, sig)...)
	}
	sort.Slice(sn.rows, func(i, j int) bool {
		a, b := sn.rows[i], sn.rows[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Location != b.Location {
			return a.Location < b.Location
		}
		return rowName(a) < rowName(b)
	})
	for _, r := range sn.rows {
		if h := cand.Hosts[r.Host]; h != nil {
			sn.hosts[r.Host] = FixHostInfo{Name: h.Name, PackagesAt: h.PackagesAt, LastReportAt: h.ReportedAt, LastScanAt: h.ScannedAt,
				LastScanOK: h.ScanOK, RebootRequired: h.RebootRequired}
		}
	}
	return sn, nil
}

// oldSnap is the snapshot of the first implementations: every row, in order.
type oldSnap struct {
	generated string
	kev, epss string
	skipped   FixSkipped
	rows      []FixAction
	hosts     map[string]FixHostInfo
}

// fixPageOld is the first implementation of the page cut: over all the rows.
func fixPageOld(snap *oldSnap, buckets, tiers map[string]bool, limit int, after *fixCursor) ListFixActionsOut {
	out := ListFixActionsOut{GeneratedAt: snap.generated, Notice: untrustedNote + " Compose labels, image references and project names are host input.",
		KEVFeed: snap.kev, EPSSFeed: snap.epss, Actions: []FixAction{}, Hosts: []FixHostInfo{}, Limit: limit, Skipped: snap.skipped}
	rows := slices.Clone(snap.rows)
	rows = slices.DeleteFunc(rows, func(r FixAction) bool {
		return !buckets[r.Bucket] || (len(tiers) > 0 && !tiers[r.Tier])
	})
	out.Total = len(rows)
	if after != nil {
		rows = rows[sort.Search(len(rows), func(i int) bool { return after.before(rows[i].Host, rows[i].Location, rowName(rows[i])) }):]
	}
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[limit-1]
		out.NextCursor = encodeFixCursor(fixCursor{Host: last.Host, Loc: last.Location, Name: rowName(last)})
	}
	out.Actions = append(out.Actions, rows...)
	seen := map[string]bool{}
	for _, r := range rows {
		if seen[r.Host] {
			continue
		}
		seen[r.Host] = true
		if h, ok := snap.hosts[r.Host]; ok {
			out.Hosts = append(out.Hosts, h)
		}
	}
	return out
}

// hashRank puts about one CVE in seven in KEV and gives most of the others an EPSS score.
type hashRank struct{}

func (hashRank) Signals(_ context.Context, cves, _ []string) (proprank.Signals, error) {
	s := proprank.Signals{KEVState: proprank.FeedOK, EPSSState: proprank.FeedOK, KEV: map[string]bool{}, EPSS: map[string]float64{}}
	for _, c := range cves {
		h := fnv.New32a()
		_, _ = h.Write([]byte(c))
		v := h.Sum32()
		if v%7 == 0 {
			s.KEV[c] = true
		}
		if v%3 != 0 {
			s.EPSS[c] = float64(v%1000) / 1000
		}
	}
	return s, nil
}

// sameSnap compares the folded snapshot with the old one: the header, the hosts,
// the counts of every host, and every row (read by walking all the pages).
func sameSnap(t *testing.T, label string, s *server, ctx context.Context, got *fixSnap, want *oldSnap) {
	t.Helper()
	if got.generated != want.generated || got.kev != want.kev || got.epss != want.epss || got.skipped != want.skipped {
		t.Fatalf("%s: header differs:\n got  %+v %+v %+v\n want %+v %+v %+v", label, got.skipped, got.kev, got.epss, want.skipped, want.kev, want.epss)
	}
	gotInfo := map[string]FixHostInfo{}
	for h, st := range got.hosts {
		if st.hasInfo {
			gotInfo[h] = st.info
		}
	}
	if !reflect.DeepEqual(gotInfo, want.hosts) {
		t.Fatalf("%s: host info differs:\n got  %+v\n want %+v", label, gotInfo, want.hosts)
	}
	wantN := map[string]*[3][3]int32{}
	for _, r := range want.rows {
		n := wantN[r.Host]
		if n == nil {
			n = &[3][3]int32{}
			wantN[r.Host] = n
		}
		n[fixBucketIdx(r.Bucket)][store.TierRank(r.Tier)]++
	}
	if len(wantN) != len(got.hosts) {
		t.Fatalf("%s: %d hosts with actions, want %d", label, len(got.hosts), len(wantN))
	}
	for h, n := range wantN {
		if st := got.hosts[h]; st == nil || st.n != *n {
			t.Fatalf("%s: counts of %s differ: got %v, want %v", label, h, st, *n)
		}
	}
	all := map[string]bool{BucketDoNow: true, BucketMatters: true, BucketBackground: true}
	var rows []FixAction
	for _, p := range walk(s, ctx, got, all, nil, MaxFixLimit, 0) {
		rows = append(rows, p.Actions...)
	}
	if len(rows) != len(want.rows) {
		t.Fatalf("%s: %d rows, want %d", label, len(rows), len(want.rows))
	}
	for i := range rows {
		if !reflect.DeepEqual(rows[i], want.rows[i]) {
			t.Fatalf("%s: row %d differs:\n got  %+v\n want %+v", label, i, rows[i], want.rows[i])
		}
	}
}

// walk reads every page of the filters (limit rows each) and returns them.
func walk(s *server, ctx context.Context, snap *fixSnap, buckets, tiers map[string]bool, limit, maxPages int) []ListFixActionsOut {
	var out []ListFixActionsOut
	var after *fixCursor
	for {
		p, err := s.fixPage(ctx, snap, nil, buckets, tiers, limit, after)
		if err != nil {
			panic(err)
		}
		out = append(out, p)
		if p.NextCursor == "" || len(out) > 2000 || (maxPages > 0 && len(out) >= maxPages) {
			return out
		}
		c, _ := decodeFixCursor(p.NextCursor)
		after = &c
	}
}

// walkOld is walk over the old snapshot.
func walkOld(snap *oldSnap, buckets, tiers map[string]bool, limit, maxPages int) []ListFixActionsOut {
	var out []ListFixActionsOut
	var after *fixCursor
	for {
		p := fixPageOld(snap, buckets, tiers, limit, after)
		out = append(out, p)
		if p.NextCursor == "" || len(out) > 2000 || (maxPages > 0 && len(out) >= maxPages) {
			return out
		}
		c, _ := decodeFixCursor(p.NextCursor)
		after = &c
	}
}

func sameFixOutput(t *testing.T, label string, s *server, c Caller, q store.FixCandidatesQuery, ctx context.Context) (rows int) {
	t.Helper()
	want, err := s.computeFixSnapshotOld(ctx, c, q)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.computeFixSnapshot(ctx, c, q)
	if err != nil {
		t.Fatal(err)
	}
	sameSnap(t, label, s, ctx, got, want)
	bucketSets := []map[string]bool{{BucketDoNow: true, BucketMatters: true}, {BucketDoNow: true, BucketMatters: true, BucketBackground: true}, {BucketBackground: true}, {BucketDoNow: true}}
	tierSets := []map[string]bool{{}, {"now": true}, {"soon": true, "plan": true}}
	for _, b := range bucketSets {
		for _, ti := range tierSets {
			for _, limit := range []int{1, 7, 200} {
				pages := 0 // 0: every page; the small limits read the first pages only
				switch limit {
				case 1:
					pages = 3
				case 7:
					pages = 15
				}
				g, w := walk(s, ctx, got, b, ti, limit, pages), walkOld(want, b, ti, limit, pages)
				if !reflect.DeepEqual(g, w) {
					t.Fatalf("%s buckets %v tiers %v limit %d: pages differ", label, b, ti, limit)
				}
			}
		}
	}
	return len(want.rows)
}

// The concurrent snapshot equals the sequential one, for every scope, host and
// location filter, bucket and tier filter, across all cursor pages: on the small
// perf fleet and on random fleets with random human assessments.
func TestFixSnapshotEqualsOld(t *testing.T) {
	if testing.Short() {
		t.Skip("builds fleets")
	}
	ctx := context.Background()
	cfgs := []perffix.Config{perffix.Small()}
	for seed := int64(11); seed <= 13; seed++ {
		cfgs = append(cfgs, perffix.Config{Hosts: 14, Seed: seed, MinPkgs: 60, MaxPkgs: 200, MinFind: 30, MaxFind: 120,
			DockerShare: 0.7, Images: 6, MinImgFind: 10, MaxImgFind: 60, Assets: 2, VEXShare: 0.2})
	}
	total, withRows := 0, 0
	skipCtrs, extraCtrs, lowered, unlCtrs := 0, 0, 0, 0
	for i, cfg := range cfgs {
		st, err := store.Open(t.TempDir() + "/f.db")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		st.SetParkDays(30)
		st.SetVEX(true, 0.3)
		// nothing is lowered unless both exploitability feeds have data
		if err := st.ReplaceKEV(ctx, []store.KEVRow{{CVE: "CVE-1999-0001", DateAdded: "2024-01-01"}}, "d"); err != nil {
			t.Fatal(err)
		}
		if err := st.ReplaceEPSS(ctx, []store.EPSSRow{{CVE: "CVE-1999-0001", Score: 0.01, Percentile: 0.1}}, "d"); err != nil {
			t.Fatal(err)
		}
		fl, err := perffix.Build(ctx, st, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			randomAssess(t, st, cfg.Seed)
		}
		s := &server{o: Options{Store: st, Rank: hashRank{}}, now: func() time.Time { return time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC) }}
		scopes := []Caller{{Scope: store.AllScope}, {Scope: store.TenantScope("t1")}, {Scope: store.TenantScope("t2", "t3")}}
		queries := []store.FixCandidatesQuery{{}, {Location: store.LocHost}, {Location: store.LocContainer},
			{Host: fl.SampleHost}, {Host: fl.SampleHostWithImages}, {Host: fl.SampleHostWithImages, Location: store.LocContainer}}
		queries = append(queries, store.FixCandidatesQuery{Hosts: fl.Hosts[1:3]}, store.FixCandidatesQuery{Hosts: []string{fl.SampleHostWithImages, fl.Hosts[0]}, Location: store.LocContainer})
		if i == 0 { // the small fleet: everything; the random ones: fewer combinations
			queries = append(queries, store.FixCandidatesQuery{Host: fl.Hosts[1]}, store.FixCandidatesQuery{Host: fl.Hosts[2], Location: store.LocHost})
		}
		// the compact form must hold the cases the container rows differ on:
		// containers that skip findings of their image, or have findings in another state
		cc, err := st.FixCandidatesCompact(ctx, store.AllScope, store.FixCandidatesQuery{})
		if err != nil {
			t.Fatal(err)
		}
		for _, ct := range cc.Ctrs {
			if len(ct.Skip) > 0 {
				skipCtrs++
			}
			if len(ct.Unlowered) > 0 {
				unlCtrs++
			}
			if len(ct.Extra) > 0 {
				extraCtrs++
			}
		}
		if sn, err := s.computeFixSnapshotOld(ctx, Caller{Scope: store.AllScope}, store.FixCandidatesQuery{}); err == nil {
			lowered += sn.skipped.VEXLowered
		}
		for _, c := range scopes {
			for _, q := range queries {
				n := sameFixOutput(t, fmt.Sprintf("fleet %d scope %v query %+v", i, c.Scope, q), s, c, q, ctx)
				total++
				if n > 0 {
					withRows++
				}
			}
		}
	}
	t.Logf("%d answers compared, %d with rows; containers with skipped findings %d, with findings in another state %d, VEX-lowered findings %d", total, withRows, skipCtrs, extraCtrs, lowered)
	if skipCtrs == 0 || extraCtrs == 0 || lowered == 0 || unlCtrs == 0 {
		t.Fatalf("the fleets do not cover the exception paths (skip %d, extra %d, lowered %d, unlowered %d)", skipCtrs, extraCtrs, lowered, unlCtrs)
	}
	if withRows < total/2 {
		t.Fatalf("only %d of %d answers have rows", withRows, total)
	}
}

// randomAssess adds seeded human assessments of listed findings (host and image).
func randomAssess(t *testing.T, st *store.Store, seed int64) {
	t.Helper()
	ctx := context.Background()
	l, err := st.ListCombinedScoped(ctx, store.AllScope, store.CombinedFilter{Fix: store.FixAvailable}, 600)
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(seed))
	ok := 0
	for _, f := range l.Findings {
		if r.Intn(12) != 0 {
			continue
		}
		in := store.AssessInput{Host: f.Host, VulnID: f.VulnID, Image: f.Image, State: store.AssessStates[r.Intn(len(store.AssessStates))], Note: "n"}
		if in.State == store.AssessNotAffected {
			in.Justification = "component_not_present"
		}
		if _, err := st.AssessScoped(ctx, store.AllScope, "t@x", in); err == nil {
			ok++
		}
	}
	if ok < 5 {
		t.Fatalf("only %d random assessments were accepted", ok)
	}
}
